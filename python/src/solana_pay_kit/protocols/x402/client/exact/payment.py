"""x402 ``exact`` client: challenge parsing and payment-transaction building.

Mirrors the Rust spine client
(``rust/crates/x402/src/client/exact/payment.rs``) and the Go client
(``go/protocols/x402/client/client.go``) byte-for-behavior. The Python client
operates on the :class:`~solana_pay_kit.protocols.x402.exact.types.X402AcceptsEntry`
wire shape the solana_pay_kit x402 server emits and the
:class:`~solana_pay_kit.protocols.x402.exact.verify.ExactVerifier` validates: the
offer carries the on-chain mint on ``asset`` and the sponsor on
``extra.feePayer``. The token program and decimals are read from the mint
account (``extra.tokenProgram`` / ``extra.decimals`` are optional hints).

The built transaction is a version-0 (or, when the offer advertises it,
version-1) transaction whose fee payer is the
offer's ``extra.feePayer`` (the facilitator, which cosigns server-side) and
whose transfer authority is the client signer. Instructions are laid out
exactly as the verifier expects: ComputeBudget SetComputeUnitLimit(20000) +
SetComputeUnitPrice, then a ``transferChecked`` (SPL) or System ``transfer``
(native SOL), then a Memo carrying ``extra.memo`` or a random 16-byte hex nonce.
"""

from __future__ import annotations

import base64
import json
import secrets
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from solana_pay_kit._paycore import txv1
from solana_pay_kit._paycore.errors import InvalidChallengeError
from solana_pay_kit._paycore.mint_account import fetch_mint_account
from solana_pay_kit._paycore.mints import derive_ata, resolve_stablecoin_mint
from solana_pay_kit._paycore.network import SOLANA_DEVNET_CAIP2, SOLANA_MAINNET_CAIP2
from solana_pay_kit._paycore.solana import (
    MEMO_PROGRAM,
    TOKEN_2022_PROGRAM,
    TOKEN_ACCOUNT_BASE_SIZE,
    TOKEN_ACCOUNT_STATE_OFFSET,
    TOKEN_PROGRAM,
    is_native_sol,
)
from solana_pay_kit._paycore.transaction import build_partially_signed_transaction
from solana_pay_kit.protocols.x402.exact.extensions import (
    echo_extensions,
    extensions_is_empty,
    generate_payment_identifier_id,
    requires_payment_identifier,
    with_payment_identifier_id,
)
from solana_pay_kit.protocols.x402.exact.legacy import (
    SOLANA_DEVNET_NAME,
    SOLANA_NETWORK_NAME,
    SOLANA_TESTNET_NAME,
    X402_LEGACY_PAYMENT_REQUIRED_HEADER,
    caip2_for_network,
    legacy_network_for_caip2,
)
from solana_pay_kit.protocols.x402.exact.types import X402AcceptsEntry, X402Envelope, X402PayloadField
from solana_pay_kit.protocols.x402.exact.verify import (
    COMPUTE_BUDGET_PROGRAM,
    EXACT_SCHEME,
    X402_VERSION,
    X402_VERSION_V1,
)

if TYPE_CHECKING:
    from solana_keychain import TransactionSigner

__all__ = [
    "ChallengeSelection",
    "parse_x402_challenge",
    "build_payment",
    "build_payment_header",
    "build_payment_header_legacy",
]

#: ComputeBudget SetComputeUnitLimit (disc 2, u32 LE). Matches the rust spine
#: client (``rust/crates/x402/src/client/exact/payment.rs``) and the Go client;
#: the server verifier checks the instruction shape + the price cap, not this
#: value, but the SDKs emit one canonical limit.
# Match the canonical client's per-transfer and idempotent ATA allowances.
_COMPUTE_UNIT_LIMIT = 20_000
_SPLIT_COMPUTE_UNITS = 15_000
_ATA_COMPUTE_UNITS = 40_000
_MAX_COMPUTE_UNITS = 400_000
#: ComputeBudget SetComputeUnitPrice microlamports (disc 3, u64 LE, <= MAX).
_COMPUTE_UNIT_PRICE = 1
#: Loaded-account-data budget a version-1 payment sets (scheme_exact_svm.md
#: §1.5: it MUST be set). 4 MiB, matching the Rust, TypeScript and Go clients;
#: it covers the mainnet Token-2022 program data and the rest of a payment.
X402_LOADED_ACCOUNTS_DATA_SIZE_LIMIT = 4 * 1024 * 1024
#: Random memo nonce length in bytes when the offer omits ``extra.memo``. The
#: x402 SVM exact contract requires a Memo of at least 16 bytes; it is
#: hex-encoded to a UTF-8 string for the Memo instruction data.
_MEMO_NONCE_BYTES = 16

if TYPE_CHECKING:
    from solana_pay_kit.protocols.x402.exact.splits import PaymentLeg


def _default_memo_nonce() -> str:
    """Generate a fresh >=16-byte memo nonce, hex-encoded for UTF-8.

    Used when the offer carries no ``extra.memo``. Injectable via
    :func:`build_payment`'s ``memo_nonce`` parameter so deterministic and
    golden-vector tests can pin a fixed nonce.
    """
    return secrets.token_bytes(_MEMO_NONCE_BYTES).hex()


# x402 ``exact`` CAIP-2 networks the client knows how to pay on.
_SOLANA_CAIP2 = frozenset({SOLANA_MAINNET_CAIP2, SOLANA_DEVNET_CAIP2})


def _caip2_for_selection(network: str | None) -> str:
    """Resolve a client network preference (slug or CAIP-2) to a CAIP-2 id.

    ``None`` defaults to mainnet, mirroring the rust
    ``ChallengeSelection`` default. ``localnet`` shares the devnet CAIP-2
    (Surfpool forks mainnet state under the devnet genesis hash).
    """
    if network is None:
        return SOLANA_MAINNET_CAIP2
    lowered = network.strip()
    if lowered in _SOLANA_CAIP2:
        return lowered
    return {
        "mainnet": SOLANA_MAINNET_CAIP2,
        "mainnet-beta": SOLANA_MAINNET_CAIP2,
        "solana": SOLANA_MAINNET_CAIP2,
        "devnet": SOLANA_DEVNET_CAIP2,
        "solana-devnet": SOLANA_DEVNET_CAIP2,
        "localnet": SOLANA_DEVNET_CAIP2,
    }.get(lowered, SOLANA_MAINNET_CAIP2)


def _mints_label_for_caip2(caip2: str) -> str:
    """Bare mints-registry label (mainnet/devnet) for a Solana CAIP-2 id."""
    return "devnet" if caip2 == SOLANA_DEVNET_CAIP2 else "mainnet"


@dataclass(frozen=True)
class ChallengeSelection:
    """Client-side preferences for picking one offer from ``accepts``.

    Mirrors the rust ``ChallengeSelection``.
    """

    #: Solana network the client is configured for (cluster slug or CAIP-2).
    #: When set, only offers on that network are selected: a client never pays
    #: on a network it was not configured for. ``None`` pins nothing: it
    #: prefers mainnet and otherwise takes the cheapest Solana offer.
    network: str | None = None
    #: Priority-ordered currencies the client will pay in (symbols or mints,
    #: interchangeable). The first server offer matching the highest-priority
    #: currency wins. ``None`` falls back to cheapest amount on the preferred
    #: network.
    currencies: Sequence[str] | None = None


def parse_x402_challenge(
    headers: Mapping[str, str],
    body: str | None,
    selection: ChallengeSelection,
) -> X402AcceptsEntry | None:
    """Parse an x402 ``exact`` challenge from response headers and/or body.

    Decodes the base64 JSON ``payment-required`` header first, then falls back
    to a JSON body carrying ``{"accepts": [...]}``. Filters to
    ``protocol == "x402"`` / ``scheme == "exact"`` offers on the preferred
    network, then picks by ``selection.currencies`` preference order, else the
    cheapest ``amount``. Returns ``None`` when no supported offer matches.
    Mirrors rust ``parse_x402_challenge_with_selection``.
    """
    offer, _version = parse_x402_challenge_with_version(headers, body, selection)
    return offer


def parse_x402_challenge_with_version(
    headers: Mapping[str, str],
    body: str | None,
    selection: ChallengeSelection,
) -> tuple[X402AcceptsEntry | None, int]:
    """Like :func:`parse_x402_challenge`, but also surfaces the DECLARED wire
    version of the challenge the offer came from, so the transport can emit the
    matching producer (v1 ``X-PAYMENT`` vs v2 ``PAYMENT-SIGNATURE``). Mirrors the
    go ``ParseChallengeVersioned`` / swift ``parseX402ChallengeWithVersion``.
    Returns ``(None, X402_VERSION)`` when no supported offer matches.
    """
    offers, version = parse_x402_challenges_with_version(headers, body, selection)
    return (offers[0], version) if offers else (None, X402_VERSION)


def parse_x402_challenges_with_version(
    headers: Mapping[str, str],
    body: str | None,
    selection: ChallengeSelection,
) -> tuple[list[X402AcceptsEntry], int]:
    """Rank offers from the first supported envelope for policy selection."""
    header_value = _lookup_header(headers, "payment-required")
    if header_value:
        offers, version = _select_from_header(header_value, selection)
        if offers:
            return offers, version

    # Legacy precedence after the canonical (v2) header: the ``X-PAYMENT-REQUIRED``
    # header carries the legacy challenge as a plain (not base64) JSON object, the
    # same shape the 402 body carries. Mirrors rust ``parse_x402_challenge_with_
    # selection`` reading ``X402_V1_PAYMENT_REQUIRED_HEADER`` before the body
    # (rust/crates/x402/src/client/exact/payment.rs:246-253).
    legacy_header = _lookup_header(headers, X402_LEGACY_PAYMENT_REQUIRED_HEADER)
    if legacy_header:
        offers, version = _select_from_body(legacy_header, selection)
        if offers:
            return offers, version

    # Final fallback: the legacy 402 JSON body ``{"accepts": [...]}`` with plain
    # SVM network slugs and ``maxAmountRequired``. Mirrors rust ``parse_accepts_
    # body`` (payment.rs:255-259).
    if body is not None:
        offers, version = _select_from_body(body, selection)
        if offers:
            return offers, version

    return [], X402_VERSION


def _lookup_header(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _select_from_header(header_value: str, selection: ChallengeSelection) -> tuple[list[X402AcceptsEntry], int]:
    try:
        decoded = base64.b64decode(header_value, validate=True)
        envelope = json.loads(decoded)
    except Exception:  # noqa: BLE001 - any decode failure means "no challenge here"
        return [], X402_VERSION
    return _select_from_envelope(envelope, selection)


def _select_from_body(body: str, selection: ChallengeSelection) -> tuple[list[X402AcceptsEntry], int]:
    try:
        envelope = json.loads(body)
    except Exception:  # noqa: BLE001
        return [], X402_VERSION
    return _select_from_envelope(envelope, selection)


def _select_from_envelope(envelope: object, selection: ChallengeSelection) -> tuple[list[X402AcceptsEntry], int]:
    if not isinstance(envelope, dict):
        return [], X402_VERSION
    envelope_dict = cast("dict[str, object]", envelope)
    raw_version = envelope_dict.get("x402Version")
    version = raw_version if isinstance(raw_version, int) else X402_VERSION
    accepts_raw = envelope_dict.get("accepts")
    if not isinstance(accepts_raw, list):
        return [], version
    entries = cast("list[object]", accepts_raw)
    accepts = [cast("dict[str, object]", entry) for entry in entries if isinstance(entry, dict)]
    _attach_envelope_resource(envelope_dict, accepts)
    return _rank_requirements(accepts, selection), version


#: Private (non-wire) key under which the envelope-level v2 ``resource`` info is
#: stashed on a parsed accept. Stripped before the offer is echoed back as the
#: ``accepted`` body so it never reaches the wire. See ``_attach_envelope_resource``.
_RESOURCE_INFO_KEY = "__pay_kit_resource_info__"


def _attach_envelope_resource(
    envelope: Mapping[str, object],
    accepts: list[dict[str, object]],
) -> None:
    """Stash the envelope-level v2 ``resource`` object on each accept.

    Mirrors rust ``PaymentRequiredEnvelope::with_resource_on_accepts``
    (types.rs:463-476): the canonical v2 challenge carries ``resource`` at the
    envelope level and the rust deserializer attaches it to every parsed
    requirement so the client can echo it at the *envelope* top level.

    The rust client echoes the offer back as ``accepted`` via
    ``PaymentRequirements::to_accepted_value`` (types.rs:235-249), which for a
    parsed offer returns the original received JSON verbatim — it never folds
    ``resource``/``description`` into the ``accepted`` body. The server's
    structural ``deepEqual`` compares that echoed ``accepted`` against its own
    freshly built requirements, which carry no top-level ``resource``; adding
    those fields to the echo breaks the match (HTTP 402 ``payment_invalid``).

    So we stash the resolved resource info under a private (non-wire) key the
    echo path strips, instead of mutating the offer's wire fields. A per-offer
    ``resource``/``description`` already present on the accept still wins.
    """
    resource_value = envelope.get("resource")
    if not isinstance(resource_value, dict):
        return
    resource = cast("dict[str, object]", resource_value)
    url = resource.get("url")
    if not isinstance(url, str) or url == "":
        return
    description = resource.get("description")
    for accept in accepts:
        info: dict[str, object] = {"url": _str_field(accept, "resource") or url}
        offer_description = _str_field(accept, "description")
        if offer_description is not None:
            info["description"] = offer_description
        elif isinstance(description, str):
            info["description"] = description
        accept.setdefault(_RESOURCE_INFO_KEY, info)


#: Plain legacy SVM network slugs accepted on the challenge-parse path
#: alongside the canonical CAIP-2 ids.
_LEGACY_NETWORK_NAMES = frozenset({SOLANA_NETWORK_NAME, SOLANA_DEVNET_NAME, SOLANA_TESTNET_NAME})


def _is_solana_exact(offer: dict[str, object]) -> bool:
    scheme = offer.get("scheme")
    protocol = offer.get("protocol")
    network = offer.get("network")
    # ``protocol`` is optional in the canonical wire (x402-express omits it);
    # accept the offer when it is absent but reject an explicit non-x402 value.
    if protocol is not None and protocol != "x402":
        return False
    if scheme != "exact" or not isinstance(network, str):
        return False
    # Canonical (v2) offers carry a CAIP-2 network; legacy offers carry a plain
    # SVM slug. Accept both so the client can pay a legacy 402 challenge.
    return network in _SOLANA_CAIP2 or network in _LEGACY_NETWORK_NAMES


def _offer_network_caip2(offer: dict[str, object]) -> str | None:
    """Normalize an offer's network (CAIP-2 or plain slug) to a CAIP-2 id."""
    network = offer.get("network")
    if not isinstance(network, str):
        return None
    if network in _SOLANA_CAIP2:
        return network
    if network in _LEGACY_NETWORK_NAMES:
        return caip2_for_network(network)
    return None


def _amount_of(offer: dict[str, object]) -> int:
    raw = offer.get("amount")
    if raw is None:
        raw = offer.get("maxAmountRequired")
    try:
        return int(cast("str | int", raw))
    except (TypeError, ValueError):
        # Treat an unparseable amount as maximally expensive so it never wins
        # the cheapest-by-amount tiebreak (mirror rust ``u64::MAX``).
        return 1 << 64


def _currency_of(offer: dict[str, object]) -> str:
    asset = offer.get("asset")
    return asset if isinstance(asset, str) else ""


def _currencies_match(offered: str, accepted: str, label: str) -> bool:
    """``accepted`` (symbol or mint) resolves to the same mint as ``offered``."""
    offered_mint = resolve_stablecoin_mint(offered, label) or offered
    accepted_mint = resolve_stablecoin_mint(accepted, label) or accepted
    return offered_mint == accepted_mint


def _rank_requirements(
    accepts: list[dict[str, object]],
    selection: ChallengeSelection,
) -> list[X402AcceptsEntry]:
    preferred = _caip2_for_selection(selection.network)
    label = _mints_label_for_caip2(preferred)

    solana = [offer for offer in accepts if _is_solana_exact(offer)]
    # Compare on the normalized CAIP-2 network so a legacy offer naming
    # ``solana``/``solana-devnet`` matches the preferred CAIP-2 selection.
    on_preferred = [offer for offer in solana if _offer_network_caip2(offer) == preferred]

    if selection.currencies is not None:
        for wanted in selection.currencies:
            matches = [offer for offer in on_preferred if _currencies_match(_currency_of(offer), wanted, label)]
            if matches:
                return [cast("X402AcceptsEntry", offer) for offer in matches]
        return []

    # A configured network is a requirement. An unpinned client prefers
    # mainnet. The stable sort keeps server order when amounts are equal.
    candidates = on_preferred if selection.network is not None else (on_preferred or solana)
    return [cast("X402AcceptsEntry", offer) for offer in sorted(candidates, key=_amount_of)]


def _compute_unit_limit_ix(instruction_cls: Any, pubkey_cls: Any, units: int) -> Any:
    program = pubkey_cls.from_string(COMPUTE_BUDGET_PROGRAM)
    data = bytes([2]) + units.to_bytes(4, "little")
    return instruction_cls(program, data, [])


def _compute_unit_price_ix(instruction_cls: Any, pubkey_cls: Any, micro_lamports: int) -> Any:
    program = pubkey_cls.from_string(COMPUTE_BUDGET_PROGRAM)
    data = bytes([3]) + micro_lamports.to_bytes(8, "little")
    return instruction_cls(program, data, [])


def _extra_of(requirement: X402AcceptsEntry) -> dict[str, object]:
    extra = cast("dict[str, object]", requirement).get("extra")
    return cast("dict[str, object]", extra) if isinstance(extra, dict) else {}


def _str_field(mapping: Mapping[str, object], key: str) -> str | None:
    value = mapping.get(key)
    return value if isinstance(value, str) and value != "" else None


#: Exclusive upper bound for a Solana u64 amount (lamports / token base units).
_U64_BOUND = 1 << 64


async def _resolve_mint(rpc: Any, asset: str, extra: Mapping[str, object]) -> tuple[str, int]:
    """Return ``(token_program, decimals)`` for the offer's ``asset`` mint.

    Decimals are not part of the scheme (RULINGS S1): the client reads them,
    and the owning token program, from the mint account. ``extra.decimals`` /
    ``extra.tokenProgram`` are non-spec hints a server MAY send; they are used
    only when both are present, and otherwise the mint is fetched and any hint
    must agree with it. A failed lookup or a non-token-program owner refuses
    the offer; nothing defaults by currency.
    """
    hinted_program = _str_field(extra, "tokenProgram")
    raw_decimals = extra.get("decimals")
    hinted_decimals = (
        raw_decimals
        if isinstance(raw_decimals, int) and not isinstance(raw_decimals, bool) and 0 <= raw_decimals <= 255
        else None
    )
    if hinted_program is not None and hinted_decimals is not None:
        if hinted_program not in (TOKEN_PROGRAM, TOKEN_2022_PROGRAM):
            raise InvalidChallengeError(f"solana_pay_kit: x402 offer names unsupported token program {hinted_program}")
        return hinted_program, hinted_decimals
    mint = await fetch_mint_account(rpc, asset)
    if hinted_program is not None and hinted_program != mint.token_program:
        raise InvalidChallengeError(
            f"solana_pay_kit: x402 offer tokenProgram {hinted_program} does not own mint {asset} ({mint.token_program})"
        )
    if hinted_decimals is not None and hinted_decimals != mint.decimals:
        raise InvalidChallengeError(
            f"solana_pay_kit: x402 offer decimals {hinted_decimals} differ from mint {asset} ({mint.decimals})"
        )
    return mint.token_program, mint.decimals


def x402_exact_pay_to(requirement: X402AcceptsEntry) -> str:
    """The wallet an x402 ``exact`` offer pays, exactly as :func:`build_payment` reads it.

    Permission checks must approve this value rather than re-reading the offer,
    so the approved destination is the one the transaction transfers to.
    """
    req = cast("dict[str, object]", requirement)
    pay_to = _str_field(req, "payTo")
    if pay_to is None:
        raise InvalidChallengeError("solana_pay_kit: x402 offer is missing `payTo`")
    return pay_to


async def _recipient_accounts_exist(rpc: Any, legs: list[PaymentLeg], mint: str, program: str) -> list[bool]:
    from solders.pubkey import Pubkey

    from solana_pay_kit._paycore.rpc import SolanaRpc

    assert len(legs) <= 9, "at most eight splits and one primary recipient"
    if rpc is None or not legs:
        return [False] * len(legs)
    addresses = [derive_ata(leg.owner, mint, program) for leg in legs]
    try:
        if isinstance(rpc, SolanaRpc):
            accounts = await rpc.get_token_accounts(addresses)
        else:
            result = await rpc.get_multiple_accounts([Pubkey.from_string(address) for address in addresses])
            accounts = [(bytes(value.data), str(value.owner)) if value is not None else None for value in result.value]
        if len(accounts) != len(legs):
            return [False] * len(legs)
        mint_bytes = bytes(Pubkey.from_string(mint))
        confirmed: list[bool] = []
        for leg, account in zip(legs, accounts, strict=True):
            if account is None:
                confirmed.append(False)
                continue
            data, owner = account
            # Token and Token-2022 share the base account layout and state byte.
            confirmed.append(
                owner == program
                and len(data) >= TOKEN_ACCOUNT_BASE_SIZE
                and data[TOKEN_ACCOUNT_STATE_OFFSET] in (1, 2)
                and data[:32] == mint_bytes
                and data[32:64] == bytes(Pubkey.from_string(leg.owner))
            )
        assert len(confirmed) == len(legs)
        return confirmed
    except Exception:
        # Unconfirmed state requires idempotent creation under §5.4. A failed
        # optional lookup must never be interpreted as an existing recipient ATA.
        return [False] * len(legs)


async def build_payment(
    signer: TransactionSigner,
    rpc: Any,
    requirement: X402AcceptsEntry,
    *,
    recent_blockhash_provider: Callable[[], Awaitable[str] | str] | None = None,
    memo_nonce: Callable[[], str] | None = None,
    advertised_extensions: dict[str, Any] | None = None,
    payment_identifier_id: str | None = None,
    max_transaction_version: int | None = None,
) -> X402Envelope:
    """Build a signed x402 ``exact`` payment transaction for ``requirement``.

    Lays out the instructions the verifier expects, compiles a v0
    ``VersionedTransaction`` with the offer's ``extra.feePayer`` as fee payer
    (cosigned server-side) and the client ``signer`` as transfer authority,
    signs the client's signature slot, and returns the
    :class:`~solana_pay_kit.protocols.x402.exact.types.X402Envelope` carrying the
    standard-base64 transaction. Mirrors rust ``build_payment`` /
    ``build_payment_header``.

    The blockhash comes from ``requirement.extra.recentBlockhash`` when present,
    else ``recent_blockhash_provider`` (injected for offline unit tests), else
    ``await rpc.get_latest_blockhash()``.

    The client ALWAYS appends exactly one Memo instruction. When the offer
    carries ``extra.memo`` that value is used; otherwise a random >=16-byte
    hex-encoded nonce guarantees uniqueness of otherwise-identical payments
    (the Memo is what lets the facilitator distinguish concurrent identical
    transfers). ``memo_nonce`` overrides the default secure RNG source so
    deterministic / golden-vector tests can pin a fixed nonce.

    ``advertised_extensions`` is the ``extensions`` object the server published
    on the inbound ``PAYMENT-REQUIRED`` challenge. The client echoes it back
    onto the outbound credential verbatim (preserving unknown extensions for
    forward-compat, x402 v2 §5.1.2) and, when the server marked
    ``payment-identifier.info.required = true``, fills ``info.id`` with
    ``payment_identifier_id`` (or a freshly generated ``pay_`` id, reused across
    retries for idempotency). When the server advertised nothing, the
    ``extensions`` key is omitted entirely (no empty ``{}``). Mirrors rust
    ``PaymentExtensions::{echoing, requires_payment_identifier,
    with_payment_identifier_id, is_empty}``.

    The message version is negotiated from ``extra.transactionVersions``
    (scheme_exact_svm.md §1.5): the highest advertised version up to
    ``max_transaction_version`` (the highest the signer can sign; ``None``
    means version 1). Absent advertises ``[0]``. An empty list, an entry that
    is not the integer 0 or 1, or no version the signer can sign is refused
    with ``unsupported_transaction_version``. Version 1 carries the compute
    budget in its header instead of ComputeBudget instructions.
    """
    from solders.hash import Hash
    from solders.instruction import AccountMeta, Instruction
    from solders.pubkey import Pubkey

    from solana_pay_kit.protocols.x402.exact.splits import payment_legs, uses_split_terms

    legs = None
    if uses_split_terms(cast("dict[str, Any]", requirement)):
        try:
            legs = payment_legs(cast("dict[str, Any]", requirement))
        except ValueError as error:
            raise InvalidChallengeError(str(error)) from error

    req = cast("dict[str, object]", requirement)
    extra = _extra_of(requirement)

    # Only the x402 v2 ``PaymentRequirements`` fields are read (RULINGS X1):
    # a field a server adds (``currency``, ``recipient``, ``feePayerKey``, a
    # top-level ``tokenProgram``...) never overrides ``asset`` / ``payTo`` /
    # ``extra.feePayer``, because the server verifies against those.
    # ``network`` is a required PaymentRequirements field: an offer without
    # it is refused, never signed for a network the client would guess.
    if _str_field(req, "network") is None:
        raise InvalidChallengeError("solana_pay_kit: x402 offer is missing `network`")
    asset = _str_field(req, "asset")
    if asset is None:
        raise InvalidChallengeError("solana_pay_kit: x402 offer is missing `asset`")
    pay_to = x402_exact_pay_to(requirement)

    amount_raw = req.get("amount")
    if amount_raw is None:
        amount_raw = req.get("maxAmountRequired")
    try:
        amount = int(cast("str | int", amount_raw))
    except (TypeError, ValueError) as exc:
        raise InvalidChallengeError(f"solana_pay_kit: x402 offer has an invalid amount: {amount_raw!r}") from exc
    # Amount must fit an unsigned u64, matching rust ``amount.parse::<u64>()``
    # (client/exact/payment.rs:33-36). Reject out-of-range here rather than
    # deferring to a later ``int.to_bytes(8, ...)`` OverflowError.
    if amount < 0 or amount >= _U64_BOUND:
        raise InvalidChallengeError(f"solana_pay_kit: x402 offer has an invalid amount: {amount_raw!r}")

    # scheme_exact_svm.md "requires the following inside the `extra` field":
    # ``feePayer``, the sponsor that pays fees and signs last. Its signature
    # slot (account[0]) is left empty for the sponsor to fill.
    fee_payer = _str_field(extra, "feePayer")
    if fee_payer is None:
        raise InvalidChallengeError("solana_pay_kit: x402 offer is missing the required `extra.feePayer`")
    fee_payer_key = Pubkey.from_string(fee_payer)
    if fee_payer_key == signer.pubkey and legs is not None and any(leg.ata_creation_required for leg in legs):
        raise InvalidChallengeError("invalid_exact_svm_splits_invalid: payer-funded ATA creation is not authorized")

    try:
        version = txv1.negotiate(
            txv1.parse_transaction_versions(extra.get("transactionVersions"), field_name="extra.transactionVersions"),
            1 if max_transaction_version is None else max_transaction_version,
        )
    except txv1.TransactionVersionError as exc:
        raise InvalidChallengeError(f"unsupported_transaction_version: {exc}") from exc

    compute_unit_limit = (
        _COMPUTE_UNIT_LIMIT + (len(legs) - 1) * _SPLIT_COMPUTE_UNITS if legs is not None else _COMPUTE_UNIT_LIMIT
    )

    # Version 0 leads with the ComputeBudget pair the verifier checks by
    # index; version 1 carries the same budget in its header config.
    instructions: list[Any] = []
    if version == 0:
        instructions += [
            _compute_unit_limit_ix(Instruction, Pubkey, compute_unit_limit),
            _compute_unit_price_ix(Instruction, Pubkey, _COMPUTE_UNIT_PRICE),
        ]

    signer_pubkey = signer.pubkey
    recipient_key = Pubkey.from_string(pay_to)

    if is_native_sol(asset):
        if legs is not None:
            raise InvalidChallengeError("invalid_exact_svm_splits_invalid: SPL asset required")
        from solders.system_program import TransferParams, transfer

        instructions.append(
            transfer(TransferParams(from_pubkey=signer_pubkey, to_pubkey=recipient_key, lamports=amount))
        )
    else:
        token_program, decimals = await _resolve_mint(rpc, asset, extra)
        token_program_key = Pubkey.from_string(token_program)
        mint_key = Pubkey.from_string(asset)
        source_ata = Pubkey.from_string(derive_ata(str(signer_pubkey), asset, token_program))
        from solana_pay_kit.protocols.x402.exact.splits import PaymentLeg

        payment_legs_to_build = legs if legs is not None else [PaymentLeg(pay_to, amount, False)]
        associated_program = Pubkey.from_string("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
        marked = [leg for leg in payment_legs_to_build if leg.ata_creation_required]
        assert len(marked) <= 9
        existing = await _recipient_accounts_exist(rpc, marked, asset, token_program)
        assert len(existing) == len(marked)
        for leg, exists in zip(marked, existing, strict=True):
            if not exists:
                compute_unit_limit = min(_MAX_COMPUTE_UNITS, compute_unit_limit + _ATA_COMPUTE_UNITS)
                destination = Pubkey.from_string(derive_ata(leg.owner, asset, token_program))
                instructions.append(
                    Instruction(
                        associated_program,
                        b"\x01",
                        [
                            AccountMeta(fee_payer_key, True, True),
                            AccountMeta(destination, False, True),
                            AccountMeta(Pubkey.from_string(leg.owner), False, False),
                            AccountMeta(mint_key, False, False),
                            AccountMeta(Pubkey.default(), False, False),
                            AccountMeta(token_program_key, False, False),
                        ],
                    )
                )
        for leg in payment_legs_to_build:
            destination = Pubkey.from_string(derive_ata(leg.owner, asset, token_program))
            data = bytes([12]) + leg.amount.to_bytes(8, "little") + bytes([decimals])
            instructions.append(
                Instruction(
                    token_program_key,
                    data,
                    [
                        AccountMeta(source_ata, False, True),
                        AccountMeta(mint_key, False, False),
                        AccountMeta(destination, False, True),
                        AccountMeta(signer_pubkey, True, False),
                    ],
                )
            )

    if version == 0:
        instructions[0] = _compute_unit_limit_ix(Instruction, Pubkey, compute_unit_limit)

    # Always append exactly one Memo. Use the offer's memo when present, else a
    # random >=16-byte hex nonce so two otherwise-identical payments produce
    # distinct transactions. The verifier requires this slot for uniqueness.
    memo = _str_field(extra, "memo")
    if memo is None:
        memo = (memo_nonce or _default_memo_nonce)()
    instructions.append(Instruction(Pubkey.from_string(MEMO_PROGRAM), memo.encode("utf-8"), []))

    blockhash_str = _str_field(extra, "recentBlockhash")
    if blockhash_str is None:
        blockhash_str = await _resolve_blockhash(rpc, recent_blockhash_provider)
    blockhash = Hash.from_string(blockhash_str)

    config = None
    if version == 1:
        config = txv1.TransactionConfig(
            priority_fee=txv1.priority_fee_lamports(compute_unit_limit, _COMPUTE_UNIT_PRICE),
            compute_unit_limit=compute_unit_limit,
            loaded_accounts_data_size_limit=X402_LOADED_ACCOUNTS_DATA_SIZE_LIMIT,
        )
    tx_bytes = await build_partially_signed_transaction(
        instructions, fee_payer_key, blockhash, signer, version=version, config=config
    )

    # Derive the envelope-level resource BEFORE building the echoed ``accepted``
    # body, then strip the private resource-info key so the echo carries only
    # the offer's wire fields. The rust client echoes the offer verbatim via
    # ``to_accepted_value`` and the rust server's structural compare rejects any
    # extra top-level field; mirror that exactly.
    resource_info = _resource_info_of(req)
    accepted = {key: value for key, value in req.items() if key != _RESOURCE_INFO_KEY}

    encoded = base64.b64encode(tx_bytes).decode("ascii")
    payload: X402PayloadField = {"transaction": encoded}
    envelope: dict[str, object] = {
        "x402Version": X402_VERSION,
        "accepted": accepted,
        "payload": payload,
    }
    # Echo the offer's resource info at the envelope top level, mirroring rust
    # ``build_payment_header`` (payment.rs:131-138) which sets
    # ``resource: requirements.resource_info()``. Omit when the offer carries no
    # resource (rust ``skip_serializing_if = Option::is_none``).
    if resource_info is not None:
        envelope["resource"] = resource_info

    # Echo-and-append the v2 ``extensions`` object (x402 v2 §5.1.2). Echo the
    # server's advertised extensions verbatim (unknown keys preserved), fill the
    # required client-side payment-identifier.info.id when the server requires
    # it, and omit the key entirely when the server advertised nothing or the
    # echoed object is structurally empty. Mirrors rust ``build_payment_header``
    # (payment.rs:139-147) + ``PaymentExtensions`` helpers.
    extensions = echo_extensions(advertised_extensions)
    if requires_payment_identifier(extensions):
        payment_id = payment_identifier_id or generate_payment_identifier_id()
        extensions = with_payment_identifier_id(extensions, payment_id)
    if extensions is not None and not extensions_is_empty(extensions):
        envelope["extensions"] = extensions
    return cast("X402Envelope", envelope)


def _resource_info_of(req: Mapping[str, object]) -> dict[str, object] | None:
    """Build the canonical v2 ``resource`` object for the envelope top level.

    Mirrors rust ``PaymentRequirements::resource_info`` (types.rs:253-265):
    prefer the resource info stashed from the envelope-level v2 ``resource``
    (``_attach_envelope_resource``), then fall back to a per-offer top-level
    ``resource`` URL string with optional ``description``. Returns ``None`` when
    neither is present.
    """
    stashed = req.get(_RESOURCE_INFO_KEY)
    if isinstance(stashed, dict):
        return cast("dict[str, object]", stashed)
    url = _str_field(req, "resource")
    if url is None:
        return None
    info: dict[str, object] = {"url": url}
    description = _str_field(req, "description")
    if description is not None:
        info["description"] = description
    return info


async def _resolve_blockhash(
    rpc: Any,
    provider: Callable[[], Awaitable[str] | str] | None,
) -> str:
    if provider is not None:
        result = provider()
        if isinstance(result, str):
            return result
        return await result
    response = await rpc.get_latest_blockhash()
    value = getattr(response, "value", response)
    blockhash = getattr(value, "blockhash", value)
    return str(blockhash)


async def build_payment_header(
    signer: TransactionSigner,
    rpc: Any,
    requirement: X402AcceptsEntry,
    *,
    recent_blockhash_provider: Callable[[], Awaitable[str] | str] | None = None,
    memo_nonce: Callable[[], str] | None = None,
    advertised_extensions: dict[str, Any] | None = None,
    payment_identifier_id: str | None = None,
    max_transaction_version: int | None = None,
) -> str:
    """Build the standard-base64 ``PAYMENT-SIGNATURE`` header value.

    Wraps :func:`build_payment` and base64-encodes the
    :class:`~solana_pay_kit.protocols.x402.exact.types.X402Envelope` JSON. Mirrors rust
    ``build_payment_header``. ``advertised_extensions`` / ``payment_identifier_id``
    drive the v2 extensions echo-and-append (see :func:`build_payment`).
    """
    envelope = await build_payment(
        signer,
        rpc,
        requirement,
        recent_blockhash_provider=recent_blockhash_provider,
        memo_nonce=memo_nonce,
        advertised_extensions=advertised_extensions,
        payment_identifier_id=payment_identifier_id,
        max_transaction_version=max_transaction_version,
    )
    payload = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(payload).decode("ascii")


async def build_payment_header_legacy(
    signer: TransactionSigner,
    rpc: Any,
    requirement: X402AcceptsEntry,
    *,
    recent_blockhash_provider: Callable[[], Awaitable[str] | str] | None = None,
    memo_nonce: Callable[[], str] | None = None,
    max_transaction_version: int | None = None,
) -> str:
    """Build the legacy standard-base64 ``X-PAYMENT`` header value.

    The legacy wire is a SEPARATE shape from the canonical (v2) producer: the
    envelope is ``{x402Version: 1, scheme: "exact", network: <plain slug>,
    payload: {transaction}}`` with ``scheme`` and ``network`` as TOP-LEVEL
    siblings of ``payload`` and NO ``accepted`` object. The plain network slug
    (``solana`` / ``solana-devnet``) is derived from the offer's network via
    :func:`legacy_network_for_caip2`. Mirrors rust ``build_payment_header_v1``
    (rust/crates/x402/src/client/exact/payment.rs:153-170).

    The canonical (v2) producer (:func:`build_payment_header`) stays the
    default; emit this legacy shape only when the server's challenge declared
    the legacy version.
    """
    envelope = await build_payment(
        signer,
        rpc,
        requirement,
        recent_blockhash_provider=recent_blockhash_provider,
        memo_nonce=memo_nonce,
        max_transaction_version=max_transaction_version,
    )
    # The legacy envelope commits only to scheme + plain network, not an
    # ``accepted`` body. Reuse the signed transaction from the canonical build
    # and re-wrap it in the legacy top-level shape.
    payload_field = cast("dict[str, object]", envelope).get("payload")
    network_caip2 = _str_field(cast("dict[str, object]", requirement), "network")
    legacy_envelope: dict[str, object] = {
        "x402Version": X402_VERSION_V1,
        "scheme": EXACT_SCHEME,
        "network": legacy_network_for_caip2(network_caip2),
        "payload": payload_field,
    }
    encoded = json.dumps(legacy_envelope, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(encoded).decode("ascii")
