"""On-chain verification and settlement for the session intent.

Provides the standalone open-transaction verifier and the verifier-seam
factories the session server installs to validate client-submitted on-chain
activity.

Funding verification fails closed. Open and top-up credentials carry signed
transactions whose instructions are decoded and matched exactly to the payload
and challenge. The factory verifiers submit, confirm, and then compare the
authoritative on-chain channel account before local state changes.
"""

from __future__ import annotations

import asyncio
import base64
import struct
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, Protocol

from solana_keychain import TransactionSigner
from solders.hash import Hash  # type: ignore[import-untyped]
from solders.pubkey import Pubkey  # type: ignore[import-untyped]
from solders.signature import Signature  # type: ignore[import-untyped]

from solana_pay_kit._paycore.channel_hooks import (
    CHANNEL_V1_ACCOUNT_SIZE,
    ChannelDeployment,
    ChannelDeploymentError,
    ChannelVersion,
    decode_channel_hooks,
)
from solana_pay_kit._paycore.errors import PaymentError
from solana_pay_kit._paycore.paymentchannels import OPEN_SLOT_WINDOW, distribution_hash
from solana_pay_kit._paycore.rpc import PreflightRejectedError
from solana_pay_kit._paycore.solana import SYSTEM_PROGRAM, default_token_program_for_currency, resolve_mint
from solana_pay_kit._paycore.transaction import (
    SignatureCheckError,
    build_partially_signed_v0_transaction,
    verify_required_signatures,
)
from solana_pay_kit._paycore.txv1 import (
    DEFAULT_ACCEPTED_VERSIONS,
    TransactionV1,
    TransactionVersionError,
    check_envelope,
    check_v0_budget_caps,
    check_v1_budget_caps,
    populate,
    require_budget_prefix,
    signed_message_bytes,
)
from solana_pay_kit._paycore.txv1 import decode_transaction as decode_any_transaction
from solana_pay_kit.protocols.mpp._paymentchannels import (
    PROGRAM_ID,
    Distribution,
    OpenChannelParams,
    TopUpParams,
    build_distribute_instruction,
    build_open_instruction,
    build_settle_and_seal_instructions,
    build_top_up_instruction,
    find_channel_pda,
)
from solana_pay_kit.protocols.mpp.intents.session import OpenPayload, TopUpPayload
from solana_pay_kit.protocols.mpp.server.session_store import PendingSettlement
from solana_pay_kit.protocols.programs.paymentchannels.types.channel_status import ChannelStatus

if TYPE_CHECKING:
    from solana_pay_kit.protocols.mpp.server.session import SessionConfig, SessionOpenContext, Split
    from solana_pay_kit.protocols.mpp.server.session_store import ChannelState

__all__ = [
    "VerifyOpenTxExpected",
    "VerifyOpenTxResult",
    "cosign_and_broadcast_open",
    "settle_and_seal_channel",
    "verify_open_tx",
    "new_open_tx_verifier",
    "new_top_up_tx_verifier",
    "top_up_replay_key",
    "confirm_transaction_signature",
    "is_placeholder_signature",
]


class RpcClient(Protocol):
    """Minimal RPC seam used for the optional on-chain liveness check and the
    settle-at-close broadcast.

    ``get_signature_statuses`` returns the per-signature status list (each entry
    is a status dict with an ``err`` field, or ``None`` when unknown);
    ``get_latest_blockhash`` / ``send_raw_transaction`` back the settle path."""

    async def get_signature_statuses(self, signatures: list[str]) -> list[dict | None]: ...

    async def get_latest_blockhash(self, commitment: str = ...) -> Any: ...

    async def send_raw_transaction(self, raw_tx: bytes) -> Any: ...


#: A verifier seam installed on the session config: validates a payload (open
#: or top-up) and raises on rejection. The open verifier also receives the
#: challenged :class:`~solana_pay_kit.protocols.mpp.server.session.SessionOpenContext`
#: so the transaction's recentBlockhash is bound to the challenge pre-broadcast.
OpenTxVerifier = Callable[[OpenPayload, "SessionOpenContext"], Awaitable[None]]
TopUpTxVerifier = Callable[[TopUpPayload], Awaitable[None]]


class OpenVerifierConfig(Protocol):
    """The subset of the session config :func:`new_open_tx_verifier` reads:
    the challenge currency/network/recipient, minimum deposit, and optional
    payment-channels program override."""

    currency: str
    network: str
    recipient: str
    minimum_deposit: int | None
    channel_program: str
    token_program: str | None
    grace_period_seconds: int | None
    fee_payer: bool
    fee_payer_key: str | None
    splits: list[Split]

    def channel_deployment(self) -> ChannelDeployment: ...


@dataclass
class VerifyOpenTxExpected:
    """The challenge-side values a client-submitted open transaction is
    validated against."""

    authorized_signer: str
    currency: str
    recipient: str
    network: str
    minimum_deposit: int | None = None
    mint: str = ""
    fee_payer: str = ""
    rent_payer: str = ""
    token_program: str = ""
    grace_period_seconds: int | None = None
    program_id: Pubkey | None = None
    # The challenged ``methodDetails.recentBlockhash`` (base58). REQUIRED: the
    # compiled open transaction must use exactly this blockhash, proving it was
    # built for this challenge and not replayed from an older one.
    recent_blockhash: str = ""
    # Transaction versions the server accepts (``SessionConfig.transaction_versions``).
    accepted_versions: tuple[int, ...] = DEFAULT_ACCEPTED_VERSIONS
    # The channel profile the open must use. ``None`` is the V1 profile at
    # ``program_id``; a V2 server always sets it (:func:`open_tx_expected`),
    # so the open must be ``openWithHooks`` committing exactly its hooks.
    deployment: ChannelDeployment | None = None

    def channel_deployment(self) -> ChannelDeployment:
        """The profile the open is verified against."""
        program_id = self.program_id if self.program_id is not None else PROGRAM_ID
        if self.deployment is None:
            return ChannelDeployment(program_id=program_id, version=ChannelVersion.V1)
        if self.deployment.program_id != program_id:
            raise ValueError("expected program_id does not match the channel deployment")
        return self.deployment


@dataclass
class VerifyOpenTxResult:
    """The channel facts extracted from a verified open transaction."""

    channel_id: str
    deposit: int
    grace_period: int
    salt: int
    # open_slot is the slot stamped into the open instruction (a channel PDA
    # seed). The caller propagates it onto the payload so the store persists
    # it (needed to re-derive the PDA and later reclaim the channel rent).
    open_slot: int
    # payer is the channel funder (open instruction slot 0). The caller
    # propagates it onto the payload so settle-at-close refunds the unspent
    # balance to the opener's ATA, not the recipient's.
    payer: str


def is_placeholder_signature(signature: str) -> bool:
    """Report whether ``signature`` is the pending placeholder produced by the
    server-completed open flow (an empty string or a run of 40+ ``'1'``
    characters, the base58 encoding of the all-ones marker)."""
    if signature == "":
        return True
    if len(signature) < 40:
        return False
    return signature.count("1") == len(signature)


def _reject_address_lookup_tables(message: Any) -> None:
    """Reject a v0 message that references address lookup tables (ALTs).

    SECURITY: ``verify_open_tx`` validates the open instruction's accounts
    against the message's STATIC ``account_keys`` (payer, rentPayer, payee, mint,
    authorizedSigner, channel) and re-derives the channel PDA from them. A
    versioned transaction may instead resolve some account indices through an
    address lookup table, whose contents are NOT in the transaction and cannot be
    seen here. An attacker could hide the real rentPayer / payee / mint behind an
    ALT so the slot-based guards inspect the wrong (or out-of-range) keys, while
    the operator co-signs as fee payer and broadcasts. Reject any ALT use up
    front, mirroring the charge pre-broadcast verifier
    (``server/_tx_decode.py`` / ``server/_verify.py``).
    """
    if getattr(message, "address_table_lookups", None):
        raise PaymentError(
            "v0 transactions with address lookup tables are not supported",
            code="invalid-payload",
        )


def _decode_transaction(transaction_b64: str) -> tuple[bytes, Any, list[str], list, list[Signature]]:
    """Decode a base64 (legacy or v0) transaction into ``(account_keys,
    instructions, signatures)`` as base58 strings / compiled-instruction
    objects.

    ``VersionedTransaction.from_bytes`` dispatches on the message-version
    prefix, so a pre-cutover client's legacy wire decodes alongside v0. A v0
    transaction that references address lookup tables is rejected: the open
    verifier only sees the static account keys, so an ALT could hide the
    accounts it validates. See :func:`_reject_address_lookup_tables`.
    """
    raw = base64.b64decode(transaction_b64, validate=True)
    vtx = decode_any_transaction(raw)
    message = vtx.message
    _reject_address_lookup_tables(message)
    account_keys = [str(key) for key in message.account_keys]
    instructions = list(message.instructions)
    return raw, message, account_keys, instructions, list(vtx.signatures)


def top_up_transaction_signature(transaction_b64: str) -> str | None:
    """Best-effort signature (transaction id) of a base64 top-up transaction.

    The dedupe key for exactly-once deposit crediting. Returns ``None`` when
    the payload is not a decodable wire transaction — the mandatory top-up
    verifier rejects those before any state changes, so dedupe never needs a
    key for them.
    """
    try:
        _, _, _, _, signatures = _decode_transaction(transaction_b64)
    except Exception:
        return None
    if not signatures:
        return None
    return str(signatures[0])


async def top_up_replay_key(payload: TopUpPayload, state: ChannelState, config: OpenVerifierConfig) -> str | None:
    """The exactly-once crediting key of a top-up: the id of the transaction
    that is broadcast.

    A sponsored top-up arrives with the sponsor's slot 0 empty, so its id
    exists only after the server verifies and co-signs it; keying on the
    client's empty slot would make every later sponsored top-up look like a
    replay of the first. ``None`` for an undecodable payload, which the
    mandatory verifier refuses before any state changes.
    """
    client_signature = top_up_transaction_signature(payload.transaction)
    if client_signature is None or client_signature != str(Signature.default()):
        return client_signature
    prepared = await prepare_topup_transaction(payload, state, config)
    landed = str(prepared.signatures[0])
    if landed == str(Signature.default()):
        raise PaymentError("top-up transaction id is missing after co-signing", code="invalid-payload")
    return landed


def _verify_signers(raw: bytes, what: str, *, unsigned: Pubkey | None = None) -> None:
    """Refuse ``raw`` unless every required signer has signed it.

    See :func:`~solana_pay_kit._paycore.transaction.verify_required_signatures`:
    the signature count must equal ``num_required_signatures`` and every slot
    but ``unsigned``'s placeholder must verify.
    """
    try:
        verify_required_signatures(decode_any_transaction(raw), unsigned=unsigned)
    except SignatureCheckError as exc:
        raise PaymentError(f"{what} transaction signature verification failed: {exc}", code="invalid-payload") from exc
    except Exception as exc:  # noqa: BLE001
        raise PaymentError(f"could not decode {what} transaction: {exc}", code="invalid-payload") from exc


def _signed_message_bytes(message: Any) -> bytes:
    """Return the exact bytes covered by signatures: ``0x80`` prefix + body
    for v0, the bare message for legacy."""
    return signed_message_bytes(message)


async def verify_open_tx(
    expected: VerifyOpenTxExpected,
    payload: OpenPayload,
    rpc_client: RpcClient | None,
) -> VerifyOpenTxResult:
    """Decode and validate a client-submitted payment-channel open transaction
    against the session challenge.

    Both legacy and v0 transaction encodings are accepted. The compiled
    message must use the challenged ``expected.recent_blockhash``, the embedded
    open instruction must target the configured payment-channels program, the
    payee must equal the challenge recipient, the mint must match the challenge
    currency/network, the authorizedSigner (slot 4) must match the payload, the
    rentPayer (slot 1) must equal the expected operator, the deposit must be
    positive and satisfy the advertised minimum, and the channel account must equal the PDA
    re-derived from the instruction's own seeds.

    ``expected.operator`` is the expected rentPayer (the operator while
    gasless) and is REQUIRED: rentPayer is a security boundary, so an empty/None
    operator raises ``ValueError`` rather than letting a standalone verifier
    accept an open without proving the slot-1 rentPayer.

    When the payload carries a non-placeholder signature, it must equal the
    transaction's own fee-payer signature. If ``rpc_client`` is non-None, that
    bound signature is additionally confirmed on-chain; ``None`` skips the
    liveness check (structural validation only).

    Raises:
        ValueError: if ``expected.operator`` is empty/None.
    """
    if not expected.fee_payer or not expected.rent_payer:
        raise ValueError("feePayer and rentPayer are required to verify an open transaction")
    if not expected.recent_blockhash:
        raise ValueError("the challenged recentBlockhash is required to verify an open transaction")
    if not payload.transaction:
        raise PaymentError(
            "openPayload.transaction is required for open verification",
            code="invalid-payload",
        )

    try:
        raw, message, account_keys, instructions, signatures = _decode_transaction(payload.transaction)
    except PaymentError:
        # Already a structured rejection (e.g. the address-lookup-table guard);
        # surface it verbatim rather than wrapping it as a generic decode error.
        raise
    except Exception as exc:
        raise PaymentError(f"decode open transaction: {exc}", code="invalid-payload") from exc

    # Envelope: an accepted version, static accounts, the version's size
    # limit, then the compute budget (version-1 header or version-0
    # ComputeBudget prefix) against the charge caps.
    check_session_transaction_policy(raw, expected.accepted_versions, sponsored=expected.fee_payer != payload.payer)

    # The compiled message must use the challenged ``recentBlockhash``: it
    # proves the transaction was built for this challenge, not replayed from
    # an older one the server never authorized. Rejected before broadcast.
    if str(message.recent_blockhash) != expected.recent_blockhash:
        raise PaymentError(
            "open transaction does not use the challenged recentBlockhash",
            code="invalid-payload",
        )

    deployment = expected.channel_deployment()
    program_id = deployment.program_id
    expected_mint = expected.mint or resolve_mint(expected.currency, expected.network)
    if not expected_mint:
        raise PaymentError(
            f"could not resolve mint from currency {expected.currency!r}",
            code="invalid-payload",
        )

    def account_at(indices: list[int], slot: int, label: str) -> Pubkey:
        if slot >= len(indices) or indices[slot] >= len(account_keys):
            raise PaymentError(
                f"open instruction is missing the {label} account at slot {slot}",
                code="invalid-payload",
            )
        return Pubkey.from_string(account_keys[indices[slot]])

    if not account_keys or account_keys[0] != expected.fee_payer:
        raise PaymentError("transaction fee payer does not match the challenge policy", code="invalid-payload")

    open_ix = None
    compute_budget_program = "ComputeBudget111111111111111111111111111111"
    for ix in instructions:
        program_index = int(ix.program_id_index)
        if program_index >= len(account_keys):
            raise PaymentError("instruction program index is out of bounds", code="invalid-payload")
        instruction_program = account_keys[program_index]
        if instruction_program == compute_budget_program:
            continue
        if instruction_program != str(program_id):
            raise PaymentError("open transaction contains an unexpected instruction", code="invalid-payload")
        data = bytes(ix.data)
        # The configured profile fixes the tag: a V2 server never falls back
        # to verifying a V1 open, and a V1 server never accepts openWithHooks.
        if len(data) < 1 or data[0] != deployment.open_discriminator or open_ix is not None:
            raise PaymentError("open transaction must contain exactly one open instruction", code="invalid-payload")
        open_ix = ix
    if open_ix is None:
        raise PaymentError("no payment-channels open instruction found", code="invalid-payload")

    # Open instruction account layout after the rentPayer (+1) shift:
    # 0 payer, 1 rentPayer, 2 payee, 3 mint, 4 authorizedSigner, 5 channel,
    # 6 payerTokenAccount, 7 channelTokenAccount, 8 tokenProgram, ...
    # rentPayer (slot 1) is pinned to the operator / fee payer.
    accounts = [int(i) for i in open_ix.accounts]
    if len(accounts) < 9:
        raise PaymentError(
            f"open instruction has too few accounts ({len(accounts)})",
            code="invalid-payload",
        )
    payer = account_at(accounts, 0, "payer")
    rent_payer = account_at(accounts, 1, "rentPayer")
    payee = account_at(accounts, 2, "payee")
    mint = account_at(accounts, 3, "mint")
    authorized_signer = account_at(accounts, 4, "authorizedSigner")
    channel = account_at(accounts, 5, "channel")
    token_program = account_at(accounts, 8, "tokenProgram")

    if str(payer) != payload.payer:
        raise PaymentError(f"open payer {payer} != payload payer {payload.payer}", code="invalid-payload")

    if str(payee) != expected.recipient:
        raise PaymentError(f"open payee {payee} != expected recipient {expected.recipient}", code="invalid-payload")
    if str(mint) != expected_mint:
        raise PaymentError(f"open mint {mint} != expected mint {expected_mint}", code="invalid-payload")
    if str(authorized_signer) != expected.authorized_signer:
        raise PaymentError(
            f"open authorizedSigner {authorized_signer} != expected {expected.authorized_signer}",
            code="invalid-payload",
        )
    if str(rent_payer) != expected.rent_payer:
        raise PaymentError(
            f"open rentPayer {rent_payer} != expected {expected.rent_payer}",
            code="invalid-payload",
        )
    if str(token_program) != expected.token_program:
        raise PaymentError("open tokenProgram does not match the challenge", code="invalid-payload")

    # Instruction data:
    # [discriminator u8][salt u64][deposit u64][grace u32][openSlot u64][recipients].
    data = bytes(open_ix.data)
    if len(data) < 1 + 8 + 8 + 4 + 8:
        raise PaymentError(f"open instruction data too short ({len(data)} bytes)", code="invalid-payload")
    salt = struct.unpack_from("<Q", data, 1)[0]
    deposit = struct.unpack_from("<Q", data, 9)[0]
    grace_period = struct.unpack_from("<I", data, 17)[0]
    open_slot = struct.unpack_from("<Q", data, 21)[0]

    if deposit == 0:
        raise PaymentError("open deposit must be greater than zero", code="invalid-payload")
    if expected.minimum_deposit is not None and deposit < expected.minimum_deposit:
        raise PaymentError("open deposit is below minimumDeposit", code="invalid-payload")
    if deposit != payload.deposit_base_units():
        raise PaymentError("transaction deposit does not match depositAmount", code="invalid-payload")
    if salt != payload.salt:
        raise PaymentError("transaction salt does not match payload salt", code="invalid-payload")
    if grace_period != payload.grace_period_seconds:
        raise PaymentError("transaction grace period does not match gracePeriodSeconds", code="invalid-payload")
    if expected.grace_period_seconds is not None and grace_period != expected.grace_period_seconds:
        raise PaymentError("open gracePeriodSeconds does not match the challenge", code="invalid-payload")
    if open_slot != payload.open_slot:
        raise PaymentError("transaction open slot does not match openSlot", code="invalid-payload")

    # Re-derive the channel PDA from the instruction's own seeds.
    derived_channel, _ = find_channel_pda(payer, payee, mint, authorized_signer, salt, open_slot, program_id)
    if derived_channel != channel:
        raise PaymentError(f"open channel PDA {channel} != derived {derived_channel}", code="invalid-payload")
    if payload.channel_id != str(channel):
        raise PaymentError(
            f"openPayload.channelId {payload.channel_id} != transaction channel {channel}",
            code="invalid-payload",
        )
    v1_instruction = build_open_instruction(
        OpenChannelParams(
            payer=payer,
            rent_payer=rent_payer,
            payee=payee,
            mint=mint,
            authorized_signer=authorized_signer,
            salt=salt,
            deposit=deposit,
            grace_period=grace_period,
            open_slot=open_slot,
            recipients=[
                Distribution(recipient=Pubkey.from_string(split.recipient), bps=split.share_bps)
                for split in payload.distribution_splits
            ],
            token_program=token_program,
            program_id=program_id,
        )
    )
    # A V2 open is rebuilt byte for byte from the server's own hook policy:
    # the compact configuration and the funding bundle must be exactly the
    # ones the merchant advertised.
    expected_instruction = deployment.open_instruction(v1_instruction, channel)
    actual_accounts = [Pubkey.from_string(account_keys[index]) for index in accounts]
    if actual_accounts != [meta.pubkey for meta in expected_instruction.accounts] or bytes(open_ix.data) != bytes(
        expected_instruction.data
    ):
        raise PaymentError("open instruction does not exactly match the declared channel terms", code="invalid-payload")
    # Privileges after the instruction allowlist, so an unexpected
    # instruction is reported as one rather than by the accounts it adds.
    verify_channel_privileges(message, expected_instruction, Pubkey.from_string(expected.fee_payer))

    required_signers = account_keys[: int(message.header.num_required_signatures)]
    try:
        payer_index = required_signers.index(str(payer))
    except ValueError as exc:
        raise PaymentError("channel payer is not a required transaction signer", code="invalid-payload") from exc
    if payer_index >= len(signatures) or signatures[payer_index] == Signature.default():
        raise PaymentError("channel payer signature is missing", code="invalid-payload")
    if not signatures[payer_index].verify(payer, _signed_message_bytes(message)):
        raise PaymentError("channel payer signature is invalid", code="invalid-payload")
    # Every other required signer must have signed too; only the advertised
    # fee payer's slot may still be empty, for the server to co-sign.
    _verify_signers(raw, "open", unsigned=Pubkey.from_string(expected.fee_payer) if expected.fee_payer else None)

    return VerifyOpenTxResult(
        channel_id=str(channel),
        deposit=deposit,
        grace_period=grace_period,
        salt=salt,
        open_slot=open_slot,
        payer=str(payer),
    )


#: Compute caps for session open and top-up transactions: the MPP charge
#: policy (``mpp::server::charge`` in the Rust kit).
SESSION_MAX_COMPUTE_UNIT_LIMIT = 200_000
SESSION_MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS = 5_000_000
SESSION_MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED = 10_000


def check_session_transaction_policy(raw: bytes, accepted_versions: tuple[int, ...], *, sponsored: bool) -> None:
    """Admit a session open or top-up transaction's envelope and budget.

    The version must be accepted (a legacy message never is), the message
    must use static accounts and fit its version's limits, and the compute
    budget (version-1 header config, or the version-0 ComputeBudget prefix)
    must stay within the caps, the price cap lower when the server sponsors
    fees. Mirrors the envelope half of the Rust ``prepare_open_transaction``.
    """
    try:
        tx = decode_any_transaction(raw)
    except Exception as exc:
        raise PaymentError(f"decode session transaction: {exc}", code="invalid-payload") from exc
    price_cap = (
        SESSION_MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED
        if sponsored
        else SESSION_MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS
    )
    try:
        check_envelope(tx, accepted_versions, allow_legacy=False)
        check_v1_budget_caps(tx.message, SESSION_MAX_COMPUTE_UNIT_LIMIT, price_cap)
        declared = check_v0_budget_caps(tx.message, SESSION_MAX_COMPUTE_UNIT_LIMIT, price_cap)
        if declared is not None:
            require_budget_prefix(tx.message, declared)
    except TransactionVersionError as exc:
        raise PaymentError(str(exc), code="invalid-payload") from exc


def verify_channel_privileges(message: Any, expected: Any, fee_payer: Pubkey) -> None:
    """Every account's signer and writable flags are exactly what the fee
    payer and the expected channel instruction need, so the message grants
    no account a privilege the open or top-up does not use."""
    header = message.header
    keys = list(message.account_keys)
    required = int(header.num_required_signatures)
    writable_signed = max(required - int(header.num_readonly_signed_accounts), 0)
    writable_unsigned_end = max(len(keys) - int(header.num_readonly_unsigned_accounts), 0)
    for index, key in enumerate(keys):
        signer = index < required
        writable = index < writable_signed if signer else index < writable_unsigned_end
        expected_signer = key == fee_payer or any(m.pubkey == key and m.is_signer for m in expected.accounts)
        expected_writable = key == fee_payer or any(m.pubkey == key and m.is_writable for m in expected.accounts)
        if signer != expected_signer or writable != expected_writable:
            raise PaymentError(
                "channel transaction account privileges do not match committed policy",
                code="invalid-payload",
            )


async def cosign_session_transaction(raw: bytes, fee_payer_signer: TransactionSigner) -> bytes:
    """Fill the fee payer's (slot 0) signature on a client-signed session
    transaction, in memory, for every transaction version. The caller has
    already verified the client's signatures and that slot 0 is this key.

    Version 0 goes through ``sign_transaction`` so transaction-only signers
    (remote backends that refuse arbitrary messages) keep working; solders
    cannot represent version 1, so it signs the exact message bytes."""
    tx = decode_any_transaction(raw)
    keys = list(tx.message.account_keys)
    if not keys or keys[0] != fee_payer_signer.pubkey:
        raise PaymentError("session fee payer is not the transaction fee payer", code="invalid-payload")
    if not isinstance(tx, TransactionV1):
        signed = await fee_payer_signer.sign_transaction(tx)
        return bytes(signed.transaction)
    signature = await fee_payer_signer.sign_message(signed_message_bytes(tx.message))
    signatures = list(tx.signatures)
    signatures[0] = signature if isinstance(signature, Signature) else Signature.from_bytes(bytes(signature))
    return bytes(populate(tx.message, signatures))


def open_tx_expected(config: OpenVerifierConfig, payload: OpenPayload, recent_blockhash: str) -> VerifyOpenTxExpected:
    """The challenge-side values a session server binds an ``open``
    transaction to: its fee payer and rent payer (the sponsor, or the payer
    when client-paid), payee, mint, token program, grace period, minimum
    deposit, channel program, accepted versions and the challenged
    ``recentBlockhash``."""
    fee_payer = config.fee_payer_key if config.fee_payer else payload.payer
    if not fee_payer:
        raise PaymentError("feePayerKey is required when feePayer is true", code="invalid-config")
    token_program = config.token_program or default_token_program_for_currency(config.currency, config.network)
    versions = getattr(config, "transaction_versions", None)
    deployment = config.channel_deployment()
    return VerifyOpenTxExpected(
        authorized_signer=payload.authorized_signer,
        currency=config.currency,
        minimum_deposit=config.minimum_deposit,
        network=config.network,
        fee_payer=fee_payer,
        rent_payer=fee_payer,
        token_program=token_program,
        grace_period_seconds=config.grace_period_seconds,
        program_id=deployment.program_id,
        recipient=config.recipient,
        recent_blockhash=recent_blockhash,
        accepted_versions=tuple(sorted(set(versions))) if versions is not None else DEFAULT_ACCEPTED_VERSIONS,
        deployment=deployment,
    )


def new_open_tx_verifier(
    config: OpenVerifierConfig,
    rpc_client: RpcClient | None,
    *,
    fee_payer_signer: TransactionSigner | None = None,
) -> OpenTxVerifier:
    """Return the on-chain open verifier to install on the session config.

    When the open payload carries a transaction, it is structurally validated
    against the challenge via :func:`verify_open_tx` (with an on-chain liveness
    check when ``rpc_client`` is non-None), including that the compiled message
    uses the challenged ``recentBlockhash`` carried on the
    :class:`~solana_pay_kit.protocols.mpp.server.session.SessionOpenContext` —
    rejected before broadcast. When the payload carries only a confirmation
    signature, ``rpc_client`` is required and the signature is confirmed
    on-chain via ``getSignatureStatuses``.
    """

    async def verifier(payload: OpenPayload, context: SessionOpenContext) -> None:
        if rpc_client is None:
            raise PaymentError(
                "open verification requires an RPC client",
                code="invalid-payload",
            )
        expected = open_tx_expected(config, payload, context.recent_blockhash)
        deployment = expected.channel_deployment()
        fee_payer = expected.fee_payer
        verified = await verify_open_tx(expected, payload, None)
        # A broadcast rejection is not authoritative: a retry of an open whose
        # first submission landed (response lost, or the store write after it
        # failed) dies at preflight with "already processed". The confirmed
        # channel account is authoritative — it matches the verified open
        # params only if this exact open succeeded — so a full field match
        # below is treated as success regardless of what the broadcast said.
        # Mirrors the Rust open retry-idempotency fix.
        broadcast_error: Exception | None = None
        if config.fee_payer:
            if fee_payer_signer is None:
                raise PaymentError("fee-payer signing requires a configured signer", code="invalid-config")
            try:
                await cosign_and_broadcast_open(payload, fee_payer=fee_payer_signer, rpc=rpc_client)
            except Exception as exc:  # noqa: BLE001 — resolved against the confirmed account below
                broadcast_error = exc
        else:
            raw = base64.b64decode(payload.transaction, validate=True)
            try:
                sent = await rpc_client.send_raw_transaction(raw)
                await confirm_transaction_signature(rpc_client, str(sent.value), "open")
            except Exception as exc:  # noqa: BLE001 — resolved against the confirmed account below
                broadcast_error = exc
        try:
            await _verify_channel_account(
                rpc_client,
                verified.channel_id,
                deployment=deployment,
                expected={
                    "authorized_signer": payload.authorized_signer,
                    "deposit": verified.deposit,
                    "grace_period": payload.grace_period_seconds,
                    "mint": expected.mint or resolve_mint(config.currency, config.network),
                    "open_slot": payload.open_slot,
                    "payee": config.recipient,
                    "payer": payload.payer,
                    "rent_payer": fee_payer,
                    "salt": payload.salt,
                    # The PDA seeds omit the distribution: a channel the client
                    # opened earlier at this address with its own splits would
                    # match every other field after an "already in use" broadcast.
                    "distribution_hash": distribution_hash(
                        [Distribution(recipient=Pubkey.from_string(s.recipient), bps=s.bps) for s in config.splits]
                    ),
                },
            )
        except Exception as verify_error:
            # Anything short of a full field match keeps the broadcast
            # failure authoritative.
            if broadcast_error is not None:
                raise broadcast_error from verify_error
            raise

    return verifier


@dataclass
class PreparedTopUp:
    """A verified top-up transaction, co-signed when the channel is sponsored."""

    raw: bytes
    amount: int
    signatures: list[Signature]


async def prepare_topup_transaction(
    payload: TopUpPayload,
    state: ChannelState,
    config: OpenVerifierConfig,
) -> PreparedTopUp:
    """Every check a session server makes on a ``topUp`` transaction before
    it broadcasts, in the Rust ``prepare_topup_transaction`` order: an
    accepted version and budget, the fee payer the stored channel implies
    (its rent payer when sponsored, else the payer), exactly the top-up
    instruction for ``additionalAmount`` with matching privileges, and the
    client's signatures. A sponsored top-up is co-signed in memory.
    """
    try:
        amount = int(payload.additional_amount)
    except ValueError as exc:
        raise PaymentError("invalid additionalAmount", code="invalid-payload") from exc
    payer = Pubkey.from_string(state.payer)
    fee_payer_signer: TransactionSigner | None = getattr(config, "fee_payer_signer", None)
    if fee_payer_signer is not None and fee_payer_signer.pubkey == payer:
        raise PaymentError("payment-channel payer must differ from the sponsored fee payer", code="invalid-payload")
    channel = Pubkey.from_string(payload.channel_id)
    mint_address = resolve_mint(config.currency, config.network)
    if not mint_address:
        raise PaymentError("could not resolve top-up mint", code="invalid-config")
    token_program = Pubkey.from_string(
        config.token_program or default_token_program_for_currency(config.currency, config.network)
    )
    deployment = config.channel_deployment()
    program_id = deployment.program_id
    # A V2 channel funds through topUpWithHooks (11) with the same funding
    # bundle its open committed; a plain V1 topUp would skip the hook.
    expected = deployment.top_up_instruction(
        build_top_up_instruction(
            TopUpParams(
                payer=payer,
                channel=channel,
                mint=Pubkey.from_string(mint_address),
                amount=amount,
                token_program=token_program,
                program_id=program_id,
            ),
        ),
        channel,
    )
    try:
        raw = base64.b64decode(payload.transaction, validate=True)
        tx = decode_any_transaction(raw)
    except Exception as exc:
        raise PaymentError(f"decode top-up transaction: {exc}", code="invalid-payload") from exc
    message = tx.message
    stored_rent_payer = Pubkey.from_string(state.rent_payer or state.payer)
    signer: TransactionSigner | None
    if fee_payer_signer is not None and fee_payer_signer.pubkey == stored_rent_payer:
        signer = fee_payer_signer
    elif stored_rent_payer == payer:
        signer = None
    elif fee_payer_signer is not None:
        raise PaymentError("configured session fee payer does not match the channel rentPayer", code="invalid-payload")
    else:
        raise PaymentError("sponsored session top-up requires the channel fee-payer signer", code="invalid-payload")
    expected_fee_payer = signer.pubkey if signer is not None else payer
    versions = getattr(config, "transaction_versions", None)
    accepted = tuple(sorted(set(versions))) if versions is not None else DEFAULT_ACCEPTED_VERSIONS
    check_session_transaction_policy(raw, accepted, sponsored=signer is not None)
    keys = list(message.account_keys)
    if not keys or keys[0] != expected_fee_payer:
        raise PaymentError("top-up transaction fee payer does not match the challenge policy", code="invalid-payload")
    expected_accounts = [meta.pubkey for meta in expected.accounts]
    found = False
    for ix in message.instructions:
        index = int(ix.program_id_index)
        if index >= len(keys):
            raise PaymentError("top-up program index out of range", code="invalid-payload")
        program = keys[index]
        if program == _COMPUTE_BUDGET_PROGRAM:
            continue
        accounts = []
        for account in ix.accounts:
            if int(account) >= len(keys):
                raise PaymentError("top-up account index out of range", code="invalid-payload")
            accounts.append(keys[int(account)])
        data = bytes(ix.data)
        if found or program != program_id or data[:1] != bytes(expected.data)[:1]:
            raise PaymentError("top-up transaction contains an unexpected instruction", code="invalid-payload")
        if accounts != expected_accounts:
            raise PaymentError("top-up transaction accounts do not match the stored channel", code="invalid-payload")
        if data != bytes(expected.data):
            raise PaymentError("top-up transaction amount does not match additionalAmount", code="invalid-payload")
        found = True
    if not found:
        raise PaymentError("top-up instruction not found", code="invalid-payload")
    verify_channel_privileges(message, expected, expected_fee_payer)
    _verify_signers(raw, "top-up", unsigned=expected_fee_payer if signer is not None else None)
    if signer is not None:
        raw = await cosign_session_transaction(raw, signer)
    return PreparedTopUp(raw=raw, amount=amount, signatures=list(decode_any_transaction(raw).signatures))


_COMPUTE_BUDGET_PROGRAM = Pubkey.from_string("ComputeBudget111111111111111111111111111111")


def new_top_up_tx_verifier(
    config: OpenVerifierConfig,
    store: Any,
    rpc_client: RpcClient | None,
) -> TopUpTxVerifier:
    """Return the on-chain top-up verifier to install on the session config: it
    confirms the top-up transaction signature on-chain via
    ``getSignatureStatuses``.

    The verifier fails closed without RPC and validates the exact top-up
    instruction, signature, confirmation, and resulting deposit.
    """

    async def verifier(payload: TopUpPayload) -> None:
        if rpc_client is None:
            raise PaymentError("top-up verification requires an RPC client", code="invalid-payload")
        state = await store.get_channel(payload.channel_id)
        if state is None:
            raise PaymentError(f"channel {payload.channel_id} not found", code="invalid-payload")
        amount = int(payload.additional_amount)
        deployment = config.channel_deployment()
        prepared = await prepare_topup_transaction(payload, state, config)
        raw = prepared.raw
        signatures = prepared.signatures
        try:
            sent = await rpc_client.send_raw_transaction(raw)
            signature = str(sent.value)
        except Exception:  # noqa: BLE001 — resolved against the landed signature below
            # A duplicate of an already-landed top-up dies at preflight with
            # "already processed". The signature identifies this exact
            # verified transaction — an unrelated top-up cannot satisfy it —
            # so a landed clean status means escrow was funded by the first
            # submission; the post-confirm deposit re-check and the mutator's
            # signature dedupe decide whether it was already credited. A
            # landed-but-FAILED transaction (err set) keeps the broadcast
            # failure authoritative. Mirrors the TS submitTopUpTx rescue.
            if not signatures:
                raise
            landed = str(signatures[0])
            statuses = await rpc_client.get_signature_statuses([landed])
            status = statuses[0] if statuses else None
            if status is None or status.get("err") is not None:
                raise
            signature = landed
        # A confirmed top-up can still be forked out: credit only a finalized
        # signature, against finalized channel state no older than its slot.
        # Concurrent top-ups may raise the deposit further, so require >=.
        slot = await confirm_transaction_signature(
            rpc_client, signature, "top-up", commitment="finalized", timeout_seconds=60.0
        )
        if slot is None:
            raise PaymentError("finalized top-up status carried no slot", code="transaction-not-confirmed")
        if amount > _U64_MAX - state.deposit:
            raise PaymentError("top-up deposit overflows u64", code="invalid-payload")
        await _verify_channel_account(
            rpc_client,
            state.channel_id,
            deployment=deployment,
            expected={},
            commitment="finalized",
            min_context_slot=slot,
            minimum_deposit=state.deposit + amount,
        )

    return verifier


_U64_MAX = (1 << 64) - 1
#: How long a slot-pinned channel read waits for a lagging RPC node.
_SLOT_PINNED_READ_TIMEOUT_SECONDS = 30.0
_SLOT_PINNED_READ_POLL_SECONDS = 1.0


async def _verify_channel_account(
    rpc_client: Any,
    channel_id: str,
    *,
    deployment: ChannelDeployment,
    expected: dict[str, Any],
    commitment: Literal["confirmed", "finalized"] = "confirmed",
    min_context_slot: int | None = None,
    minimum_deposit: int | None = None,
) -> None:
    """Fetch and compare the authoritative channel account after confirmation.

    With ``min_context_slot`` the read must come from a node at or past that
    slot; a lagging node is re-polled until the deadline, then refused.
    """
    deadline = time.monotonic() + _SLOT_PINNED_READ_TIMEOUT_SECONDS
    while True:
        response = await rpc_client.get_account_info(Pubkey.from_string(channel_id), commitment=commitment)
        if min_context_slot is None:
            break
        context_slot = getattr(getattr(response, "context", None), "slot", None)
        if not isinstance(context_slot, int):
            raise PaymentError("channel read carried no context slot", code="transaction-not-confirmed")
        if context_slot >= min_context_slot:
            break
        if time.monotonic() >= deadline:
            raise PaymentError(
                f"channel read at slot {context_slot} is behind transaction slot {min_context_slot}",
                code="transaction-not-confirmed",
            )
        await asyncio.sleep(_SLOT_PINNED_READ_POLL_SECONDS)
    info = getattr(response, "value", None)
    if info is None:
        raise PaymentError("confirmed channel account was not found", code="transaction-not-found")
    if str(info.owner) != str(deployment.program_id):
        raise PaymentError("channel account is owned by the wrong program", code="invalid-payload")
    channel = _decode_profile_channel(bytes(info.data), deployment)
    actual = {
        "authorized_signer": str(channel.authorized_signer),
        "deposit": channel.deposit,
        "grace_period": channel.grace_period,
        "mint": str(channel.mint),
        "open_slot": channel.open_slot,
        "payee": str(channel.payee),
        "payer": str(channel.payer),
        "rent_payer": str(channel.rent_payer),
        "salt": channel.salt,
        "distribution_hash": bytes(channel.distribution_hash),
    }
    if channel.status != 0:
        raise PaymentError("channel is not open after transaction confirmation", code="transaction-failed")
    if minimum_deposit is not None and channel.deposit < minimum_deposit:
        raise PaymentError(
            "channel account deposit does not reflect the confirmed transaction",
            code="transaction-failed",
        )
    for field, value in expected.items():
        if actual[field] != value:
            raise PaymentError(
                f"channel account {field} does not match confirmed transaction",
                code="transaction-failed",
            )


def _decode_profile_channel(data: bytes, deployment: ChannelDeployment) -> Any:
    """Decode a channel account in the configured profile. A V2 account must
    carry an idle guard and exactly the configured hook policy; account bytes
    never select the ABI."""
    from solana_pay_kit._paycore.paymentchannels import decode_channel_account

    try:
        if deployment.version is ChannelVersion.V1:
            return decode_channel_account(data)
        decoded = decode_channel_hooks(data, deployment.program_id)
        channel = decode_channel_account(data[:CHANNEL_V1_ACCOUNT_SIZE])
    except (ValueError, ChannelDeploymentError) as exc:
        raise PaymentError("invalid channel account data", code="invalid-payload") from exc
    if decoded.hooks != deployment.committed_hooks:
        raise PaymentError("confirmed channel hooks do not match challenge", code="transaction-failed")
    return channel


async def confirm_transaction_signature(
    rpc_client: RpcClient,
    signature: str,
    label: str,
    *,
    commitment: Literal["confirmed", "finalized"] = "confirmed",
    timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 1.0,
    require_level: bool = False,
) -> int | None:
    """Poll ``getSignatureStatuses`` until ``signature`` reaches at least
    ``commitment``, or raise. Returns the status slot when the RPC reports one.
    With ``require_level`` a status that names no level is not enough.

    ``label`` names the transaction in error messages ("open", "top-up",
    "settle"). A freshly broadcast signature commonly returns ``None`` from
    ``getSignatureStatuses`` for hundreds of milliseconds to seconds, so the
    first poll returns ``None`` and this helper retries until the transaction
    lands, fails, or ``timeout_seconds`` elapses. This mirrors the TS
    ``waitForSignatureConfirmation`` helper used by ``submitOpenTx`` and the
    settle broadcast path; the single-shot predecessor raised spuriously on
    just-broadcast transactions.

    Raises ``transaction-failed`` when the signature lands with ``err`` set,
    ``transaction-not-found`` when the poll times out before any status is
    seen, and ``transaction-not-confirmed`` when a status is seen but the
    poll times out before ``confirmed``/``finalized`` is reported.
    """
    try:
        Signature.from_string(signature)
    except Exception as exc:
        raise PaymentError(f"invalid {label} tx signature {signature!r}: {exc}", code="invalid-payload") from exc

    deadline = time.monotonic() + timeout_seconds
    saw_status = False
    while True:
        try:
            statuses = await rpc_client.get_signature_statuses([signature])
        except Exception as exc:
            raise PaymentError(f"RPC error verifying {label} tx: {exc}", code="transaction-not-found") from exc

        status = statuses[0] if statuses else None
        if status is not None:
            saw_status = True
            if status.get("err") is not None:
                raise PaymentError(
                    f"{label} tx {signature!r} failed on-chain: {status['err']}", code="transaction-failed"
                )
            level = status.get("confirmationStatus")
            slot = status.get("slot")
            slot = slot if isinstance(slot, int) else None
            if commitment == "finalized":
                if level == "finalized":
                    return slot
            elif level in ("confirmed", "finalized") or (level is None and not require_level):
                # RPC endpoints that omit ``confirmationStatus`` only report a
                # status once the transaction has landed; treat that as
                # confirmed, mirroring the TS helper.
                return slot

        now = time.monotonic()
        if now >= deadline:
            if saw_status:
                raise PaymentError(
                    f"{label} tx {signature!r} not {commitment} within {timeout_seconds}s",
                    code="transaction-not-confirmed",
                )
            raise PaymentError(
                f"{label} tx {signature!r} not found; not yet confirmed or does not exist",
                code="transaction-not-found",
            )
        await asyncio.sleep(poll_interval_seconds)


async def settle_and_seal_channel(
    state: ChannelState,
    *,
    merchant: TransactionSigner,
    rpc: RpcClient,
    config: SessionConfig,
    before_send: Callable[[PendingSettlement], Awaitable[None]] | None = None,
) -> str:
    """Build, sign, broadcast, and confirm the close settlement transaction;
    return the confirmed on-chain signature.

    ``before_send`` receives the signed settlement before it is broadcast, so
    the caller can store it: a settlement whose answer or confirmation is lost
    may still land. Nothing is sent when it raises. A
    :class:`PreflightRejectedError` means that the node did not forward the
    settlement; after any other error of the send it may still land, so its
    status is polled for a moment before that error is raised.

    Mirrors the Rust/Go close path: a settle_and_seal instruction (preceded
    by the Ed25519 precompile when a voucher was recorded) plus a distribute
    instruction in one transaction whose fee payer is the merchant. The caller
    persists ``settled_signature`` on success.
    """
    channel = Pubkey.from_string(state.channel_id)
    deployment = config.channel_deployment()
    program_id = deployment.program_id
    merchant_pubkey = merchant.pubkey

    voucher_signature: bytes | None = None
    authorized_signer = merchant_pubkey
    expires_at = 0
    if state.highest_voucher_signature is not None:
        voucher_signature = bytes(Signature.from_string(state.highest_voucher_signature))
        if not state.authorized_signer:
            raise PaymentError(
                f"channel {state.channel_id} has a voucher but no authorized signer", code="invalid-config"
            )
        authorized_signer = Pubkey.from_string(state.authorized_signer)
        if state.highest_voucher_expires_at is None:
            raise PaymentError(
                f"channel {state.channel_id} has a voucher signature but no expiry", code="invalid-config"
            )
        expires_at = state.highest_voucher_expires_at

    settle = build_settle_and_seal_instructions(
        payee=merchant_pubkey,
        channel=channel,
        authorized_signer=authorized_signer,
        signature=voucher_signature,
        cumulative=state.cumulative,
        expires_at=expires_at,
        program_id=program_id,
    )

    mint_address = resolve_mint(config.currency, config.network)
    if not mint_address:
        raise PaymentError(
            f"session settlement requires an SPL token, got currency '{config.currency}'", code="invalid-config"
        )
    # The channel payer (opener) is the refund destination for the unsettled
    # remainder. It must be the payer recorded at open: falling back to
    # another account (e.g. the recipient) would derive the wrong refund ATA
    # and only fail after the settle transaction is built and broadcast.
    # Mirrors Go's strict payer handling.
    payer_address = state.payer
    if not payer_address:
        raise PaymentError(
            f"channel {state.channel_id} payer is unknown; cannot derive the refund account", code="invalid-config"
        )
    v1_distribute = build_distribute_instruction(
        channel=channel,
        payer=Pubkey.from_string(payer_address),
        payee=Pubkey.from_string(config.recipient),
        mint=Pubkey.from_string(mint_address),
        recipients=[Distribution(recipient=Pubkey.from_string(s.recipient), bps=s.bps) for s in config.splits],
        token_program=Pubkey.from_string(default_token_program_for_currency(config.currency, config.network)),
        program_id=program_id,
        # rentPayer recovers the channel/escrow rent at distribute (or via
        # reclaim). The on-chain program pins it to the account recorded at
        # open (the fee payer, or the payer in non-gasless configs) — building
        # with any other account makes the settle bundle revert forever.
        rent_payer=Pubkey.from_string(state.rent_payer) if state.rent_payer else None,
    )
    # A V2 channel pays out through distributeWithHooks (12) with the
    # distribution bundle after the recipient accounts: the hooks are
    # mandatory on every distribution, including a zero refund.
    distribute = deployment.distribute_instruction(v1_distribute, channel)

    latest = (await rpc.get_latest_blockhash()).value
    blockhash = Hash.from_string(latest.blockhash)
    wire = await build_partially_signed_v0_transaction([*settle, distribute], merchant_pubkey, blockhash, merchant)
    signature = str(decode_any_transaction(wire).signatures[0])
    if before_send is not None:
        height = getattr(latest, "last_valid_block_height", None) or 0
        await before_send(PendingSettlement(signature=signature, last_valid_block_height=height))
    try:
        await rpc.send_raw_transaction(wire)
    except PreflightRejectedError:
        raise
    except Exception as send_error:
        try:
            await confirm_transaction_signature(
                rpc, signature, "settle", timeout_seconds=_FAILED_SEND_WAIT_SECONDS, require_level=True
            )
        except PaymentError as exc:
            if exc.code == "transaction-failed":
                raise
            raise send_error from None
        return signature
    # Confirm before returning, mirroring cosign_and_broadcast_open: a dropped
    # settle tx (blockhash expiry, congestion, duplicate-settle race) must raise
    # here so the caller does NOT mark the channel sealed with an unconfirmed
    # signature, which would defeat the re-drivable-close guard.
    await confirm_transaction_signature(rpc, signature, "settle", require_level=True)
    return signature


#: How long a settlement whose send reported an error is looked for.
_FAILED_SEND_WAIT_SECONDS = 5.0
#: Blocks a blockhash stays valid for after the one it was fetched at (agave
#: ``MAX_PROCESSING_AGE``).
_BLOCKHASH_VALIDITY_BLOCKS = 150


async def pending_settlement_outcome(rpc: Any, pending: PendingSettlement) -> Literal["landed", "failed", "unknown"]:
    """What became of a stored settlement. ``failed`` means that it failed
    on-chain or can no longer land. Raises when its status cannot be read.

    The block height is read before the status, so a status that is missing
    after expiry stays missing.
    """
    try:
        last_valid = getattr((await rpc.get_latest_blockhash()).value, "last_valid_block_height", None)
    except Exception:  # noqa: BLE001 (without a height only the status counts)
        last_valid = None
    try:
        statuses = await rpc.get_signature_statuses([pending.signature], search_transaction_history=True)
    except Exception:  # noqa: BLE001 (the second lookup reports a node that is down)
        # A client with the methods of RpcClient only, or a node that keeps no
        # transaction history and refuses to search it. A landed settlement it
        # no longer knows is caught by the read of the channel before a new send.
        statuses = await rpc.get_signature_statuses([pending.signature])
    status = statuses[0] if statuses else None
    if status is not None:
        if status.get("confirmationStatus") not in ("confirmed", "finalized"):
            return "unknown"
        return "landed" if status.get("err") is None else "failed"
    if pending.last_valid_block_height == 0:
        # No height to wait for. The program settles a channel only once, so
        # sending again cannot pay twice.
        return "failed"
    expired = last_valid is not None and last_valid - _BLOCKHASH_VALIDITY_BLOCKS > pending.last_valid_block_height
    return "failed" if expired else "unknown"


async def is_channel_closed(rpc: Any, state: ChannelState, program_id: Pubkey) -> bool:
    """Whether nothing is left to settle on-chain: the channel is
    ``DISTRIBUTED``, or its account is gone. Raises when it cannot be read.

    The program deletes the account only after the open window, so a missing
    account counts only from a node past that window; before it, the node may
    not have seen the open yet. The node must also know a transaction of the
    channel: a node of another cluster misses the account too.
    """
    from solana_pay_kit._paycore.paymentchannels import decode_channel_account

    slot, account = await rpc.get_account_info_with_context(state.channel_id, commitment="finalized")
    # SOL sent to a deleted channel leaves an account of the System Program.
    if account is None or account[1] == SYSTEM_PROGRAM:
        if state.open_slot == 0 or slot is None or slot <= state.open_slot + OPEN_SLOT_WINDOW:
            return False
        history = await rpc.get_signatures_for_address(state.channel_id)
        return any(entry.get("err") is None for entry in history)
    data, owner = account
    if owner != str(program_id):
        return False
    return decode_channel_account(data[:CHANNEL_V1_ACCOUNT_SIZE]).status == ChannelStatus.DISTRIBUTED


async def cosign_and_broadcast_open(payload: OpenPayload, *, fee_payer: TransactionSigner, rpc: RpcClient) -> str:
    """Complete the fee-payer signature on a client-built open transaction and
    broadcast it.

    The client builds the open with the operator as fee payer and partial-signs
    only its own (payer) slot; the server splices in the operator/fee-payer
    signature, broadcasts, and confirms. Returns the confirmed open signature.
    Mirrors Go SubmitOpenTx (and reuses the charge fee-payer co-sign).
    """
    if not payload.transaction:
        raise PaymentError(
            "server-funded open requires the client-built transaction in the payload",
            code="invalid-payload",
        )
    cosigned = await cosign_session_transaction(base64.b64decode(payload.transaction), fee_payer)
    _verify_signers(cosigned, "open")
    sent = await rpc.send_raw_transaction(cosigned)
    signature = str(sent.value)
    await confirm_transaction_signature(rpc, signature, "open")
    return signature
