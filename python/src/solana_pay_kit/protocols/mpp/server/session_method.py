"""HTTP-facing MPP session method handler.

A :class:`Session` issues HMAC-bound 402 challenges carrying a
:class:`~solana_pay_kit.protocols.mpp.intents.session.SessionRequest`
(:meth:`Session.challenge`), verifies Authorization credentials whose payload is
one of the five session actions (:meth:`Session.verify_credential` dispatching
to open / voucher / use / topUp / close), and drives the channel lifecycle by
composing the lower-level building blocks: the :class:`SessionServer` core, the
:class:`ChannelStore`, the voucher verifier, the on-chain verifier seams, and
the idle-close watchdog.

Trust model / on-chain seam: an RPC client is required. Opens and top-ups are
decoded and bound to the credential, submitted, confirmed, and checked against
the resulting on-chain account before local state changes. The checks are wired
through the
:class:`SessionServer` config seams
(:func:`~solana_pay_kit.protocols.mpp.server.session_onchain.new_open_tx_verifier` /
:func:`~solana_pay_kit.protocols.mpp.server.session_onchain.new_top_up_tx_verifier`).

On-chain settlement at close (settle_and_seal + distribute, populating
``settledSignature``) runs when a signer is configured. The idle-close watchdog
uses the same settlement path.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Protocol

from solana_keychain import TransactionSigner
from solders.pubkey import Pubkey  # type: ignore[import-untyped]

from solana_pay_kit._paycore.channel_hooks import ChannelDeploymentError, ChannelHooks
from solana_pay_kit._paycore.errors import (
    ChallengeExpiredError,
    ChallengeMismatchError,
    PaymentError,
    payment_required_response,
    settlement_in_progress_response,
)
from solana_pay_kit._paycore.mints import resolve_stablecoin_mint
from solana_pay_kit._paycore.rpc import PreflightRejectedError
from solana_pay_kit._paycore.solana import MAX_SPLITS
from solana_pay_kit._paycore.txv1 import parse_transaction_versions
from solana_pay_kit.protocols.mpp._paymentchannels import PROGRAM_ID
from solana_pay_kit.protocols.mpp.core.expires import minutes
from solana_pay_kit.protocols.mpp.core.headers import (
    PAYMENT_RECEIPT_HEADER,
    format_receipt,
    format_www_authenticate,
    parse_authorization,
    receipt_to_dict,
)
from solana_pay_kit.protocols.mpp.core.types import PaymentChallenge, PaymentCredential, Receipt
from solana_pay_kit.protocols.mpp.intents.session import (
    ClosePayload,
    OpenPayload,
    SessionAction,
    TopUpPayload,
    UsePayload,
    VoucherPayload,
)
from solana_pay_kit.protocols.mpp.server.defaults import detect_realm
from solana_pay_kit.protocols.mpp.server.session import SessionConfig, SessionOutcome, SessionServer, Split
from solana_pay_kit.protocols.mpp.server.session_lifecycle import SessionLifecycle
from solana_pay_kit.protocols.mpp.server.session_onchain import (
    RpcClient,
    is_channel_closed,
    new_open_tx_verifier,
    new_top_up_tx_verifier,
    pending_settlement_outcome,
    settle_and_seal_channel,
)
from solana_pay_kit.protocols.mpp.server.session_store import (
    ChannelState,
    ChannelStore,
    MemoryChannelStore,
    PendingSettlement,
)

logger = logging.getLogger(__name__)

_SECRET_KEY_ENV_VAR = "MPP_SECRET_KEY"
_U64_MAX = (1 << 64) - 1
# Watchdog retry delay after a failed idle-close settle.
_SETTLE_RETRY_SECONDS = 60.0


class SessionRpcClient(RpcClient, Protocol):
    """RPC surface required by session challenge and open validation.

    A close also uses, where the client has them, ``last_valid_block_height``
    of the latest blockhash, the ``search_transaction_history`` argument of
    ``get_signature_statuses``, ``get_account_info_with_context`` and
    ``get_signatures_for_address``, to find a settlement whose answer was lost.
    :class:`~solana_pay_kit._paycore.rpc.SolanaRpc` has them all.
    """

    async def get_slot(self, commitment: str = ...) -> int: ...


class _AlreadySealed(Exception):
    """Raised by the settle-claim mutator when the channel is already sealed."""

    __slots__ = ("signature",)

    def __init__(self, signature: str | None) -> None:
        super().__init__("already sealed")
        self.signature = signature


class _AlreadySettling(Exception):
    """Raised by the settle-claim mutator when another caller is mid-settle."""


__all__ = [
    "SessionOptions",
    "SessionChallengeOptions",
    "SessionGateResult",
    "SessionOutcome",
    "SessionVerification",
    "Session",
    "new_session",
]


@dataclass
class SessionOptions:
    """Options for :func:`new_session`."""

    # Operator public key (base58), shown to clients in the challenge.
    operator: str = ""
    # Recipient is the primary payment recipient (base58). Required.
    recipient: str = ""
    # Amount charged per use/voucher action. Required, must be positive.
    amount: int = 0
    # Currency identifier (e.g. "USDC" or an SPL mint address). Default USDC.
    currency: str = ""
    # Decimals is the token decimals. Default 6.
    decimals: int | None = None
    # Network is the Solana network. Default "mainnet".
    network: str = ""
    # SecretKey is the challenge HMAC secret. Defaults to MPP_SECRET_KEY.
    secret_key: str = ""
    # Realm is the challenge realm. Defaults to detect_realm().
    realm: str = ""
    # Payment-channel program advertised under methodDetails.channelProgram.
    channel_program: Pubkey | None = None
    # Channel ABI profile: None is V1; 2 selects the hooked V2 family
    # (mpp-specs-v2), devnet and localnet only.
    channel_version: int | None = None
    # Immutable lifecycle-hook policy of every V2 channel; requires version 2.
    channel_hooks: ChannelHooks | None = None
    token_program: str | None = None
    suggested_deposit: int | None = None
    minimum_deposit: int | None = None
    grace_period_seconds: int = 900
    fee_payer: bool = False
    voucher_signer: str = "client"
    idle_timeout_options_seconds: list[int] | None = None
    idle_timeout_seconds: int = 300
    # MinVoucherDelta is the minimum voucher increment (base units). 0 = no
    # minimum.
    min_voucher_delta: int = 0
    # Transaction versions accepted for open and top-up transactions
    # (methodDetails.transactionVersions): None accepts version 0 only,
    # [0, 1] also accepts version 1.
    transaction_versions: list[int] | None = None
    # Splits are optional basis-point splits distributed at close. Max 8.
    splits: list[Split] = field(default_factory=list)
    # Store is the pluggable channel store. Defaults to in-memory.
    store: ChannelStore | None = None
    # RPC is required: session funding verification always fails closed.
    rpc: SessionRpcClient | None = None
    # Signer is the operator/merchant local signer that funds and signs the
    # on-chain settle-at-close (and the server-broadcast open) transactions.
    # None (or no RPC) leaves close a pure state-flip with settledSignature unset.
    signer: TransactionSigner | None = None


@dataclass
class SessionChallengeOptions:
    """Customize a single 402 session challenge."""

    # Amount overrides the configured price for this challenge.
    amount: str = ""
    # Description is a human-readable challenge description.
    description: str = ""
    # ExternalID is a merchant reference id echoed on the receipt.
    external_id: str = ""
    # Expires is the challenge expiry (RFC 3339). Default five minutes.
    expires: str = ""


@dataclass
class SessionGateResult:
    """Outcome of :meth:`Session.handle`: verified credential, 402 challenge,
    or 409 while a close's settlement is still unresolved.

    Framework-agnostic so any host (FastAPI, ASGI, a test) can render it. On
    success ``ok`` is True, ``status`` is 200 and ``headers`` carries the
    receipt header. When ``outcome`` is :attr:`SessionOutcome.APPLIED` the
    host serves the route with those headers and ``body`` is None. When it is
    :attr:`SessionOutcome.REPLAYED` the request was already served: ``body``
    is the receipt and the host MUST answer with ``status``, ``headers`` and
    ``body`` without running the route (draft-solana-session-00 §Concurrency
    and Idempotency: a replay "MUST NOT ... deliver additional service"). On a
    missing or invalid credential ``ok`` is False, ``status`` is 402,
    ``outcome`` is None, ``headers`` carries the ``WWW-Authenticate``
    challenge, and ``body`` is the ``application/problem+json`` problem
    document. A 409 has the same shape with ``Retry-After`` instead of a
    challenge: the client retries the same credential.
    """

    # ok is True when a credential verified, False when answering 402 or 409.
    ok: bool
    # status is 200 on success, 402 on a payment-required challenge, 409 while
    # a settlement is in progress.
    status: int
    # headers are the receipt headers on success, else the 402 challenge or 409 headers.
    headers: dict[str, str]
    # body is None for an applied request, the receipt for a replayed one,
    # else the 402 or 409 problem document.
    body: dict[str, Any] | None = None
    # outcome is whether a verified request applied its action or replayed
    # one already applied; None when answering 402 or 409.
    outcome: SessionOutcome | None = None

    @property
    def replayed(self) -> bool:
        """True when the host must answer with ``body`` and not serve."""
        return self.outcome is SessionOutcome.REPLAYED


@dataclass(frozen=True)
class SessionVerification:
    """A verified credential's receipt and whether its request applied the
    action or replayed one already applied. A replayed request MUST NOT be
    served again: answer it with the receipt alone."""

    receipt: Receipt
    outcome: SessionOutcome


def _parse_session_u64(value: str, name: str) -> int:
    """Parse a non-negative decimal string into a u64, naming the field on
    error."""
    if not isinstance(value, str) or not (value.isascii() and value.isdigit()):
        raise ValueError(f"{name} is not an unsigned integer string: {value}")
    parsed = int(value, 10)
    if parsed > _U64_MAX:
        raise ValueError(f"{name} is not an unsigned integer string: {value}")
    return parsed


def _success_receipt(state: ChannelState, challenge_id: str, external_id: str) -> Receipt:
    """Build a success receipt for a session action."""
    if state.idle_timeout_seconds is None:
        raise ValueError(f"channel {state.channel_id} is missing its negotiated idle timeout")
    receipt = Receipt.success(
        method="solana",
        reference=state.channel_id,
        challenge_id=challenge_id,
        external_id=external_id,
    )
    receipt.intent = "session"
    receipt.accepted_cumulative = str(state.cumulative)
    receipt.spent = str(state.spent_amount)
    receipt.idle_timeout_seconds = state.idle_timeout_seconds
    receipt.tx_hash = state.settled_signature or ""
    # Without its settlement the channel was closed by somebody else, and what
    # the payer got back is not known.
    if state.sealed and state.settled_signature is not None:
        receipt.refunded = str(state.deposit - state.cumulative)
    return receipt


class Session:
    """The server-side session method handler. Create with :func:`new_session`."""

    def __init__(
        self,
        *,
        core: SessionServer,
        secret_key: str,
        realm: str,
        amount: int,
        currency: str,
        recipient: str,
        network: str,
        rpc: RpcClient | None,
        lifecycle: SessionLifecycle | None,
        signer: TransactionSigner | None = None,
    ) -> None:
        # core is the lower-level SessionServer dispatching open / voucher /
        # commit / topUp / close against the channel store.
        self._core = core
        self._secret_key = secret_key
        self._realm = realm
        self._amount = amount
        self._currency = resolve_stablecoin_mint(currency, network) or currency
        self._recipient = recipient
        self._network = network
        self._rpc = rpc
        # lifecycle is the idle-close watchdog; None when close_delay is zero.
        self._lifecycle = lifecycle
        # signer settles the channel on-chain at close (and broadcasts server
        # opens); None or no rpc leaves close a state-flip with no settlement.
        self._signer = signer
        self._lifecycle_reconciled = False
        # Settlements under way: the loop itself keeps only weak references.
        self._settlements: set[asyncio.Task[str | None]] = set()

    def core(self) -> SessionServer:
        """Return the underlying :class:`SessionServer` so hosts can reach the
        channel store and the lower-level lifecycle methods."""
        return self._core

    def shutdown(self) -> None:
        """Cancel the idle-close watchdog timers. Hosts should call it when
        tearing the session method down."""
        if self._lifecycle is not None:
            self._lifecycle.shutdown()

    async def _touch(self, channel_id: str) -> None:
        """Reset the idle-close timer for ``channel_id`` when the watchdog is
        armed."""
        if self._lifecycle is not None:
            state = await self._core.store().get_channel(channel_id)
            self._lifecycle.touch(channel_id, state.idle_timeout_seconds if state else None)

    async def challenge(self, options: SessionChallengeOptions | None = None) -> PaymentChallenge:
        """Build the HMAC-bound 402 challenge embedding a ``SessionRequest``.

        The request follows the exact PR #309 session schema.
        """
        if options is None:
            options = SessionChallengeOptions()
        await self._reconcile_lifecycle()
        request = await self._core.build_challenge_request()
        if options.amount != "":
            try:
                _parse_session_u64(options.amount, "amount")
            except ValueError as exc:
                raise PaymentError(f"invalid requested amount: {exc}", code="invalid-payload") from exc
            request.amount = options.amount
        if options.description != "":
            request.description = options.description
        if options.external_id != "":
            request.external_id = options.external_id
        expires = options.expires or minutes(5)
        return PaymentChallenge.with_secret_key(
            secret_key=self._secret_key,
            realm=self._realm,
            method="solana",
            intent="session",
            request=PaymentChallenge.encode_request(request.to_dict()),
            expires=expires,
            description=options.description,
        )

    async def verify_credential(
        self,
        credential: PaymentCredential,
        *,
        route: SessionChallengeOptions | None = None,
        idempotency_key: str = "",
    ) -> Receipt:
        """Verify a session Authorization credential and return its receipt;
        see :meth:`verify_credential_with_outcome`."""
        verified = await self.verify_credential_with_outcome(credential, route=route, idempotency_key=idempotency_key)
        return verified.receipt

    async def verify_credential_with_outcome(
        self,
        credential: PaymentCredential,
        *,
        route: SessionChallengeOptions | None = None,
        idempotency_key: str = "",
    ) -> SessionVerification:
        """Verify a session Authorization credential: Tier-1 HMAC, the Tier-2
        pinned-field backstop, the challenged amount against ``route`` (the
        options this route issues its challenges with; ``None`` is the
        configured price), then dispatch on the payload action. Challenge
        expiry gates ``open`` only; an opened channel's stored authentication
        proof remains valid until idle timeout or closure. The outcome says
        whether the request replayed an open, use or top-up already applied.
        """
        await self._reconcile_lifecycle()
        challenge = PaymentChallenge(
            id=credential.challenge.id,
            realm=credential.challenge.realm,
            method=credential.challenge.method,
            intent=credential.challenge.intent,
            request=credential.challenge.request,
            expires=credential.challenge.expires,
            digest=credential.challenge.digest,
            opaque=credential.challenge.opaque,
        )
        if not challenge.verify(self._secret_key):
            raise ChallengeMismatchError()
        from solana_pay_kit.protocols.mpp.intents.session import SessionRequest

        request = SessionRequest.from_dict(challenge.decode_request())
        self._verify_pinned_session_fields(credential, request)
        self._verify_route_price(request.amount, route)

        try:
            action = SessionAction.from_dict(credential.payload)
        except Exception as exc:
            raise PaymentError(f"decode session action: {exc}", code="invalid-payload") from exc

        outcome = SessionOutcome.APPLIED
        if action.open is not None:
            if challenge.is_expired():
                raise ChallengeExpiredError(f"challenge expired at {challenge.expires}")
            channel_id, outcome = await self._handle_open(action.open, challenge=challenge)
        elif action.use is not None:
            outcome = await self._handle_use(action.use, challenge.id, idempotency_key, int(request.amount))
            channel_id = action.use.channel_id
        elif action.voucher is not None:
            # An exact voucher replay is refused, not replayed: each voucher
            # pays for one request.
            await self._handle_voucher(action.voucher, int(request.amount))
            channel_id = action.voucher.channel_id
        elif action.top_up is not None:
            outcome = await self._handle_top_up(action.top_up)
            channel_id = action.top_up.channel_id
        elif action.close is not None:
            await self._handle_close(action.close)
            channel_id = action.close.channel_id
        else:
            raise PaymentError("unknown session action", code="invalid-payload")

        external_id = request.external_id or ""
        state = await self._core.store().get_channel(channel_id)
        if state is None:
            raise PaymentError(f"channel {channel_id} not found after session action", code="invalid-payload")
        return SessionVerification(
            receipt=_success_receipt(state, credential.challenge.id, external_id),
            outcome=outcome,
        )

    async def handle(
        self,
        authorization: str | None,
        challenge_options: SessionChallengeOptions,
        *,
        idempotency_key: str = "",
    ) -> SessionGateResult:
        """Framework-agnostic 402 session gate: verify an Authorization credential
        or answer 402 with a fresh challenge.

        When ``authorization`` is present it is parsed and verified; on success the
        result carries the receipt header and status 200, and a replayed
        request also the receipt as ``body``: the host answers it without
        serving (see :class:`SessionGateResult`). A
        :class:`~solana_pay_kit._paycore.errors.PaymentError` (or any other exception,
        mapped to ``invalid-payload``) falls through to a 402 carrying the
        ``WWW-Authenticate`` challenge built from ``challenge_options``, except
        that ``settlement-in-progress`` is a 409 without a challenge. Mirrors
        the per-route gate a charge route gets for free from ``RequirePayment``.
        """
        error: PaymentError | None = None
        if authorization:
            try:
                verified = await self.verify_credential_with_outcome(
                    parse_authorization(authorization), route=challenge_options, idempotency_key=idempotency_key
                )
                replayed = verified.outcome is SessionOutcome.REPLAYED
                return SessionGateResult(
                    ok=True,
                    status=200,
                    headers={PAYMENT_RECEIPT_HEADER: format_receipt(verified.receipt)},
                    body=receipt_to_dict(verified.receipt) if replayed else None,
                    outcome=verified.outcome,
                )
            except PaymentError as err:
                error = err
            except Exception as err:  # noqa: BLE001 (parse/framework errors map to 402)
                error = PaymentError(str(err), code="invalid-payload")
        if error is not None and error.code == "settlement-in-progress":
            problem = settlement_in_progress_response(str(error))
        else:
            problem = payment_required_response(
                str(error) if error else "Payment required",
                code=(error.code if error and error.code else "payment_invalid"),
                challenge_header=format_www_authenticate(await self.challenge(challenge_options)),
            )
        return SessionGateResult(
            ok=False,
            status=problem["status_code"],
            headers=problem["headers"],
            body=problem["body"],
        )

    def _verify_route_price(self, challenged: str, route: SessionChallengeOptions | None) -> None:
        """Require the challenged amount to be this route's price. Routes
        sharing a session share its secret, realm, recipient and currency, so
        without it a challenge issued by a cheap route pays for a dear one."""
        try:
            price = _parse_session_u64(challenged, "amount")
            expected = self._amount
            if route is not None and route.amount != "":
                expected = _parse_session_u64(route.amount, "route amount")
        except ValueError as exc:
            raise PaymentError(str(exc), code="invalid-payload") from exc
        if price != expected:
            raise PaymentError(
                f"credential amount {price} does not match this route (expected {expected})",
                code="challenge-route-mismatch",
            )

    def _verify_pinned_session_fields(self, credential: PaymentCredential, request: Any) -> None:
        """Tier-2 backstop for session credentials: after Tier-1 HMAC confirms
        the challenge was issued by this server, fields fixed at construction
        time are compared so a credential issued for a different
        method/intent/realm or for a different recipient/currency cannot reach
        the action handlers.
        """
        method_name = "solana"
        if credential.challenge.method != method_name:
            raise PaymentError(
                f"credential method '{credential.challenge.method}' does not match this server "
                f"(expected '{method_name}')",
                code="challenge-route-mismatch",
            )
        if credential.challenge.intent.lower() != "session":
            raise PaymentError(
                f"credential intent '{credential.challenge.intent}' is not a session",
                code="challenge-route-mismatch",
            )
        if credential.challenge.realm != self._realm:
            raise PaymentError(
                f"credential realm '{credential.challenge.realm}' does not match this server "
                f"(expected '{self._realm}')",
                code="challenge-route-mismatch",
            )
        if request.currency != self._currency:
            raise PaymentError(
                f"credential currency '{request.currency}' does not match this server (expected '{self._currency}')",
                code="challenge-route-mismatch",
            )
        if request.recipient != self._recipient:
            raise PaymentError(
                "credential recipient does not match this server",
                code="recipient-mismatch",
            )

    async def _handle_open(
        self,
        payload: OpenPayload,
        challenge: PaymentChallenge,
    ) -> tuple[str, SessionOutcome]:
        """Verify, submit, confirm, and persist an exact channel open."""
        try:
            accepted = await self._core.process_open_with_outcome(payload, challenge)
        except ValueError as exc:
            raise PaymentError(str(exc), code="invalid-payload") from exc
        await self._touch(accepted.state.channel_id)
        return accepted.state.channel_id, accepted.outcome

    async def _handle_use(
        self,
        payload: UsePayload,
        challenge_id: str,
        idempotency_key: str,
        amount: int,
    ) -> SessionOutcome:
        """Charge an authenticated operator-mode request exactly once."""
        try:
            accepted = await self._core.process_use_with_outcome(payload, challenge_id, idempotency_key, amount)
        except ValueError as exc:
            raise PaymentError(str(exc), code="invalid-payload") from exc
        await self._touch(payload.channel_id)
        return accepted.outcome

    async def _handle_voucher(self, payload: VoucherPayload, amount: int | None = None) -> str:
        """Verify a cumulative voucher and advance the watermark. The receipt
        reference is "<channelId>:<cumulative>"."""
        channel_id = payload.voucher.data.channel_id
        try:
            cumulative = await self._core.verify_voucher(payload, self._amount if amount is None else amount)
        except ValueError as exc:
            raise PaymentError(str(exc), code="invalid-payload") from exc
        await self._touch(channel_id)
        return f"{channel_id}:{cumulative}"

    async def _handle_top_up(self, payload: TopUpPayload) -> SessionOutcome:
        """Verify and apply an exact signed top-up transaction."""
        try:
            accepted = await self._core.process_top_up_with_outcome(payload)
        except ValueError as exc:
            raise PaymentError(str(exc), code="invalid-payload") from exc
        await self._touch(payload.channel_id)
        return accepted.outcome

    async def _handle_close(self, payload: ClosePayload) -> str:
        """Accept the optional final voucher and flip close-pending atomically.

        The close is re-drivable (see :meth:`SessionServer.process_close`):
        when a prior close flipped the close-pending flag but settlement never
        recorded a signature, a matching retry proceeds so a transient
        settlement failure cannot strand the channel.
        """
        channel_id = payload.channel_id
        try:
            await self._core.process_close(payload)
        except ValueError as exc:
            raise PaymentError(str(exc), code="invalid-payload") from exc
        try:
            settled = await self._settle_channel(channel_id)
        except BaseException:
            # The payer may not come back for a retry: the watchdog does.
            if self._lifecycle is not None:
                self._lifecycle.touch(channel_id, _SETTLE_RETRY_SECONDS)
            raise
        # The idle watchdog may only forget the channel once the settle
        # attempt is behind us: after a failed settle it is the sole actor
        # left that can re-drive the close.
        await self._finish_settle_lifecycle(channel_id, settled)
        # On a successful settle the reference is the on-chain signature; without
        # a signer/RPC the close is a state-flip and the channel id stands in.
        return settled or payload.channel_id

    async def _finish_settle_lifecycle(self, channel_id: str, settled: str | None) -> None:
        if self._lifecycle is None:
            return
        state = await self._core.store().get_channel(channel_id)
        if settled is not None or state is None or state.sealed or state.settled_signature is not None:
            self._lifecycle.remove_channel(channel_id)
        elif self._signer is not None and self._rpc is not None:
            self._lifecycle.touch(channel_id, _SETTLE_RETRY_SECONDS)

    async def _settle_channel(self, channel_id: str) -> str | None:
        """Settle and seal the channel on-chain, returning the settlement
        signature. A no-op (returns ``None``) when no signer or RPC is configured;
        returns the recorded signature when the channel is already sealed.
        Also ``None`` when the channel was sealed because it was found closed
        on-chain, but not the settlement that closed it.
        Mirrors the gated settle in the Go/TS servers.
        """
        if self._signer is None or self._rpc is None:
            return None
        # A task of its own: a cancelled request must not stop a settlement
        # between its broadcast and the record of it.
        task = asyncio.create_task(self._claim_and_settle(channel_id, self._signer, self._rpc))
        self._settlements.add(task)
        task.add_done_callback(self._settlements.discard)
        return await asyncio.shield(task)

    async def _claim_and_settle(self, channel_id: str, signer: TransactionSigner, rpc: RpcClient) -> str | None:
        # Atomic settle-in-progress guard: claim the channel under the
        # per-channel store lock so a concurrent close retry or idle-watchdog
        # fire cannot both pass the seal check and broadcast duplicate
        # settle transactions. The winning caller flips ``settling`` to True
        # and continues to the broadcast; losing callers see ``settling`` is
        # already True and bail out (the winner will seal, a loser may
        # retry if the winner's broadcast fails).
        claimed = False

        def claim(current: ChannelState | None) -> ChannelState:
            nonlocal claimed
            if current is None:
                raise ValueError(f"channel {channel_id} disappeared during settle-claim")
            if current.sealed:
                raise _AlreadySealed(current.settled_signature)
            if current.settling:
                raise _AlreadySettling()
            nxt = current.clone()
            nxt.settling = True
            claimed = True
            return nxt

        try:
            await self._core.store().update_channel(channel_id, claim)
        except _AlreadySealed as exc:
            return exc.signature
        except _AlreadySettling:
            return None

        if not claimed:
            return None

        try:
            state = await self._core.store().get_channel(channel_id)
            if state is None:
                return None
            signature = await self._drive_settlement(state, signer, rpc)
        except _AlreadySealed as exc:
            # Another process that shares the store sealed it meanwhile.
            return exc.signature
        except BaseException:
            # Broadcast/confirm failed or the loop is closing. A settlement
            # that may still land stays stored.
            await self._release_settling(channel_id)
            raise

        def seal(current: ChannelState | None) -> ChannelState:
            if current is None:
                raise ValueError(f"channel {channel_id} disappeared during settle")
            # Idempotent against a concurrent re-drive (e.g. a client close
            # racing the idle-close watchdog): if another caller already
            # sealed under the per-channel lock, keep its signature rather
            # than overwriting with this call's, which may be a rejected second
            # on-chain seal.
            if current.sealed:
                return current
            nxt = current.clone()
            nxt.sealed = True
            nxt.settled_signature = signature
            nxt.pending_settlement = None
            nxt.settling = False
            return nxt

        try:
            await self._core.store().update_channel(channel_id, seal)
        except BaseException as exc:
            # The channel is paid out: the next close finds that and seals.
            await self._release_settling(channel_id)
            if not isinstance(exc, Exception):
                raise
            logger.warning("channel %s is paid out, but could not be sealed", channel_id, exc_info=True)
            raise PaymentError(
                f"settlement of channel {channel_id} is in progress", code="settlement-in-progress"
            ) from exc
        return signature

    async def _release_settling(self, channel_id: str) -> None:
        """Drop the settle-in-progress guard so that a retry can claim again."""

        def release(current: ChannelState | None) -> ChannelState:
            if current is not None and current.settling and not current.sealed:
                nxt = current.clone()
                nxt.settling = False
                return nxt
            return current  # type: ignore[return-value]

        try:
            await self._core.store().update_channel(channel_id, release)
        except Exception:  # noqa: BLE001 (the caller raises the first error)
            logger.warning("channel %s could not be released for a retry", channel_id, exc_info=True)

    async def _drive_settlement(self, state: ChannelState, signer: TransactionSigner, rpc: RpcClient) -> str | None:
        """Return the signature of the settlement that closed the channel,
        sending one only when no stored settlement can still land. ``None``
        when it is closed on-chain by a settlement that was not found."""
        channel_id = state.channel_id
        pending = state.pending_settlement
        if pending is not None:
            try:
                outcome = await pending_settlement_outcome(rpc, pending)
            except Exception as exc:
                logger.warning("settlement %s could not be looked up", pending.signature, exc_info=True)
                raise _settlement_in_progress(channel_id, pending) from exc
            if outcome == "landed":
                return pending.signature
            if outcome == "unknown":
                raise _settlement_in_progress(channel_id, pending)
            await self._clear_settlement(channel_id, pending)
            if await self._is_closed_on_chain(state, rpc):
                return None

        recorded: PendingSettlement | None = None

        async def record(settlement: PendingSettlement) -> None:
            nonlocal recorded

            def mutator(current: ChannelState | None) -> ChannelState:
                if current is None:
                    raise ValueError(f"channel {channel_id} disappeared during settle")
                # Another process that shares the store may have got here first.
                if current.sealed:
                    raise _AlreadySealed(current.settled_signature)
                if current.pending_settlement is not None:
                    raise _settlement_in_progress(channel_id, current.pending_settlement)
                nxt = current.clone()
                nxt.pending_settlement = settlement
                return nxt

            await self._core.store().update_channel(channel_id, mutator)
            recorded = settlement

        try:
            return await settle_and_seal_channel(
                state, merchant=signer, rpc=rpc, config=self._core.config, before_send=record
            )
        except PreflightRejectedError:
            if recorded is not None:
                await self._clear_settlement(channel_id, recorded)
            # The program refuses a second settlement: an earlier one may have
            # landed unseen, or the channel was closed without this server.
            if await self._is_closed_on_chain(state, rpc):
                return None
            raise
        except Exception as exc:
            if recorded is None or getattr(exc, "code", None) == "transaction-failed":
                raise
            # It may still land: the next close looks it up.
            logger.warning("settlement %s has no known outcome yet", recorded.signature, exc_info=True)
            raise _settlement_in_progress(channel_id, recorded) from exc

    async def _is_closed_on_chain(self, state: ChannelState, rpc: RpcClient) -> bool:
        try:
            closed = await is_channel_closed(rpc, state, self._core.config.channel_deployment().program_id)
        except Exception:  # noqa: BLE001 (an unreadable channel is not known to be closed)
            logger.warning("channel %s could not be read", state.channel_id, exc_info=True)
            return False
        if closed:
            logger.warning(
                "channel %s is closed on-chain, but its settlement (%s) was not found; "
                "check that %d base units were paid out",
                state.channel_id,
                state.pending_settlement.signature if state.pending_settlement else "none recorded",
                state.cumulative,
            )
        return closed

    async def _clear_settlement(self, channel_id: str, settlement: PendingSettlement) -> None:
        """Forget a settlement that cannot land, unless it was replaced."""

        def mutator(current: ChannelState | None) -> ChannelState:
            if current is None or current.sealed or current.pending_settlement != settlement:
                return current  # type: ignore[return-value]
            nxt = current.clone()
            nxt.pending_settlement = None
            return nxt

        await self._core.store().update_channel(channel_id, mutator)

    async def _close_on_idle(self, channel_id: str) -> None:
        """Idle-close watchdog handler: close the channel and settle on-chain.

        The close state-flip always runs so the idle timeout takes effect even
        without a signer/RPC (e.g. the playground); only the on-chain settle in
        ``_settle_channel`` is gated on the signer/RPC pair. A transient failure
        is swallowed (logged) so it cannot crash the timer, and the channel stays
        re-drivable with ``settledSignature`` unset.
        """
        import time

        due = False
        remaining: float | None = None

        def close_if_due(current: ChannelState | None) -> ChannelState:
            nonlocal due, remaining
            if current is None or current.sealed:
                return current  # type: ignore[return-value]
            if current.close_requested_at is not None:
                # Close-pending with no settlement signature is a stranded
                # settle (a prior close's broadcast failed): re-drive it.
                due = current.settled_signature is None
                return current
            timeout = current.idle_timeout_seconds
            if timeout is None or timeout <= 0:
                return current
            now_ms = int(time.time() * 1000)
            elapsed_ms = max(0, now_ms - current.last_activity_at)
            timeout_ms = timeout * 1000
            if elapsed_ms < timeout_ms:
                remaining = (timeout_ms - elapsed_ms) / 1000
                return current
            nxt = current.clone()
            nxt.close_requested_at = int(time.time())
            due = True
            return nxt

        try:
            await self._core.store().update_channel(channel_id, close_if_due)
            if remaining is not None and self._lifecycle is not None:
                self._lifecycle.touch(channel_id, remaining)
            if due:
                settled = await self._settle_channel(channel_id)
                await self._finish_settle_lifecycle(channel_id, settled)
        except Exception:
            logging.getLogger(__name__).warning("idle-close settle failed for channel %s", channel_id, exc_info=True)
            # Re-arm the timer: after a failed settle the watchdog is the
            # only actor guaranteed to retry the close.
            if self._lifecycle is not None:
                self._lifecycle.touch(channel_id, _SETTLE_RETRY_SECONDS)
        return None

    async def _reconcile_lifecycle(self) -> None:
        """Restore idle timers from durable channel state once per process."""
        if self._lifecycle is None or self._lifecycle_reconciled:
            return
        self._lifecycle_reconciled = True
        import time

        now_ms = int(time.time() * 1000)
        for state in await self._core.store().list_channels():
            if state.sealed:
                continue
            if state.close_requested_at is not None:
                # A settle stranded by a previous process: retry promptly.
                if state.settled_signature is None:
                    self._lifecycle.touch(state.channel_id, 0.001)
                continue
            if not state.idle_timeout_seconds:
                continue
            elapsed = max(0, now_ms - state.last_activity_at) / 1000
            self._lifecycle.touch(state.channel_id, max(0.001, state.idle_timeout_seconds - elapsed))


def _settlement_in_progress(channel_id: str, settlement: PendingSettlement) -> PaymentError:
    return PaymentError(
        f"settlement {settlement.signature} of channel {channel_id} is in progress",
        code="settlement-in-progress",
    )


def new_session(options: SessionOptions) -> Session:
    """Create the server-side session method."""
    if options.amount == 0:
        raise PaymentError("amount must be positive", code="invalid-config")
    if options.recipient == "":
        raise PaymentError("recipient is required", code="invalid-config")
    try:
        Pubkey.from_string(options.recipient)
    except (ValueError, TypeError) as exc:
        raise PaymentError(f"invalid recipient pubkey: {exc}", code="invalid-config") from exc
    if len(options.splits) > MAX_SPLITS:
        raise PaymentError(f"splits cannot exceed {MAX_SPLITS} entries", code="invalid-config")

    secret_key = options.secret_key
    if secret_key == "":
        import os

        secret_key = os.environ.get(_SECRET_KEY_ENV_VAR, "")
    if secret_key == "":
        raise PaymentError("missing secret key", code="invalid-config")

    currency = options.currency or "USDC"
    decimals = 6 if options.decimals is None else options.decimals
    if isinstance(decimals, bool) or not 0 <= decimals <= 9:
        raise PaymentError("decimals must be an integer from 0 to 9", code="invalid-config")
    network = options.network or "mainnet"
    realm = options.realm or detect_realm()
    try:
        parse_transaction_versions(options.transaction_versions)
    except ValueError as exc:
        raise PaymentError(str(exc), code="invalid-config") from exc
    if options.transaction_versions is not None and not options.transaction_versions:
        raise PaymentError("transactionVersions must accept at least one version", code="invalid-config")

    if options.rpc is None:
        raise PaymentError("session requires an RPC client for funding verification", code="invalid-config")
    rpc = options.rpc
    if options.voucher_signer not in ("client", "operator"):
        raise PaymentError("voucherSigner must be 'client' or 'operator'", code="invalid-config")
    if options.voucher_signer == "operator" and options.signer is None:
        raise PaymentError("operator voucher signing requires signer", code="invalid-config")
    if options.fee_payer and options.signer is None:
        raise PaymentError("fee payer mode requires signer", code="invalid-config")

    store = options.store if options.store is not None else MemoryChannelStore()

    channel_program = options.channel_program or PROGRAM_ID
    operator = options.operator
    if not operator and options.signer is not None:
        operator = str(options.signer.pubkey)
    config = SessionConfig(
        operator=operator,
        recipient=options.recipient,
        splits=options.splits,
        amount=options.amount,
        currency=currency,
        decimals=decimals,
        network=network,
        channel_program=str(channel_program),
        channel_version=options.channel_version,
        channel_hooks=options.channel_hooks,
        token_program=options.token_program,
        suggested_deposit=options.suggested_deposit,
        minimum_deposit=options.minimum_deposit,
        grace_period_seconds=options.grace_period_seconds,
        fee_payer=options.fee_payer,
        fee_payer_key=(str(options.signer.pubkey) if options.fee_payer and options.signer is not None else None),
        fee_payer_signer=(options.signer if options.fee_payer else None),
        transaction_versions=options.transaction_versions,
        min_voucher_delta=options.min_voucher_delta,
        voucher_signer=options.voucher_signer,  # type: ignore[arg-type]
        operator_signer=(options.signer if options.voucher_signer == "operator" and options.signer else None),
        idle_timeout_options_seconds=options.idle_timeout_options_seconds,
        idle_timeout_seconds=options.idle_timeout_seconds,
        current_slot_provider=lambda: rpc.get_slot(),
    )
    try:
        config.channel_deployment()
    except ChannelDeploymentError as exc:
        raise PaymentError(str(exc), code="invalid-config") from exc
    config.verify_open_tx = new_open_tx_verifier(
        config,
        rpc,
        fee_payer_signer=(options.signer if options.fee_payer and options.signer else None),
    )
    config.verify_top_up_tx = new_top_up_tx_verifier(config, store, rpc)
    # The RPC doubles as the fallback source of the challenge's
    # recentBlockhash/recentSlot; hosts can avoid the per-402 round-trip by
    # sharing a cache via ``session.core().with_blockhash_cache(...)``.
    core = SessionServer(config, store, rpc=rpc)
    session = Session(
        core=core,
        secret_key=secret_key,
        realm=realm,
        amount=options.amount,
        currency=(resolve_stablecoin_mint(currency, network) or currency),
        recipient=options.recipient,
        network=network,
        rpc=rpc,
        lifecycle=None,
        signer=options.signer,
    )
    if options.idle_timeout_seconds > 0:
        session._lifecycle = SessionLifecycle(session._close_on_idle)
    return session
