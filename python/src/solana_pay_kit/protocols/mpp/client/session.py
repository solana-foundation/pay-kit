"""Client-side session intent implementation.

:class:`ActiveSession` tracks an open payment channel and signs cumulative
vouchers for each metered API call. Vouchers are Ed25519-signed over the
on-chain Borsh voucher layout used by the payment-channels program, so the same
bytes the server verifies on the HTTP credential are the bytes the on-chain
settle instruction consumes.

The challenge-driven open layer derives the channel from the final session
request and assembles the payer-signed transaction the server verifies,
broadcasts, and confirms. Client-signed channels issue cumulative vouchers;
operator-signed channels attach their reusable payer proof to ``use`` actions.

Voucher signatures and credentials are byte-deterministic: the signed preimage
and the JCS-canonicalized credential are fully specified by the MPP session
intent, so a given session state always produces the same bytes on the wire.

Signing uses the native solana-keychain asynchronous message-signer interface.
"""

from __future__ import annotations

from typing import Any

from solana_keychain import SolanaSigner as VoucherSigner

from solana_pay_kit.protocols.mpp._paymentchannels import voucher_message_bytes
from solana_pay_kit.protocols.mpp.core.base64url import decode_json
from solana_pay_kit.protocols.mpp.core.headers import format_authorization, parse_www_authenticate
from solana_pay_kit.protocols.mpp.core.types import PaymentChallenge, PaymentCredential
from solana_pay_kit.protocols.mpp.intents.session import (
    DEFAULT_SESSION_EXPIRES_AT,
    ClosePayload,
    OpenPayload,
    SessionAction,
    SessionAuthentication,
    SessionRequest,
    SignedVoucher,
    TopUpPayload,
    UsePayload,
    VoucherData,
    VoucherPayload,
    _parse_base_units,
)

__all__ = [
    "DEFAULT_VOUCHER_EXPIRES_AT",
    "VoucherSigner",
    "ActiveSession",
    "serialize_session_credential",
    "parse_session_challenge",
]

#: Default voucher expiry: 2100-01-01T00:00:00Z. Stays below JavaScript's max
#: safe integer so JSON intermediaries do not round it before the credential is
#: decoded.
DEFAULT_VOUCHER_EXPIRES_AT = DEFAULT_SESSION_EXPIRES_AT

# The session intent name carried in a challenge ``intent`` field.
_SESSION_INTENT = "session"

# u64 upper bound; the cumulative watermark is a Solana base-unit amount and the
# voucher preimage packs it as a little-endian u64. A computed watermark that
# exceeds this bound is rejected rather than allowed to wrap.
_U64_MAX = (1 << 64) - 1


def _pubkey_str(signer: VoucherSigner) -> str:
    """Return the native signer's public key as base58."""
    return str(signer.pubkey)


class ActiveSession:
    """Tracks the client-side state of an active payment session.

    Holds the session signing key and advances the cumulative watermark with
    each signed voucher. Vouchers are cumulative high-water marks: each one MUST
    strictly exceed the previous, and the signer's public key becomes the
    ``authorizedSigner`` passed to the server in the open action.

    Not safe for concurrent use; serialize access or guard it with a lock.
    """

    def __init__(
        self,
        channel_id: Any,
        signer: VoucherSigner,
        expires_at: int = DEFAULT_VOUCHER_EXPIRES_AT,
        *,
        cumulative: int = 0,
    ) -> None:
        """Create a session tracker for ``channel_id`` signing with ``signer``.

        ``channel_id`` is a solders ``Pubkey`` (the on-chain channel address
        obtained after opening); ``signer`` satisfies the :class:`VoucherSigner`
        contract; ``expires_at`` is the Unix timestamp applied to newly signed
        vouchers, defaulting to :data:`DEFAULT_VOUCHER_EXPIRES_AT`;
        ``cumulative`` seeds the watermark when resuming a known channel
        position (the payment-channel openers use it to write the starting
        ``cumulative`` value).
        """
        self._channel_id = channel_id
        self._signer = signer
        self._expires_at = expires_at
        self._cumulative = cumulative
        self._recorded: SignedVoucher | None = None

    @classmethod
    def at_expiry(cls, channel_id: Any, signer: VoucherSigner, expires_at: int) -> ActiveSession:
        """Create a session tracker with an explicit voucher expiry."""
        return cls(channel_id, signer, expires_at)

    @property
    def cumulative(self) -> int:
        """Current cumulative watermark (base units)."""
        return self._cumulative

    @property
    def expires_at(self) -> int:
        """Expiry timestamp applied to newly signed vouchers."""
        return self._expires_at

    @property
    def channel_id(self) -> Any:
        """On-chain channel address (solders ``Pubkey``)."""
        return self._channel_id

    @property
    def channel_id_string(self) -> str:
        """Channel address as base58."""
        return str(self._channel_id)

    @property
    def authorized_signer(self) -> str:
        """Session signing key as base58, for the open action payload."""
        return _pubkey_str(self._signer)

    def set_expires_at(self, expires_at: int) -> None:
        """Update the expiry timestamp used for subsequent vouchers."""
        self._expires_at = expires_at

    # -- voucher signing ----------------------------------------------------

    async def prepare_voucher(self, cumulative: int) -> SignedVoucher:
        """Sign a voucher without advancing the local watermark.

        This keeps ack/commit transports safe to retry: a failed commit can be
        resent with the same cumulative amount without the local state drifting
        ahead of the server. ``cumulative`` MUST strictly exceed the current
        watermark.
        """
        if cumulative <= self._cumulative:
            raise ValueError(f"voucher cumulative {cumulative} must exceed current watermark {self._cumulative}")
        return await self._sign(cumulative)

    async def _sign(self, cumulative: int) -> SignedVoucher:
        data = VoucherData(
            channel_id=self.channel_id_string,
            cumulative_amount=str(cumulative),
            expires_at=self._expires_at,
        )

        preimage = voucher_message_bytes(self._channel_id, cumulative, self._expires_at)
        signature = str(await self._signer.sign_message(preimage))
        return SignedVoucher(
            data=data,
            signer=self.authorized_signer,
            signature=signature,
        )

    async def prepare_increment(self, amount: int) -> SignedVoucher:
        """Sign a voucher adding ``amount`` to the current cumulative without
        advancing the watermark.
        """
        return await self.prepare_voucher(self._add_cumulative(amount))

    def record_voucher(self, voucher: SignedVoucher) -> None:
        """Advance the local watermark to a prepared voucher the server accepted.

        The voucher's channel MUST match this session and its cumulative MUST
        strictly exceed the current watermark.
        """
        if voucher.data.channel_id != self.channel_id_string:
            raise ValueError(
                f"voucher channel {voucher.data.channel_id} does not match active session {self.channel_id_string}"
            )
        try:
            cumulative = _parse_base_units(voucher.data.cumulative_amount)
        except ValueError as exc:
            raise ValueError("invalid voucher cumulative") from exc
        if cumulative <= self._cumulative:
            raise ValueError(f"voucher cumulative {cumulative} must exceed current watermark {self._cumulative}")
        self._cumulative = cumulative
        self._recorded = voucher

    def reconcile_settled(self, settled: int) -> None:
        """Reconcile the watermark to a server-settled cumulative, e.g. the
        ``cumulative`` of a ``replayed`` commit receipt.

        Advances to ``settled`` only when it is ahead of the current watermark
        and never regresses, so retrying a delivery the server already accepted
        catches the client up without recording a freshly prepared voucher.
        """
        if settled > self._cumulative:
            self._cumulative = settled

    async def sign_voucher(self, cumulative: int) -> SignedVoucher:
        """Sign a voucher with an absolute cumulative amount and advance the
        local watermark.

        ``cumulative`` MUST strictly exceed the current watermark.
        """
        voucher = await self.prepare_voucher(cumulative)
        self.record_voucher(voucher)
        return voucher

    async def sign_increment(self, amount: int) -> SignedVoucher:
        """Sign a voucher adding ``amount`` to the current cumulative."""
        return await self.sign_voucher(self._add_cumulative(amount))

    # -- action builders ----------------------------------------------------

    async def voucher_action(self, amount: int) -> SessionAction:
        """Sign a fresh increment and wrap it as a voucher action."""
        voucher = await self.sign_increment(amount)
        return SessionAction.voucher_action(VoucherPayload(channel_id=voucher.data.channel_id, voucher=voucher))

    async def close_action(
        self,
        final_increment: int = 0,
        *,
        authentication: SessionAuthentication | None = None,
    ) -> SessionAction:
        """Build a cooperative close action.

        A close with ``authentication`` is the operator-signed path and carries
        the payer proof. A client-signed close always carries a voucher: one
        last voucher when ``final_increment`` is greater than zero, otherwise
        the voucher at the watermark. It raises before the first voucher.
        """
        payload = ClosePayload(
            channel_id=self.channel_id_string,
            authentication=authentication,
        )
        if final_increment > 0:
            payload.voucher = await self.sign_increment(final_increment)
        elif authentication is None:
            payload.voucher = await self._watermark_voucher()
        return SessionAction.close_action(payload)

    async def _watermark_voucher(self) -> SignedVoucher:
        # The server matches the recorded voucher's signature, so prefer it; a
        # resumed or reconciled session has none there and signs again.
        recorded = self._recorded
        if recorded is not None and _parse_base_units(recorded.data.cumulative_amount) == self._cumulative:
            return recorded
        if self._cumulative == 0:
            raise ValueError("close needs a voucher and nothing was spent on this channel yet")
        return await self._sign(self._cumulative)

    def open_payment_channel_action(
        self,
        deposit: int,
        payer: str,
        payee: str,
        mint: str,
        salt: int,
        grace_period: int,
        open_slot: int,
        transaction: str,
        *,
        authentication: SessionAuthentication | None = None,
        idle_timeout_seconds: int | None = None,
    ) -> SessionAction:
        """Build a payment-channel open action carrying the full channel
        parameters.

        ``open_slot`` is the slot the channel was derived
        and opened at (the channel ``openSlot``, a channel PDA seed).
        """
        return SessionAction.open_action(
            OpenPayload(
                channel_id=self.channel_id_string,
                payer=payer,
                payee=payee,
                mint=mint,
                authorized_signer=self.authorized_signer,
                salt=salt,
                deposit_amount=str(deposit),
                grace_period_seconds=grace_period,
                idle_timeout_seconds=idle_timeout_seconds,
                open_slot=open_slot,
                authentication=authentication,
                transaction=transaction,
            )
        )

    def use_action(self, authentication: SessionAuthentication) -> SessionAction:
        """Build an authenticated operator-mode use action."""
        return SessionAction.use_action(UsePayload(channel_id=self.channel_id_string, authentication=authentication))

    def top_up_action(self, additional_amount: int, transaction: str) -> SessionAction:
        """Build a top-up action carrying a signed transaction."""
        return SessionAction.top_up_action(
            TopUpPayload(
                channel_id=self.channel_id_string,
                additional_amount=str(additional_amount),
                transaction=transaction,
            )
        )

    # -- credential framing -------------------------------------------------

    def serialize_session_credential(
        self,
        challenge: PaymentChallenge,
        action: SessionAction,
    ) -> str:
        """Build the ``Payment <base64url(JCS)>`` Authorization header value.

        Echoes ``challenge`` and JCS-canonicalizes the credential, reusing the
        same core wire layer the charge client uses.
        """
        return serialize_session_credential(challenge, action)

    # -- internals ----------------------------------------------------------

    def _add_cumulative(self, amount: int) -> int:
        """Add ``amount`` to the current watermark, rejecting u64 overflow.

        Guards against a wrapped watermark ever being signed: if the sum exceeds
        the u64 range the voucher would pack, it raises instead of wrapping.
        """
        nxt = self._cumulative + amount
        if nxt > _U64_MAX:
            raise ValueError(f"voucher cumulative overflows u64: {self._cumulative} + {amount}")
        return nxt


def serialize_session_credential(
    challenge: PaymentChallenge,
    action: SessionAction,
) -> str:
    """Build an Authorization header value for a session action.

    Echoes the challenge and JCS-canonicalizes the credential, producing
    ``"Payment <base64url(JCS(PaymentCredential))>"``, the credential framing the
    MPP "Payment" HTTP auth scheme defines for session actions.
    """
    credential = PaymentCredential(
        challenge=challenge.to_echo(),
        payload=action.to_dict(),
    )
    return format_authorization(credential)


def parse_session_challenge(header: str) -> tuple[PaymentChallenge, SessionRequest]:
    """Parse a WWW-Authenticate header into the challenge and session request.

    Rejects non-session intents so callers do not accidentally treat a charge
    challenge as a session.
    """
    challenge = parse_www_authenticate(header)
    if challenge.intent != _SESSION_INTENT:
        raise ValueError(f"challenge intent {challenge.intent!r} is not a session")
    request = SessionRequest.from_dict(decode_json(challenge.request))
    return challenge, request
