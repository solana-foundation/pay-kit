"""Exception hierarchy for solana_pay_kit.

Two families share the :class:`PayKitError` root:

* Boot-time configuration errors (:class:`ConfigurationError` and friends)
  surface invalid gate registries, fee math, signer secrets, or network
  config before any request is served.
* Request-time errors (:class:`PaymentRequiredError`, :class:`InvalidProofError`,
  :class:`ProtocolNotSupportedError`) carry an :attr:`http_status` so framework
  adapters can render the right HTTP response (402 for missing/invalid proof,
  406 for an unsupported protocol).

``InvalidProofError.code`` carries the canonical cross-SDK L6 error string
(e.g. ``charge_request_mismatch``, ``signature_consumed``). Adapters map the
underlying ``solana_pay_kit.protocols.mpp`` ``PaymentError.code`` to these at the boundary via
``solana_pay_kit._paycore.errors.canonical_code``.
"""

from __future__ import annotations

__all__ = [
    "PayKitError",
    "ConfigurationError",
    "DemoSignerOnMainnetError",
    "InvalidKeyError",
    "MixedCurrenciesError",
    "ProtocolIncompatibleError",
    "InvalidProofError",
    "ChallengeExpiredError",
    "SettlementInProgressError",
    "PaymentRequiredError",
    "ProtocolNotSupportedError",
]


class PayKitError(Exception):
    """Root of every solana_pay_kit exception; catch this for a generic handler."""

    @property
    def response_headers(self) -> dict[str, str]:
        """Extra headers framework adapters set on the error response."""
        return {}


class ConfigurationError(PayKitError):
    """Boot-time misconfiguration the operator must resolve before serving."""


class DemoSignerOnMainnetError(ConfigurationError):
    """The package-shipped demo signer was paired with solana_mainnet."""


class InvalidKeyError(PayKitError):
    """A signer secret could not be parsed (bad JSON/byte length/base58/hex)."""


class MixedCurrenciesError(ConfigurationError):
    """A gate or price sum mixed amounts denominated in different currencies."""


class ProtocolIncompatibleError(ConfigurationError):
    """A gate explicitly accepts a protocol that cannot settle its shape."""


class InvalidProofError(PayKitError):
    """A submitted payment proof is structurally valid but failed verification.

    :meth:`PayCore.process` adds the challenge for a new payment:
    ``challenge_headers`` go on the 402 and ``challenge_body`` holds the
    ``resource`` and ``accepts`` members of its body. Both stay empty where no
    new payment may be asked for (:class:`SettlementInProgressError`).
    """

    def __init__(self, message: str, code: str = "payment_invalid") -> None:
        super().__init__(message)
        self.code = code
        self.challenge_headers: dict[str, str] = {}
        self.challenge_body: dict[str, object] = {}

    @property
    def http_status(self) -> int:
        """HTTP status framework adapters render for an invalid proof."""
        return 402


class SettlementInProgressError(InvalidProofError):
    """The credential's payment may already be broadcast and is unresolved.

    Retry the same credential; never pay a fresh challenge for it. Adapters
    render a ``409`` with ``Retry-After`` and no challenge, as the Rust and Go
    gates do, because a client handed a new challenge could pay twice.
    """

    def __init__(self, message: str, code: str = "settlement_in_progress") -> None:
        super().__init__(message, code=code)

    @property
    def http_status(self) -> int:
        """HTTP status framework adapters render for an unresolved settlement."""
        return 409

    @property
    def response_headers(self) -> dict[str, str]:
        """Ask the client to retry the same credential shortly, uncached."""
        return {"Retry-After": "1", "Cache-Control": "no-store"}


class ChallengeExpiredError(InvalidProofError):
    """A credential's challenge aged past its expiry; re-issue a fresh one."""

    def __init__(self, message: str = "challenge expired", code: str = "challenge_expired") -> None:
        super().__init__(message, code=code)


class PaymentRequiredError(PayKitError):
    """A request reached a gated route without a valid payment."""

    @property
    def http_status(self) -> int:
        """HTTP status framework adapters render when payment is required."""
        return 402


class ProtocolNotSupportedError(PayKitError):
    """The client requested a protocol the server's config does not accept."""

    @property
    def http_status(self) -> int:
        """HTTP status framework adapters render for an unsupported protocol."""
        return 406
