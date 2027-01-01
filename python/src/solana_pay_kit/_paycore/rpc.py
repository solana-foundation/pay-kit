"""Thin async Solana JSON-RPC client.

The ``solana-py`` package depends on ``solders`` for response parsing; some
``sendTransaction`` failure paths panic inside the Rust extension on
unexpected error shapes (observed against Surfpool 1.1.1: ``missing field
'data'`` panic when an InstructionError surfaces). We bypass solders here
and parse the JSON-RPC envelope directly so the Python server never crashes
the request thread on an upstream error.

This module intentionally implements only the methods the server needs:

* ``send_raw_transaction``
* ``get_signature_statuses``
* ``get_transaction``

For anything else, callers can continue to use ``solana.rpc.async_api``.
"""

from __future__ import annotations

import asyncio
import base64
import itertools
from dataclasses import dataclass
from enum import Enum
from typing import Any

import httpx

from solana_pay_kit._paycore.errors import PaymentError
from solana_pay_kit._paycore.solana import TOKEN_ACCOUNT_BASE_SIZE

# Solana getMultipleAccounts accepts at most 100 addresses per request.
_MAX_MULTIPLE_ACCOUNTS = 100


class _RpcError(PaymentError):
    """JSON-RPC level error from a Solana node."""

    rpc_code: int | None = None


class PreflightRejectedError(_RpcError):
    """``sendTransaction`` failed preflight simulation (JSON-RPC -32002).

    The one send failure that proves the node did not forward the
    transaction; every other send error leaves the outcome unknown.
    """


#: JSON-RPC error code of a ``sendTransaction`` preflight failure.
_PREFLIGHT_FAILURE_CODE = -32002


class _RpcResponse:
    """Minimal value-wrapper matching the ``solana-py`` AsyncClient
    response shape that the rest of the codebase expects (``.value``
    attribute access, plus ``.context.slot`` where the RPC envelope
    carries one). Extracted to module level so the same wrapper
    is reused by ``send_raw_transaction``, ``get_transaction``, and the
    legacy ``confirm_transaction`` shim instead of being redeclared
    inside each method body.
    """

    __slots__ = ("context", "value")

    def __init__(self, value: Any, context: _RpcContext | None = None) -> None:
        self.value = value
        self.context = context


class _RpcContext:
    """``.slot`` holder matching the ``solana-py`` response ``context`` shape.

    ``get_latest_blockhash`` exposes it so challenge issuance can take the
    current slot (the channel ``recentSlot``) from the same RPC response as
    the blockhash instead of issuing a separate ``getSlot`` call."""

    __slots__ = ("slot",)

    def __init__(self, slot: int | None) -> None:
        self.slot = slot


class _BlockhashValue:
    """``.blockhash`` holder so ``get_latest_blockhash().value.blockhash``
    matches the ``solana-py`` / solders response shape the x402 client reads."""

    __slots__ = ("blockhash",)

    def __init__(self, blockhash: str) -> None:
        self.blockhash = blockhash


class SolanaRpc:
    """Minimal async JSON-RPC client for the Solana RPC API."""

    def __init__(self, endpoint: str, timeout: float = 30.0) -> None:
        self._endpoint = endpoint
        self._timeout = timeout
        self._client = httpx.AsyncClient(timeout=timeout)
        # ``itertools.count`` returns unique integers atomically at the C
        # level under the GIL, so concurrent ``_call`` invocations on
        # different event loops never collide on the same JSON-RPC id.
        # An ``asyncio.Lock`` would not work here because each loop holds
        # its own lock state; the GIL-backed counter is loop-agnostic.
        self._id_counter = itertools.count(1)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _call(self, method: str, params: list[Any]) -> Any:
        rpc_id = next(self._id_counter)
        body = {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}
        response = await self._client.post(self._endpoint, json=body)
        response.raise_for_status()
        data = response.json()
        if "error" in data:
            err = data["error"]
            message = str(err.get("message") or err)
            # A duplicate broadcast can be rejected before the charge replay
            # store is consulted. Only the RPC's explicit duplicate signal
            # means consumed; preflight/transport failures remain invalid.
            duplicate = method == "sendTransaction" and (
                "already been processed" in message.lower() or "transaction already processed" in message.lower()
            )
            if duplicate:
                raise _RpcError(message, code="signature_consumed")
            if method == "sendTransaction" and err.get("code") == _PREFLIGHT_FAILURE_CODE:
                raise PreflightRejectedError(message, code="payment_invalid")
            error = _RpcError(message, code="payment_invalid")
            error.rpc_code = err.get("code")
            raise error
        return data.get("result")

    async def send_raw_transaction(self, raw_tx: bytes) -> Any:
        encoded = base64.b64encode(raw_tx).decode("ascii")
        signature = await self._call(
            "sendTransaction",
            [encoded, {"encoding": "base64", "skipPreflight": False, "preflightCommitment": "confirmed"}],
        )
        # A non-compliant RPC proxy may return {"result": null} or a non-string
        # body. Validate before the caller writes the signature to the durable
        # replay store; a "None"-keyed entry would persist forever as garbage.
        if not isinstance(signature, str) or not signature.strip():
            raise _RpcError(
                "sendTransaction returned empty or non-string signature",
                code="payment_invalid",
            )

        return _RpcResponse(signature)

    async def get_latest_blockhash(self, commitment: str = "confirmed") -> _RpcResponse:
        """Fetch the latest blockhash. Used by the x402 client when an offer
        omits ``extra.recentBlockhash``. Returns ``resp.value.blockhash``, and
        exposes the envelope's current slot as ``resp.context.slot`` (``None``
        when the endpoint omits it) so challenge issuance can stamp
        ``recentSlot`` without a separate ``getSlot`` round-trip."""
        result = await self._call("getLatestBlockhash", [{"commitment": commitment}])
        blockhash = ((result or {}).get("value") or {}).get("blockhash") if isinstance(result, dict) else None
        if not isinstance(blockhash, str) or not blockhash:
            raise _RpcError("getLatestBlockhash returned no blockhash", code="payment_invalid")
        slot = ((result or {}).get("context") or {}).get("slot") if isinstance(result, dict) else None
        if isinstance(slot, bool) or not isinstance(slot, int) or slot < 0:
            slot = None
        return _RpcResponse(_BlockhashValue(blockhash), context=_RpcContext(slot))

    async def is_blockhash_valid(self, blockhash: str, commitment: str = "confirmed") -> bool:
        """Whether ``blockhash`` is still a live blockhash on this RPC's
        cluster. Clients ask before signing over a challenged blockhash: a
        hash from another cluster would make the signed transaction valid
        there instead of on the network the payment was approved for."""
        result = await self._call("isBlockhashValid", [blockhash, {"commitment": commitment}])
        value = result.get("value") if isinstance(result, dict) else None
        if not isinstance(value, bool):
            raise _RpcError("isBlockhashValid returned no boolean", code="payment_invalid")
        return value

    async def get_slot(self, commitment: str = "confirmed") -> int:
        """Fetch the current slot. Used by SERVERS at challenge-issuance time:
        the program requires ``openSlot <= clock.slot`` with a 1500-slot
        freshness window, so the server stamps the challenge ``recentSlot``
        with the current slot (normally taken from the ``getLatestBlockhash``
        response context; this call is the fallback when a response lacks it).
        Clients take the channel ``openSlot`` from the challenge — they never
        fetch the slot themselves."""
        result = await self._call("getSlot", [{"commitment": commitment}])
        if not isinstance(result, int) or result < 0:
            raise _RpcError("getSlot returned a non-integer slot", code="payment_invalid")
        return result

    async def get_account_info(self, address: str, commitment: str = "confirmed") -> tuple[bytes, str] | None:
        """Fetch an account's raw data bytes and owner (base58), or ``None`` when
        the account is missing. Used to read on-chain payment-channel state
        during x402 ``upto`` verification; the generated ``Channel.deserialize`` then
        parses the returned bytes."""
        result = await self._call("getAccountInfo", [address, {"encoding": "base64", "commitment": commitment}])
        value = (result or {}).get("value") if isinstance(result, dict) else None
        return self._decode_account(value)

    async def get_token_accounts(
        self, addresses: list[str], commitment: str = "confirmed"
    ) -> list[tuple[bytes, str] | None]:
        """Read token-account base data and owners in one bounded RPC batch."""
        if not 1 <= len(addresses) <= _MAX_MULTIPLE_ACCOUNTS:
            raise ValueError("account existence batch must contain 1 to 100 addresses")
        result = await self._call(
            "getMultipleAccounts",
            [
                addresses,
                {
                    "encoding": "base64",
                    "commitment": commitment,
                    # SPL Token and Token-2022 share the 165-byte account base.
                    "dataSlice": {"offset": 0, "length": TOKEN_ACCOUNT_BASE_SIZE},
                },
            ],
        )
        values = result.get("value") if isinstance(result, dict) else None
        if not isinstance(values, list) or len(values) != len(addresses):
            raise _RpcError("getMultipleAccounts returned an invalid account batch", code="payment_invalid")
        return [self._decode_account(value) for value in values]

    @staticmethod
    def _decode_account(value: object) -> tuple[bytes, str] | None:
        if not isinstance(value, dict):
            return None
        owner = value.get("owner")
        if not isinstance(owner, str) or not owner:
            return None
        data_field = value.get("data")
        if isinstance(data_field, list) and data_field and isinstance(data_field[0], str):
            raw = base64.b64decode(data_field[0])
        elif isinstance(data_field, str):
            raw = base64.b64decode(data_field)
        else:
            return None
        return raw, owner

    async def get_account_info_with_context(
        self,
        address: str,
        *,
        min_context_slot: int | None = None,
        commitment: str = "confirmed",
    ) -> tuple[int | None, tuple[bytes, str] | None]:
        """``getAccountInfo`` with the serving bank's slot: ``(slot, (data, owner))``,
        or ``(slot, None)`` for a missing account. ``min_context_slot`` asks the
        node to answer from a bank at or after that slot, so a lagging node cannot
        serve state older than one the caller already accepted."""
        config: dict[str, Any] = {"encoding": "base64", "commitment": commitment}
        if min_context_slot:
            config["minContextSlot"] = min_context_slot
        result = await self._call("getAccountInfo", [address, config])
        slot: int | None = None
        value: Any = None
        if isinstance(result, dict):
            context = result.get("context")
            raw_slot = context.get("slot") if isinstance(context, dict) else None
            slot = raw_slot if isinstance(raw_slot, int) and not isinstance(raw_slot, bool) else None
            value = result.get("value")
        if not isinstance(value, dict):
            return slot, None
        owner = value.get("owner")
        data_field = value.get("data")
        if not isinstance(owner, str) or not owner:
            return slot, None
        if isinstance(data_field, list) and data_field and isinstance(data_field[0], str):
            return slot, (base64.b64decode(data_field[0]), owner)
        if isinstance(data_field, str):
            return slot, (base64.b64decode(data_field), owner)
        return slot, None

    async def simulate_transaction(self, raw_tx: bytes, commitment: str = "confirmed") -> dict[str, Any]:
        """``simulateTransaction`` of signed wire bytes; returns the ``value``
        object (``err``, ``logs``)."""
        encoded = base64.b64encode(raw_tx).decode("ascii")
        result = await self._call(
            "simulateTransaction",
            [encoded, {"encoding": "base64", "commitment": commitment, "sigVerify": True}],
        )
        value = result.get("value") if isinstance(result, dict) else None
        return value if isinstance(value, dict) else {}

    async def get_program_accounts(
        self, program_id: str, filters: list[dict[str, Any]], commitment: str = "confirmed"
    ) -> list[tuple[str, bytes]]:
        """``getProgramAccounts``: the ``(address, data)`` of each account of
        ``program_id`` that matches every filter."""
        result = await self._call(
            "getProgramAccounts",
            [program_id, {"encoding": "base64", "commitment": commitment, "filters": filters}],
        )
        if not isinstance(result, list):
            raise _RpcError("getProgramAccounts returned no account list", code="payment_invalid")
        found: list[tuple[str, bytes]] = []
        for entry in result:
            account = self._decode_account(entry.get("account")) if isinstance(entry, dict) else None
            if account is not None:
                found.append((str(entry.get("pubkey")), account[0]))
        return found

    async def get_first_block(self, slot: int) -> tuple[int, int]:
        """``(slot, unix time)`` of the first block at or after ``slot`` the node
        has: ``getBlockTime`` alone fails for a skipped slot or a pruned block."""
        blocks = await self._call("getBlocksWithLimit", [slot, 1, {"commitment": "confirmed"}])
        if not isinstance(blocks, list) or not blocks:
            raise _RpcError(f"no block at or after slot {slot}", code="payment_invalid")
        result = await self._call("getBlockTime", [blocks[0]])
        if isinstance(result, bool) or not isinstance(result, int):
            raise _RpcError("getBlockTime returned no time", code="payment_invalid")
        return blocks[0], result

    async def get_signature_statuses(
        self, signatures: list[str], *, search_transaction_history: bool = False
    ) -> list[Any]:
        """``getSignatureStatuses``. The default reads the node's recent
        status cache, enough right after a send; a read that reconciles an
        earlier payment sets ``search_transaction_history`` so a payment that
        has left that cache is still found on a node that keeps history."""
        result = await self._call(
            "getSignatureStatuses",
            [signatures, {"searchTransactionHistory": search_transaction_history}],
        )
        return (result or {}).get("value") or []

    async def confirm_transaction(self, signature: Any, *_args: Any, **_kwargs: Any) -> Any:
        """Compatibility shim matching the ``solana-py`` AsyncClient
        ``confirm_transaction`` shape. Not used on the production
        settlement path (the server uses ``await_confirmation`` with
        discriminated error codes); kept so embedders that bind a
        legacy ``solana.rpc.async_api.AsyncClient``-compatible interface
        still get the expected response shape.
        """
        for _ in range(40):
            statuses = await self.get_signature_statuses([str(signature)])
            status = statuses[0] if statuses else None
            if isinstance(status, dict) and status.get("confirmationStatus") in {"confirmed", "finalized"}:
                return _RpcResponse([{"err": status.get("err")}])
            await asyncio.sleep(0.25)
        return _RpcResponse([{"err": "timeout"}])

    async def get_transaction(self, signature: Any, **_kwargs: Any) -> Any:
        result = await self._call(
            "getTransaction",
            [
                str(signature),
                {
                    "encoding": "jsonParsed",
                    "commitment": "confirmed",
                    "maxSupportedTransactionVersion": 1,
                },
            ],
        )
        return _RpcResponse(result)

    async def await_confirmation(
        self,
        signature: str,
        attempts: int = 40,
        delay_seconds: float = 0.25,
        *,
        search_transaction_history: bool = False,
    ) -> None:
        """Poll getSignatureStatuses until the signature reaches at least
        confirmed. Raises PaymentError with discriminated codes:

        - ``transaction-failed`` when the cluster reports a non-null
          ``err`` (the transaction was included in a block but reverted).
        - ``transaction-not-found`` when the status never reaches the
          confirmed/finalized threshold inside the polling window.

        Discriminating these two cases lets the caller surface accurate
        diagnostics; the canonical code mapping in ``_errors`` collapses
        both to the same client-facing 402 body, so no client behaviour
        changes.
        """
        for _ in range(attempts):
            statuses = await self.get_signature_statuses(
                [signature], search_transaction_history=search_transaction_history
            )
            outcome = settlement_outcome(statuses[0] if statuses else None)
            if outcome.state is SettlementState.FAILED:
                raise PaymentError(
                    f"transaction {signature} failed on-chain: {outcome.detail}",
                    code="transaction-failed",
                )
            if outcome.state is SettlementState.CONFIRMED:
                return
            await asyncio.sleep(delay_seconds)
        raise PaymentError(
            f"timed out awaiting confirmation for {signature}",
            code="transaction-not-found",
        )


class SettlementState(Enum):
    """What a status read proves about a payment that may have been sent."""

    #: Confirmed or finalized without an error.
    CONFIRMED = "confirmed"
    #: Included in a block with an error: it moved nothing.
    FAILED = "failed"
    #: Anything else: no status, not yet confirmed, or the read itself
    #: failed. Never proof that the payment did not land.
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class SettlementOutcome:
    state: SettlementState
    #: The on-chain error for ``FAILED``, a diagnostic otherwise.
    detail: object = None


def settlement_outcome(status: object) -> SettlementOutcome:
    """Classify one ``getSignatureStatuses`` entry."""
    if not isinstance(status, dict):
        return SettlementOutcome(SettlementState.UNKNOWN, "no status")
    err = status.get("err")
    if err is not None:
        return SettlementOutcome(SettlementState.FAILED, err)
    if status.get("confirmationStatus") in {"confirmed", "finalized"}:
        return SettlementOutcome(SettlementState.CONFIRMED)
    return SettlementOutcome(SettlementState.UNKNOWN, "not confirmed yet")


async def reconcile_settlement(rpc: Any, signature: str) -> SettlementOutcome:
    """One status read for a payment sent by an earlier request.

    Searches the node's transaction history (a retry can come after the
    payment left the recent status cache), and a read that fails (a JSON-RPC
    error, a transport error) is ``UNKNOWN``: a node outage is never proof
    that the payment did not land, so the caller keeps it pending.
    """
    try:
        statuses = await rpc.get_signature_statuses([signature], search_transaction_history=True)
    except Exception as exc:  # noqa: BLE001 - any failed read leaves the outcome unknown
        return SettlementOutcome(SettlementState.UNKNOWN, f"status read failed: {exc}")
    return settlement_outcome(statuses[0] if statuses else None)


def proves_settlement_failed(exc: BaseException) -> bool:
    """Whether an error raised while confirming a sent payment proves it
    failed on-chain. Only ``transaction-failed`` does; a timeout, a JSON-RPC
    error or a transport error leaves the payment possibly landed."""
    return isinstance(exc, PaymentError) and exc.code == "transaction-failed"


def is_refused(exc: BaseException) -> bool:
    """Whether a ``sendTransaction`` error is a node's verdict on the
    transaction itself: preflight, signature verification or decoding failed.
    It was not forwarded, and sending the same bytes again does not help."""
    return isinstance(exc, PreflightRejectedError) or (isinstance(exc, _RpcError) and exc.rpc_code in (-32003, -32602))


def is_not_sent(exc: BaseException) -> bool:
    """Whether a ``sendTransaction`` error proves that no node took the
    transaction: a refusal (:func:`is_refused`), a denied or rate-limited
    request, an unhealthy node, or a connection that was never made. Any other
    error leaves it open."""
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code in (401, 403, 429)
    if isinstance(exc, _RpcError):
        message = str(exc).lower()
        # Providers use codes of their own for a rate limit.
        limited = any(text in message for text in ("rate limit", "request limit", "too many requests"))
        return limited or is_refused(exc) or exc.rpc_code in (429, -32429, -32005)
    return isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout))
