"""Exhaustive coverage for SolanaRpc methods.

Hits every branch in :mod:`solana_pay_kit._paycore.rpc` so the JSON-RPC wrapper meets
the 90 percent line coverage gate: the error branch in ``_call``, both
``get_signature_statuses`` return shapes, ``get_transaction``,
``confirm_transaction`` legacy shim (success and timeout), and
``await_confirmation`` (success, on-chain failure, timeout).
"""

from __future__ import annotations

import pytest

from solana_pay_kit._paycore.errors import PaymentError
from solana_pay_kit._paycore.rpc import SolanaRpc, _RpcError, _RpcResponse


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload

    def raise_for_status(self):
        return None


class _ScriptedClient:
    """Returns the next payload on each post() call."""

    def __init__(self, payloads):
        self._payloads = list(payloads)
        self.calls = 0
        self.last_body = None

    async def post(self, _url, json):
        self.calls += 1
        self.last_body = json
        if len(self._payloads) == 1:
            return _FakeResponse(self._payloads[0])
        return _FakeResponse(self._payloads.pop(0))

    async def aclose(self):
        return None


def _rpc(payloads) -> SolanaRpc:
    rpc = SolanaRpc("http://localhost:9999", timeout=1.0)
    rpc._client = _ScriptedClient(payloads if isinstance(payloads, list) else [payloads])  # type: ignore[assignment]
    return rpc


@pytest.mark.asyncio
async def test_rpc_response_value_attr():
    r = _RpcResponse(42)
    assert r.value == 42


@pytest.mark.asyncio
async def test_call_raises_rpc_error_with_message():
    rpc = _rpc({"error": {"code": -32000, "message": "boom"}, "id": 1})
    with pytest.raises(_RpcError) as exc:
        await rpc._call("foo", [])
    assert "boom" in str(exc.value)
    assert exc.value.code == "payment_invalid"


@pytest.mark.asyncio
async def test_call_raises_rpc_error_without_message():
    rpc = _rpc({"error": {"code": -1}, "id": 1})
    with pytest.raises(_RpcError):
        await rpc._call("foo", [])


@pytest.mark.asyncio
async def test_get_signature_statuses_returns_value_list():
    payload = {"result": {"value": [{"confirmationStatus": "confirmed", "err": None}]}, "id": 1}
    rpc = _rpc(payload)
    out = await rpc.get_signature_statuses(["sig1"])
    assert out == [{"confirmationStatus": "confirmed", "err": None}]


@pytest.mark.asyncio
async def test_get_signature_statuses_returns_empty_on_null_result():
    rpc = _rpc({"result": None, "id": 1})
    assert await rpc.get_signature_statuses(["s"]) == []


@pytest.mark.asyncio
async def test_get_signature_statuses_returns_empty_on_null_value():
    rpc = _rpc({"result": {"value": None}, "id": 1})
    assert await rpc.get_signature_statuses(["s"]) == []


@pytest.mark.asyncio
async def test_get_transaction_returns_wrapped_value():
    rpc = _rpc({"result": {"slot": 100}, "id": 1})
    resp = await rpc.get_transaction("sig")
    assert resp.value == {"slot": 100}
    # Confirm parameters were sent with jsonParsed + commitment.
    body = rpc._client.last_body  # type: ignore[attr-defined]
    assert body["method"] == "getTransaction"
    assert body["params"][1]["encoding"] == "jsonParsed"
    assert body["params"][1]["maxSupportedTransactionVersion"] == 1


@pytest.mark.asyncio
async def test_confirm_transaction_success():
    payload = {"result": {"value": [{"confirmationStatus": "finalized", "err": None}]}, "id": 1}
    rpc = _rpc(payload)
    resp = await rpc.confirm_transaction("sig")
    assert resp.value == [{"err": None}]


@pytest.mark.asyncio
async def test_confirm_transaction_timeout():
    # Returns processed (not confirmed/finalized) — caller should exit on max attempts.
    rpc = SolanaRpc("http://localhost:9999")
    # Always returns "processed" status so confirm_transaction loops 40x and returns timeout.
    rpc._client = _ScriptedClient([{"result": {"value": [{"confirmationStatus": "processed"}]}, "id": 1}])  # type: ignore[assignment]
    # Speed up: monkeypatch asyncio.sleep on the module
    import solana_pay_kit._paycore.rpc as rpc_mod

    async def _noop_sleep(_s):
        return None

    original = rpc_mod.asyncio.sleep
    rpc_mod.asyncio.sleep = _noop_sleep  # type: ignore[assignment]
    try:
        resp = await rpc.confirm_transaction("sig")
    finally:
        rpc_mod.asyncio.sleep = original  # type: ignore[assignment]
    assert resp.value == [{"err": "timeout"}]


@pytest.mark.asyncio
async def test_await_confirmation_success_confirmed():
    rpc = _rpc({"result": {"value": [{"confirmationStatus": "confirmed", "err": None}]}, "id": 1})
    await rpc.await_confirmation("sig", attempts=1, delay_seconds=0)


@pytest.mark.asyncio
async def test_await_confirmation_success_finalized():
    rpc = _rpc({"result": {"value": [{"confirmationStatus": "finalized", "err": None}]}, "id": 1})
    await rpc.await_confirmation("sig", attempts=1, delay_seconds=0)


@pytest.mark.asyncio
async def test_await_confirmation_raises_on_onchain_err():
    rpc = _rpc(
        {
            "result": {
                "value": [
                    {
                        "confirmationStatus": "confirmed",
                        "err": {"InstructionError": [0, "BorshIoError"]},
                    }
                ]
            },
            "id": 1,
        }
    )
    with pytest.raises(PaymentError) as exc:
        await rpc.await_confirmation("sig", attempts=1, delay_seconds=0)
    assert exc.value.code == "transaction-failed"
    assert "failed on-chain" in str(exc.value)


@pytest.mark.asyncio
async def test_await_confirmation_timeout():
    # Status always None inside list => never confirmed; raises transaction-not-found.
    rpc = _rpc({"result": {"value": [None]}, "id": 1})
    with pytest.raises(PaymentError) as exc:
        await rpc.await_confirmation("sig", attempts=2, delay_seconds=0)
    assert exc.value.code == "transaction-not-found"


@pytest.mark.asyncio
async def test_await_confirmation_timeout_with_processed_status():
    # Status dict but not yet confirmed.
    rpc = _rpc({"result": {"value": [{"confirmationStatus": "processed", "err": None}]}, "id": 1})
    with pytest.raises(PaymentError) as exc:
        await rpc.await_confirmation("sig", attempts=2, delay_seconds=0)
    assert exc.value.code == "transaction-not-found"


@pytest.mark.asyncio
async def test_aclose_calls_underlying_client():
    rpc = _rpc({"result": None, "id": 1})
    await rpc.aclose()
    # Survives without error.


@pytest.mark.asyncio
async def test_get_latest_blockhash_returns_value_blockhash():
    # Regression: the x402 client's blockhash fallback calls
    # rpc.get_latest_blockhash() and reads resp.value.blockhash. Manual DX
    # caught that SolanaRpc lacked this method entirely.
    payload = {
        "result": {
            "context": {"slot": 1},
            "value": {"blockhash": "Bh11111111111111111111111111111111111111111", "lastValidBlockHeight": 200},
        },
        "id": 1,
    }
    rpc = _rpc(payload)
    resp = await rpc.get_latest_blockhash()
    assert resp.value.blockhash == "Bh11111111111111111111111111111111111111111"
    # The envelope's current slot is surfaced as context.slot so challenge
    # issuance stamps recentSlot without a separate getSlot round-trip.
    assert resp.context is not None and resp.context.slot == 1


@pytest.mark.asyncio
async def test_get_latest_blockhash_tolerates_missing_context_slot():
    payload = {
        "result": {"value": {"blockhash": "Bh11111111111111111111111111111111111111111"}},
        "id": 1,
    }
    resp = await _rpc(payload).get_latest_blockhash()
    assert resp.context is not None and resp.context.slot is None


@pytest.mark.asyncio
async def test_get_latest_blockhash_rejects_missing_blockhash():
    rpc = _rpc({"result": {"value": {}}, "id": 1})
    with pytest.raises(_RpcError):
        await rpc.get_latest_blockhash()


@pytest.mark.asyncio
async def test_get_slot_returns_integer_and_rejects_garbage():
    assert await _rpc({"result": 12345, "id": 1}).get_slot() == 12345
    with pytest.raises(_RpcError):
        await _rpc({"result": "not-a-slot", "id": 1}).get_slot()


@pytest.mark.asyncio
async def test_status_read_defaults_to_the_recent_status_cache():
    rpc = _rpc({"result": {"value": [None]}})
    await rpc.get_signature_statuses(["sig"])
    assert rpc._client.last_body["params"][1] == {"searchTransactionHistory": False}  # type: ignore[attr-defined]


@pytest.mark.asyncio
async def test_status_read_for_recovery_searches_transaction_history():
    """A payment confirmed long ago has left the node's recent status cache;
    a recovery read must still find it when the node keeps history."""
    rpc = _rpc({"result": {"value": [{"err": None, "confirmationStatus": "finalized"}]}})
    await rpc.get_signature_statuses(["sig"], search_transaction_history=True)
    assert rpc._client.last_body["params"][1] == {"searchTransactionHistory": True}  # type: ignore[attr-defined]


@pytest.mark.asyncio
async def test_await_confirmation_forwards_the_history_flag():
    rpc = _rpc({"result": {"value": [{"err": None, "confirmationStatus": "finalized"}]}})
    await rpc.await_confirmation("sig", attempts=1, delay_seconds=0, search_transaction_history=True)
    assert rpc._client.last_body["params"][1] == {"searchTransactionHistory": True}  # type: ignore[attr-defined]


@pytest.mark.asyncio
async def test_is_blockhash_valid_reads_the_boolean_and_rejects_garbage():
    rpc = _rpc({"result": {"context": {"slot": 1}, "value": True}, "id": 1})
    assert await rpc.is_blockhash_valid("hash") is True
    assert rpc._client.last_body["method"] == "isBlockhashValid"  # type: ignore[attr-defined]
    assert rpc._client.last_body["params"] == ["hash", {"commitment": "confirmed"}]  # type: ignore[attr-defined]
    assert await _rpc({"result": {"value": False}, "id": 1}).is_blockhash_valid("hash") is False
    with pytest.raises(_RpcError):
        await _rpc({"result": {"value": "yes"}, "id": 1}).is_blockhash_valid("hash")


@pytest.mark.asyncio
async def test_get_account_info_with_context_shapes():
    data = "AQID"
    rpc = _rpc({"result": {"context": {"slot": 9}, "value": {"owner": "o", "data": [data, "base64"]}}})
    assert await rpc.get_account_info_with_context("a", min_context_slot=5) == (9, (b"\x01\x02\x03", "o"))
    assert rpc._client.last_body["params"][1]["minContextSlot"] == 5  # type: ignore[attr-defined]
    rpc = _rpc({"result": {"context": {"slot": True}, "value": {"owner": "o", "data": data}}})
    assert await rpc.get_account_info_with_context("a") == (None, (b"\x01\x02\x03", "o"))
    assert "minContextSlot" not in rpc._client.last_body["params"][1]  # type: ignore[attr-defined]
    for value in (None, {"owner": "", "data": data}, {"owner": "o", "data": 7}):
        rpc = _rpc({"result": {"context": {"slot": 3}, "value": value}})
        assert await rpc.get_account_info_with_context("a") == (3, None)
    assert await _rpc({"result": None}).get_account_info_with_context("a") == (None, None)


@pytest.mark.asyncio
async def test_simulate_transaction_shapes():
    sim = await _rpc({"result": {"value": {"err": None, "logs": ["ok"]}}}).simulate_transaction(b"\x00")
    assert sim == {"err": None, "logs": ["ok"]}
    assert await _rpc({"result": None}).simulate_transaction(b"\x00") == {}


async def test_get_program_accounts_decodes_each_account():
    account = {"data": ["AQI=", "base64"], "owner": "Prog"}
    rpc = _rpc([{"result": [{"pubkey": "A", "account": account}, {"pubkey": "B", "account": None}, "junk"]}])
    assert await rpc.get_program_accounts("Prog", [{"dataSize": 2}]) == [("A", b"\x01\x02")]
    with pytest.raises(_RpcError, match="no account list"):
        await _rpc([{"result": None}]).get_program_accounts("Prog", [])


async def test_get_first_block_reads_the_first_block_from_the_slot():
    rpc = _rpc([{"result": [12]}, {"result": 1_700_000_000}])
    assert await rpc.get_first_block(10) == (12, 1_700_000_000)
    assert rpc._client.last_body["params"] == [12]  # type: ignore[attr-defined]
    with pytest.raises(_RpcError, match="no block at or after slot 10"):
        await _rpc([{"result": []}]).get_first_block(10)
    with pytest.raises(_RpcError, match="no time"):
        await _rpc([{"result": [12]}, {"result": None}]).get_first_block(10)
