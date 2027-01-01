"""x402 ``upto`` engine flow coverage with a stubbed RPC (never live).

Exercises ``accepts_entry`` / ``challenge_headers`` / ``detect_usage`` /
``settlement_headers``; the full ``verify_open`` path (decode → cosign →
broadcast → confirm → fetch + validate on-chain channel state) with a fake
Borsh-encoded channel account; and ``settle_actual`` for the nonzero (voucher),
zero (no-voucher refund), and ceiling-exceeded cases.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import time
from types import SimpleNamespace
from typing import Any, cast

import httpx
import pytest
from solana_keychain import MemorySigner
from solders.keypair import Keypair  # type: ignore[import-untyped]
from solders.pubkey import Pubkey  # type: ignore[import-untyped]

import solana_pay_kit.protocols.x402.upto as upto_mod
from solana_pay_kit import (
    Config,
    Gate,
    Operator,
    Price,
    Protocol,
    Stablecoin,
    configure,
)
from solana_pay_kit._paycore.errors import PaymentError
from solana_pay_kit._paycore.mints import resolve, token_program_for
from solana_pay_kit._paycore.paymentchannels import Distribution, distribution_hash, find_channel_pda
from solana_pay_kit._paycore.rpc import PreflightRejectedError, SolanaRpc, is_not_sent, is_refused
from solana_pay_kit._paycore.txv1 import decode_transaction
from solana_pay_kit.config import reset
from solana_pay_kit.errors import InvalidProofError
from solana_pay_kit.protocols.x402.client.upto import build_upto_payload, encode_upto_header
from solana_pay_kit.protocols.x402.upto import UptoSettlementPendingError, VerifiedUptoOpen, X402Upto
from solana_pay_kit.protocols.x402.upto.types import UPTO_ERROR_SETTLEMENT_EXCEEDS_AMOUNT, UptoRequirements

from ._channel_fixture import channel_account_bytes

BH = "4vJ9JU1bJJQpUgJ8V6hYz7xXKz4F2tN6aBrZEcD3xKhs"
RECENT_SLOT = 4242


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    reset()
    monkeypatch.setenv("PAY_KIT_DISABLE_PREFLIGHT", "1")
    yield
    reset()


class _FakeRpc:
    """Async RPC stub matching the SolanaRpc surface the engine uses."""

    def __init__(self, holder: dict[str, tuple[bytes, str] | None]) -> None:
        self._holder = holder
        self.sent: list[bytes] = []

    async def send_raw_transaction(self, raw: bytes):
        self.sent.append(raw)
        self._holder["sent"] = raw  # type: ignore[assignment]

        class _Resp:
            value = "SIG-upto"

        return _Resp()

    async def await_confirmation(self, _sig, *_a, **_k) -> None:
        return None

    async def get_account_info(self, _addr: str, commitment: str = "confirmed"):
        # The channel PDA is free until the open lands (Phase 3 step 4).
        if "sent" not in self._holder:
            return None
        return self._holder["account"]

    async def get_latest_blockhash(self, commitment: str = "confirmed"):
        class _V:
            blockhash = BH

        class _Resp:
            value = _V()

        return _Resp()

    async def aclose(self) -> None:
        return None


def _engine(monkeypatch) -> tuple[X402Upto, Config, dict[str, tuple[bytes, str] | None]]:
    op = Operator(signer=MemorySigner(Keypair()), recipient=str(Keypair().pubkey()))
    cfg = configure(
        network="solana_localnet",
        preflight=False,
        accept=(Protocol.X402,),
        operator=op,
        rpc_url="http://127.0.0.1:8899",
    )
    eng = X402Upto(cfg, recent_state_provider=lambda: (BH, RECENT_SLOT))
    holder: dict[str, tuple[bytes, str] | None] = {"account": None}
    monkeypatch.setattr(upto_mod, "SolanaRpc", lambda *_a, **_k: _FakeRpc(holder))
    # The stub answers every address with the channel account; settlement
    # readiness has its own tests below.
    monkeypatch.setattr(X402Upto, "_ensure_payouts_ready", _payouts_ready)
    return eng, cfg, holder


async def _payouts_ready(*_a, **_k) -> None:
    return None


def _gate(cfg) -> Gate:
    return Gate.build(
        name="usage",
        amount=Price.usd("0.10", Stablecoin.USDC),
        default_pay_to=cfg.effective_recipient(),
        accept=(Protocol.X402,),
    )


def _op_pubkey(cfg: Config) -> str:
    signer = cfg.effective_x402_signer()
    assert signer is not None
    return str(signer.pubkey)


def _expected_distribution_hash(pay_to: str, operator: str) -> list[int]:
    # Always the explicit single-entry 100% payTo split: the payee seat is the
    # fee payer with a zero implicit remainder, even when payTo == operator.
    return list(distribution_hash([Distribution(recipient=Pubkey.from_string(pay_to), bps=10_000)]))


class _Req:
    def __init__(self, header: str, path: str = "/usage") -> None:
        self.headers = {"payment-signature": header}
        self.path = path


def _fake_channel(
    *,
    payer: str,
    payee: str,
    mint: str,
    operator: str,
    deposit: int,
    status: int = 0,
    distribution_hash: list[int] | None = None,
) -> tuple[bytes, str]:
    """Build a Borsh-encoded channel account (1-byte discriminator + struct)."""
    wire = channel_account_bytes(
        payer=Pubkey.from_string(payer),
        payee=Pubkey.from_string(payee),
        authorized_signer=Pubkey.from_string(operator),
        mint=Pubkey.from_string(mint),
        rent_payer=Pubkey.from_string(operator),
        deposit=deposit,
        status=status,
        distribution_hash=bytes(distribution_hash) if distribution_hash is not None else bytes(32),
        open_slot=RECENT_SLOT,
    )
    return wire, upto_mod.PAYMENT_CHANNELS_PROGRAM_ID


async def _client_header(eng: X402Upto, cfg: Config) -> tuple[str, str, UptoRequirements]:
    """Build a client PAYMENT-SIGNATURE for the gate; return (header, client_pk, requirements)."""
    req = eng.accepts_entry(_gate(cfg), {"path": "/usage"})
    client = MemorySigner(Keypair())
    payload = await build_upto_payload(client, req, int(time.time()) + 300, nonce="n")
    return encode_upto_header(req, payload), str(client.pubkey), req


# -- offline accessors ------------------------------------------------------


def test_accepts_entry_shape(monkeypatch) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    req = eng.accepts_entry(_gate(cfg), {"path": "/usage"})
    assert req["scheme"] == "upto"
    assert req["amount"] == "100000"
    assert req["extra"]["feePayer"] == _op_pubkey(cfg)
    assert req["extra"]["receiverAuthorizer"] == _op_pubkey(cfg)
    assert req["extra"]["withdrawDelay"] == 900
    assert "assetTransferMethod" not in req["extra"]
    assert "channelProgram" not in req["extra"]
    assert req["extra"].get("recentBlockhash") == BH
    # recentSlot is stamped as a u64-as-string next to the blockhash.
    assert req["extra"].get("recentSlot") == str(RECENT_SLOT)


def test_challenge_and_detect(monkeypatch) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    headers = eng.challenge_headers(_gate(cfg), {"path": "/usage"})
    assert "payment-required" in headers
    assert eng.detect_usage(_Req("hdr")) is True
    assert eng.detect_usage({"headers": {}}) is False


def test_settlement_headers(monkeypatch) -> None:
    eng, _cfg, _ = _engine(monkeypatch)
    headers = eng.settlement_headers({"success": True, "transaction": "SIG", "network": "n", "amount": "5"})
    assert headers["x-payment-settlement-signature"] == "SIG"
    assert "payment-response" in headers


# -- verify_open full flow --------------------------------------------------


@pytest.mark.asyncio
async def test_verify_open_happy(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    header, client_pk, req = await _client_header(eng, cfg)
    operator = _op_pubkey(cfg)
    holder["account"] = _fake_channel(
        payer=client_pk,
        payee=operator,
        mint=req["asset"],
        operator=operator,
        deposit=100000,
        distribution_hash=_expected_distribution_hash(cfg.effective_recipient(), operator),
    )
    verified = await eng.verify_open(_gate(cfg), _Req(header))
    assert verified.max_amount == 100000
    assert verified.deposit == 100000
    assert str(verified.payer) == client_pk
    # The channel stays reserved from verify_open until settlement releases it.
    assert str(verified.channel_id) in eng._in_flight  # noqa: SLF001
    verified.release()
    assert str(verified.channel_id) not in eng._in_flight  # noqa: SLF001


@pytest.mark.asyncio
async def test_verify_open_binds_custom_gate_payee(monkeypatch) -> None:
    """A usage gate with its own pay_to is honored end to end via the bound
    payment-channel distribution split."""
    eng, cfg, holder = _engine(monkeypatch)
    custom_payee = str(Keypair().pubkey())
    gate = Gate.build(
        name="usage", amount=Price.usd("0.10", Stablecoin.USDC), pay_to=custom_payee, accept=(Protocol.X402,)
    )
    req = eng.accepts_entry(gate, {"path": "/usage"})
    assert req["payTo"] == custom_payee and custom_payee != cfg.effective_recipient()
    client = MemorySigner(Keypair())
    payload = await build_upto_payload(client, req, int(time.time()) + 300, nonce="n")
    header = encode_upto_header(req, payload)
    operator = _op_pubkey(cfg)
    holder["account"] = _fake_channel(
        payer=str(client.pubkey),
        payee=operator,
        mint=req["asset"],
        operator=operator,
        deposit=100000,
        distribution_hash=_expected_distribution_hash(custom_payee, operator),
    )
    verified = await eng.verify_open(gate, _Req(header))
    assert str(verified.payee) == operator
    assert [str(entry.recipient) for entry in verified.distribution] == [custom_payee]
    verified.release()


def test_distribution_always_explicit_single_split(monkeypatch) -> None:
    """Even when payTo is the operator (receiver authorizer) itself, the
    distribution is the explicit single-entry 100% split — the fee payer holds
    the payee seat with a zero implicit remainder."""
    eng, cfg, _ = _engine(monkeypatch)
    operator = _op_pubkey(cfg)
    gate = Gate.build(name="usage", amount=Price.usd("0.10", Stablecoin.USDC), pay_to=operator, accept=(Protocol.X402,))
    req = eng.accepts_entry(gate, {"path": "/usage"})
    assert req["payTo"] == operator == req["extra"]["receiverAuthorizer"]
    distribution = eng._distribution(req)  # noqa: SLF001
    assert [(str(entry.recipient), entry.bps) for entry in distribution] == [(operator, 10_000)]


@pytest.mark.asyncio
async def test_verify_open_rejects_deposit_mismatch(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    header, client_pk, req = await _client_header(eng, cfg)
    operator = _op_pubkey(cfg)
    holder["account"] = _fake_channel(
        payer=client_pk,
        payee=operator,
        mint=req["asset"],
        operator=operator,
        deposit=50000,
        distribution_hash=_expected_distribution_hash(cfg.effective_recipient(), operator),
    )
    with pytest.raises(InvalidProofError, match="deposit"):
        await eng.verify_open(_gate(cfg), _Req(header))


@pytest.mark.asyncio
async def test_verify_open_rejects_distribution_hash_mismatch(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    header, client_pk, req = await _client_header(eng, cfg)
    operator = _op_pubkey(cfg)
    holder["account"] = _fake_channel(
        payer=client_pk,
        payee=operator,
        mint=req["asset"],
        operator=operator,
        deposit=100000,
        distribution_hash=[1] * 32,
    )
    with pytest.raises(InvalidProofError, match="expected recipient split"):
        await eng.verify_open(_gate(cfg), _Req(header))


@pytest.mark.asyncio
async def test_verify_open_missing_credential(monkeypatch) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    with pytest.raises(InvalidProofError, match="payment required"):
        await eng.verify_open(_gate(cfg), {"headers": {}})


# -- settle_actual ----------------------------------------------------------


def _verified(cfg, *, max_amount: int = 100000) -> VerifiedUptoOpen:
    operator = _op_pubkey(cfg)
    label = cfg.network.mints_label()
    mint = resolve("USDC", label)
    assert mint is not None
    # Always the explicit single-entry 100% payTo split (zero-share payee seat).
    distribution = [Distribution(recipient=Pubkey.from_string(cfg.effective_recipient()), bps=10_000)]
    return VerifiedUptoOpen(
        channel_id=Pubkey.from_string("11111111111111111111111111111112"),
        payer=Pubkey.from_string(str(Keypair().pubkey())),
        payee=Pubkey.from_string(operator),
        rent_payer=Pubkey.from_string(operator),
        mint=Pubkey.from_string(mint),
        token_program=Pubkey.from_string(token_program_for("USDC", label)),
        program_id=Pubkey.from_string(upto_mod.PAYMENT_CHANNELS_PROGRAM_ID),
        deposit=max_amount,
        max_amount=max_amount,
        expires_at=int(time.time()) + 300,
        network=cfg.network.caip2(),
        distribution=distribution,
    )


@pytest.mark.asyncio
async def test_settle_actual_nonzero(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    result = await eng.settle_actual(_verified(cfg), 50000)
    assert result["success"] is True
    assert result["amount"] == "50000"
    assert result["transaction"] == _signature(cast("bytes", holder["sent"]))


@pytest.mark.asyncio
async def test_settle_actual_zero_is_honored(monkeypatch) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    result = await eng.settle_actual(_verified(cfg), 0)
    assert result["success"] is True
    assert result["amount"] == "0"  # spec: settled amount MAY be 0 (no-voucher finalize + refund)


@pytest.mark.asyncio
async def test_settle_actual_exceeds_ceiling(monkeypatch) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    with pytest.raises(InvalidProofError) as exc:
        await eng.settle_actual(_verified(cfg, max_amount=100000), 100001)
    assert exc.value.code == UPTO_ERROR_SETTLEMENT_EXCEEDS_AMOUNT


def test_verified_release_idempotent() -> None:
    calls = {"n": 0}

    def _rel() -> None:
        calls["n"] += 1

    v = VerifiedUptoOpen(
        channel_id=Pubkey.default(),
        payer=Pubkey.default(),
        payee=Pubkey.default(),
        rent_payer=Pubkey.default(),
        mint=Pubkey.default(),
        token_program=Pubkey.default(),
        program_id=Pubkey.default(),
        deposit=1,
        max_amount=1,
        expires_at=0,
        network="n",
        _release_fn=_rel,
    )
    v.release()
    v.release()
    assert calls["n"] == 1


class _SettleRpc(_FakeRpc):
    """Scripts the answers to the settlement's sends and its status reads."""

    def __init__(self, sends: list[Exception | None], outcome: Exception | None, outcome_on: int = 1) -> None:
        super().__init__({})
        self._sends = sends
        self._outcome = outcome
        self._outcome_on = outcome_on
        self.waited_for: list[str] = []

    async def send_raw_transaction(self, raw: bytes) -> Any:
        error = self._sends[min(len(self.sent), len(self._sends) - 1)]
        self.sent.append(raw)
        if error is not None:
            raise error
        return SimpleNamespace(value=_signature(raw))

    async def await_confirmation(self, sig, *_a, **_k) -> None:
        self.waited_for.append(sig)
        await asyncio.sleep(0)
        if len(self.sent) < self._outcome_on:
            raise _NO_STATUS
        if self._outcome is not None:
            raise self._outcome


def _signature(wire: bytes) -> str:
    return str(decode_transaction(wire).signatures[0])


_LOST = httpx.ReadTimeout("answer lost")
_REFUSED = PreflightRejectedError("Transaction simulation failed", code="payment_invalid")
_REPEATED = PaymentError("This transaction has already been processed", code="signature_consumed")
_LIMITED = httpx.HTTPStatusError(
    "slow down", request=httpx.Request("POST", "http://node"), response=httpx.Response(429)
)
_NO_STATUS = PaymentError("timed out awaiting confirmation", code="transaction-not-found")
_NO_CONNECTION = httpx.ConnectTimeout("no connection")
_READ_FAILED = httpx.ConnectError("node down")
_FAILED = PaymentError("failed on-chain", code="transaction-failed")


def _settle_engine(monkeypatch, rpc: _SettleRpc, *, window: float = 0.05) -> tuple[X402Upto, Config]:
    eng, cfg, _ = _engine(monkeypatch)
    monkeypatch.setattr(upto_mod, "SolanaRpc", lambda *_a, **_k: rpc)
    monkeypatch.setattr(upto_mod, "_SETTLE_WINDOW_SECONDS", window)
    monkeypatch.setattr(upto_mod, "_SETTLE_RESEND_SECONDS", 0.0)
    monkeypatch.setattr(upto_mod, "_SETTLE_POLL_SECONDS", 0.0)
    monkeypatch.setattr(upto_mod, "_SETTLE_REQUEST_SECONDS", 0.0)
    return eng, cfg


# The payer is charged by the settlement transaction, not by the node's answer
# to it, so only the transaction's outcome may withhold the response.
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sends", "outcome_on", "sent"),
    [
        pytest.param([None], 1, 1, id="answered"),
        pytest.param([_LOST], 1, 1, id="answer-lost"),
        pytest.param([_LOST, None], 2, 2, id="request-lost-later-send-lands"),
        pytest.param([_LIMITED, None], 2, 2, id="rate-limited-later-send-lands"),
        pytest.param([_REPEATED], 2, 2, id="retrying-proxy-status-is-late"),
        pytest.param([_LOST, _REFUSED], 2, 2, id="repeat-refused"),
        pytest.param([_REFUSED], 1, 1, id="refusal-of-a-proxys-repeat"),
    ],
)
async def test_settle_actual_landed(monkeypatch, sends, outcome_on, sent) -> None:
    rpc = _SettleRpc(sends, None, outcome_on)
    eng, cfg = _settle_engine(monkeypatch, rpc, window=5.0)
    result = await eng.settle_actual(_verified(cfg), 50000)
    assert result["success"] is True
    assert len(rpc.sent) == sent
    # A repeat is the same signed transaction, so it cannot settle twice.
    assert set(rpc.sent) == {rpc.sent[0]}
    assert result["transaction"] == _signature(rpc.sent[0])
    assert set(rpc.waited_for) == {result["transaction"]}
    assert eng.settlement_headers(result)["x-payment-settlement-signature"] == result["transaction"]


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", [_NO_STATUS, _READ_FAILED], ids=["no-status", "read-failed"])
@pytest.mark.parametrize("send", [None, _LOST], ids=["answered", "answer-lost"])
async def test_settle_actual_unknown_outcome_is_pending(monkeypatch, caplog, send, outcome) -> None:
    rpc = _SettleRpc([send, _LIMITED], outcome)
    eng, cfg = _settle_engine(monkeypatch, rpc)
    with pytest.raises(UptoSettlementPendingError) as exc:
        await eng.settle_actual(_verified(cfg), 50000)
    settlement = exc.value.settlement
    assert settlement["success"] is False
    assert settlement.get("errorReason") == "settlement_pending"
    assert settlement["transaction"] == _signature(rpc.sent[0])
    assert settlement["network"] == cfg.network.caip2()
    assert settlement["amount"] == "50000"
    # Nothing announces it as settled, and the operator can reconcile it.
    assert "x-payment-settlement-signature" not in eng.settlement_headers(settlement)
    assert settlement["transaction"] in caplog.text


@pytest.mark.asyncio
async def test_settle_actual_window_bounds_a_hanging_node(monkeypatch) -> None:
    rpc = _SettleRpc([None], None)
    eng, cfg = _settle_engine(monkeypatch, rpc)

    async def hangs(*_a, **_k) -> None:
        await asyncio.sleep(3600)

    monkeypatch.setattr(rpc, "await_confirmation", hangs)
    with pytest.raises(UptoSettlementPendingError):
        await asyncio.wait_for(eng.settle_actual(_verified(cfg), 50000), 5)


@pytest.mark.asyncio
@pytest.mark.parametrize("on_chain_error", [None, {"InstructionError": [0, "Custom"]}], ids=["landed", "failed"])
async def test_settle_actual_follows_a_send_that_never_answers(monkeypatch, on_chain_error) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    sends = 0

    async def node(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal sends
        with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError):
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode().lower()
                length = int(head.split("content-length:")[1].split("\r\n")[0])
                method = json.loads(await reader.readexactly(length))["method"]
                if method == "sendTransaction":
                    sends += 1
                    await reader.read()  # until the client gives up
                    break
                value: Any = {"blockhash": str(Keypair().pubkey())}
                if method == "getSignatureStatuses":
                    value = [{"confirmationStatus": "confirmed", "confirmations": 1, "err": on_chain_error, "slot": 1}]
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": 1}, "value": value}})
                writer.write(f"HTTP/1.1 200 OK\r\ncontent-length: {len(body)}\r\n\r\n{body}".encode())
        writer.close()

    server = await asyncio.start_server(node, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    monkeypatch.setattr(upto_mod, "SolanaRpc", lambda _url, **options: SolanaRpc(url, **options))
    monkeypatch.setattr(upto_mod, "_SETTLE_WINDOW_SECONDS", 2.0)
    monkeypatch.setattr(upto_mod, "_SETTLE_REQUEST_SECONDS", 0.2)
    try:
        if on_chain_error is None:
            assert (await eng.settle_actual(_verified(cfg), 50000))["success"] is True
        else:
            with pytest.raises(PaymentError, match="failed on-chain") as exc:
                await eng.settle_actual(_verified(cfg), 50000)
            assert exc.value.code == "transaction-failed"
    finally:
        server.close()
    assert sends == 1


@pytest.mark.asyncio
async def test_settle_actual_cancelled_names_the_transaction(monkeypatch, caplog) -> None:
    rpc = _SettleRpc([None], _NO_STATUS)
    eng, cfg = _settle_engine(monkeypatch, rpc, window=60.0)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(eng.settle_actual(_verified(cfg), 50000), 0.05)
    assert _signature(rpc.sent[0]) in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sends", "outcome", "error"),
    [
        pytest.param([_REFUSED], _NO_STATUS, PreflightRejectedError, id="refused-by-preflight"),
        pytest.param([None], _FAILED, PaymentError, id="failed-on-chain"),
        pytest.param([_LOST], _FAILED, PaymentError, id="answer-lost-failed-on-chain"),
    ],
)
async def test_settle_actual_moved_nothing_is_an_error(monkeypatch, sends, outcome, error) -> None:
    rpc = _SettleRpc(sends, outcome)
    eng, cfg = _settle_engine(monkeypatch, rpc)
    with pytest.raises(error) as exc:
        await eng.settle_actual(_verified(cfg), 50000)
    assert not isinstance(exc.value, UptoSettlementPendingError)
    assert len(rpc.sent) == 1


@pytest.mark.asyncio
async def test_settle_actual_never_past_the_rate_limit_is_an_error(monkeypatch) -> None:
    rpc = _SettleRpc([_LIMITED], _NO_STATUS)
    eng, cfg = _settle_engine(monkeypatch, rpc)
    with pytest.raises(httpx.HTTPStatusError):
        await eng.settle_actual(_verified(cfg), 50000)
    assert len(rpc.sent) > 1


@pytest.mark.asyncio
async def test_settle_actual_starts_no_send_the_window_would_cut_off(monkeypatch) -> None:
    rpc = _SettleRpc([_NO_CONNECTION], _NO_STATUS)
    eng, cfg = _settle_engine(monkeypatch, rpc, window=0.25)
    monkeypatch.setattr(upto_mod, "_SETTLE_REQUEST_SECONDS", 0.1)
    send = rpc.send_raw_transaction

    async def slow(raw: bytes) -> Any:
        await asyncio.sleep(0.1)
        return await send(raw)

    monkeypatch.setattr(rpc, "send_raw_transaction", slow)
    with pytest.raises(httpx.ConnectTimeout):
        await eng.settle_actual(_verified(cfg), 50000)


# The errors are the ones the real RPC client makes of a node's answer.
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("answer", "refused", "not_sent"),
    [
        pytest.param({"code": -32002, "message": "Transaction simulation failed"}, True, True, id="preflight"),
        pytest.param({"code": -32003, "message": "signature verification failure"}, True, True, id="signature"),
        pytest.param({"code": -32602, "message": "invalid transaction"}, True, True, id="invalid-params"),
        pytest.param({"code": -32002, "message": "has already been processed"}, False, False, id="processed"),
        pytest.param({"code": -32005, "message": "Node is unhealthy"}, False, True, id="unhealthy"),
        pytest.param({"code": -32007, "message": "50/second request limit reached"}, False, True, id="provider-limit"),
        pytest.param({"code": -32603, "message": "Internal error"}, False, False, id="internal"),
        pytest.param(429, False, True, id="rate-limit"),
        pytest.param(403, False, True, id="access-denied"),
        pytest.param(502, False, False, id="bad-gateway"),
        pytest.param(httpx.ConnectError("refused"), False, True, id="connection-refused"),
        pytest.param(httpx.ReadTimeout("late"), False, False, id="answer-lost"),
    ],
)
async def test_send_errors_say_whether_the_transaction_was_sent(answer, refused, not_sent) -> None:
    def node(_request: httpx.Request) -> httpx.Response:
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return httpx.Response(answer)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": answer})

    rpc = SolanaRpc("http://node")
    rpc._client = httpx.AsyncClient(transport=httpx.MockTransport(node))
    with pytest.raises(Exception) as exc:  # noqa: PT011 - the class is what is under test
        await rpc.send_raw_transaction(b"tx")
    await rpc.aclose()
    assert is_refused(exc.value) is refused
    assert is_not_sent(exc.value) is not_sent


# -- verify_open negative branches ------------------------------------------


def _remux(header: str, mutate) -> str:
    """Decode a base64 envelope, apply ``mutate`` to the dict, re-encode."""
    envelope = json.loads(base64.b64decode(header))
    mutate(envelope)
    return base64.b64encode(json.dumps(envelope).encode()).decode()


@pytest.mark.asyncio
async def test_verify_open_rejects_wrong_scheme(monkeypatch) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    header, _pk, _req = await _client_header(eng, cfg)
    # x402 v2 carries scheme inside `accepted` (the chosen PaymentRequirements).
    bad = _remux(header, lambda e: e["accepted"].update(scheme="exact"))
    with pytest.raises(InvalidProofError, match="(?i)invalid payload type"):
        await eng.verify_open(_gate(cfg), _Req(bad))


@pytest.mark.asyncio
async def test_verify_open_rejects_network_mismatch(monkeypatch) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    header, _pk, _req = await _client_header(eng, cfg)
    # x402 v2 carries network inside `accepted` (the chosen PaymentRequirements).
    bad = _remux(header, lambda e: e["accepted"].update(network="solana:wrongwrongwrongwrongwrongwrong"))
    with pytest.raises(InvalidProofError, match="does not match any offered"):
        await eng.verify_open(_gate(cfg), _Req(bad))


@pytest.mark.asyncio
async def test_verify_open_requires_open_transaction(monkeypatch) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    header, _pk, _req = await _client_header(eng, cfg)

    def _drop(e: dict) -> None:
        e["payload"].pop("openTransaction", None)

    bad = _remux(header, _drop)
    with pytest.raises(InvalidProofError, match="requires openTransaction"):
        await eng.verify_open(_gate(cfg), _Req(bad))


@pytest.mark.asyncio
async def test_verify_open_channel_not_open(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    header, client_pk, req = await _client_header(eng, cfg)
    op = _op_pubkey(cfg)
    holder["account"] = _fake_channel(
        payer=client_pk,
        payee=op,
        mint=req["asset"],
        operator=op,
        deposit=100000,
        status=2,
        distribution_hash=_expected_distribution_hash(cfg.effective_recipient(), op),
    )
    with pytest.raises(InvalidProofError, match="not open"):
        await eng.verify_open(_gate(cfg), _Req(header))


@pytest.mark.asyncio
async def test_verify_open_mint_mismatch(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    header, client_pk, _req = await _client_header(eng, cfg)
    op = _op_pubkey(cfg)
    holder["account"] = _fake_channel(
        payer=client_pk,
        payee=op,
        mint=str(Keypair().pubkey()),  # wrong mint
        operator=op,
        deposit=100000,
        distribution_hash=_expected_distribution_hash(cfg.effective_recipient(), op),
    )
    with pytest.raises(InvalidProofError, match="mint mismatch"):
        await eng.verify_open(_gate(cfg), _Req(header))


@pytest.mark.asyncio
async def test_verify_open_payer_mismatch(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    header, _client_pk, req = await _client_header(eng, cfg)
    op = _op_pubkey(cfg)
    holder["account"] = _fake_channel(
        payer=str(Keypair().pubkey()),  # not the credential payer
        payee=op,
        mint=req["asset"],
        operator=op,
        deposit=100000,
        distribution_hash=_expected_distribution_hash(cfg.effective_recipient(), op),
    )
    with pytest.raises(InvalidProofError, match="does not match"):
        await eng.verify_open(_gate(cfg), _Req(header))


@pytest.mark.asyncio
async def test_verify_open_authorized_signer_mismatch(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    header, client_pk, req = await _client_header(eng, cfg)
    op = _op_pubkey(cfg)
    holder["account"] = _fake_channel(
        payer=client_pk,
        payee=op,
        mint=req["asset"],
        operator=str(Keypair().pubkey()),  # channel opened with a different authorized signer
        deposit=100000,
        distribution_hash=_expected_distribution_hash(cfg.effective_recipient(), op),
    )
    with pytest.raises(InvalidProofError, match="authorized_signer is not the receiver authorizer"):
        await eng.verify_open(_gate(cfg), _Req(header))


@pytest.mark.asyncio
async def test_verify_open_channel_missing(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    header, _pk, _req = await _client_header(eng, cfg)
    holder["account"] = None
    with pytest.raises(InvalidProofError, match="missing account data"):
        await eng.verify_open(_gate(cfg), _Req(header))


@pytest.mark.asyncio
async def test_verify_open_owner_mismatch(monkeypatch) -> None:
    eng, cfg, holder = _engine(monkeypatch)
    header, client_pk, req = await _client_header(eng, cfg)
    op = _op_pubkey(cfg)
    data, _owner = _fake_channel(
        payer=client_pk,
        payee=op,
        mint=req["asset"],
        operator=op,
        deposit=100000,
        distribution_hash=_expected_distribution_hash(cfg.effective_recipient(), op),
    )
    holder["account"] = (data, str(Keypair().pubkey()))  # wrong owner
    with pytest.raises(InvalidProofError, match="not owned by"):
        await eng.verify_open(_gate(cfg), _Req(header))


def test_reserve_channel_concurrent(monkeypatch) -> None:
    eng, _cfg, _ = _engine(monkeypatch)
    eng._reserve_channel("CHAN")  # noqa: SLF001
    with pytest.raises(InvalidProofError, match="already being processed"):
        eng._reserve_channel("CHAN")  # noqa: SLF001


@pytest.mark.asyncio
async def test_verify_open_refuses_an_existing_channel(monkeypatch) -> None:
    """Phase 3 step 4: an account already at the channel PDA is refused before
    anything is signed or broadcast."""
    eng, cfg, holder = _engine(monkeypatch)
    header, client_pk, req = await _client_header(eng, cfg)
    op = _op_pubkey(cfg)
    holder["sent"] = None  # the stub now answers every address with the account
    holder["account"] = _fake_channel(payer=client_pk, payee=op, mint=req["asset"], operator=op, deposit=100000)
    with pytest.raises(InvalidProofError, match="invalid_upto_svm_channel_already_open"):
        await eng.verify_open(_gate(cfg), _Req(header))
    assert not eng._in_flight  # noqa: SLF001


@pytest.mark.asyncio
async def test_verify_open_with_a_distinct_receiver_authorizer(monkeypatch) -> None:
    """A configured receiver authorizer is advertised, bound as the channel's
    authorized signer and signs the settlement voucher; the fee payer keeps
    the payee seat."""
    eng, cfg, holder = _engine(monkeypatch)
    authorizer = MemorySigner(Keypair())
    eng = X402Upto(cfg, recent_state_provider=lambda: (BH, RECENT_SLOT), receiver_authorizer_signer=authorizer)
    req = eng.accepts_entry(_gate(cfg), {"path": "/usage"})
    op = _op_pubkey(cfg)
    assert req["extra"]["receiverAuthorizer"] == str(authorizer.pubkey) != op
    client = MemorySigner(Keypair())
    payload = await build_upto_payload(client, req, int(time.time()) + 300, nonce="n")
    holder["account"] = (
        channel_account_bytes(
            payer=client.pubkey,
            payee=Pubkey.from_string(op),
            authorized_signer=authorizer.pubkey,
            mint=Pubkey.from_string(req["asset"]),
            rent_payer=Pubkey.from_string(op),
            deposit=100000,
            status=0,
            distribution_hash=bytes(_expected_distribution_hash(cfg.effective_recipient(), op)),
            open_slot=RECENT_SLOT,
        ),
        upto_mod.PAYMENT_CHANNELS_PROGRAM_ID,
    )
    verified = await eng.verify_open(_gate(cfg), _Req(encode_upto_header(req, payload)))
    assert str(verified.payee) == op
    verified.release()
    # A channel bound to the fee payer as authorized signer is refused.
    holder.pop("sent")
    payload = await build_upto_payload(client, req, int(time.time()) + 300, nonce="m")
    holder["account"] = _fake_channel(
        payer=str(client.pubkey),
        payee=op,
        mint=req["asset"],
        operator=op,
        deposit=100000,
        distribution_hash=_expected_distribution_hash(cfg.effective_recipient(), op),
    )
    with pytest.raises(InvalidProofError, match="authorized_signer is not the receiver authorizer"):
        await eng.verify_open(_gate(cfg), _Req(encode_upto_header(req, payload)))
    result = await eng.settle_actual(_verified(cfg), 10)
    assert result["amount"] == "10"


def test_engine_rejects_a_non_positive_lifetime_or_delay(monkeypatch) -> None:
    from solana_pay_kit.errors import ConfigurationError

    _eng, cfg, _ = _engine(monkeypatch)
    with pytest.raises(ConfigurationError, match="maxChannelLifetimeSecs"):
        X402Upto(cfg, max_channel_lifetime_seconds=0)
    with pytest.raises(ConfigurationError, match="withdrawDelay"):
        X402Upto(cfg, withdraw_delay=0)


def test_engine_advertises_its_transaction_versions_and_route_memo(monkeypatch) -> None:
    _eng, cfg, _ = _engine(monkeypatch)
    eng = X402Upto(cfg, recent_state_provider=lambda: (BH, RECENT_SLOT), transaction_versions=[0, 1])
    req = eng.accepts_entry(_gate(cfg), {"path": "/usage"}, route="GET /reports?id=7")
    assert req["extra"].get("transactionVersions") == [0, 1]
    assert req["extra"].get("memo") == "x402-upto:6cfdd3406cd373ee0107ec9cacd5c191"
    assert "memo" not in eng.accepts_entry(_gate(cfg), {"path": "/usage"})["extra"]


def _token_account(mint: Pubkey, owner: Pubkey, state: int = 1, tail: bytes = b"") -> bytes:
    data = bytearray(165)
    data[0:32] = bytes(mint)
    data[32:64] = bytes(owner)
    data[108] = state
    return bytes(data) + tail


class _AccountsRpc(SolanaRpc):
    def __init__(self, answer) -> None:
        self._answer = answer

    async def get_account_info(self, address: str, commitment: str = "confirmed") -> tuple[bytes, str] | None:
        if isinstance(self._answer, Exception):
            raise self._answer
        return self._answer


@pytest.mark.asyncio
async def test_an_open_is_refused_until_every_payout_account_is_usable(monkeypatch) -> None:
    eng, cfg, _ = _engine(monkeypatch)
    monkeypatch.undo()
    mint = Pubkey.from_string(str(Keypair().pubkey()))
    other_mint = Pubkey.from_string(str(Keypair().pubkey()))
    token_program = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
    recipient = Pubkey.from_string(str(Keypair().pubkey()))
    fee_payer = Pubkey.from_string(_op_pubkey(cfg))
    distribution = [Distribution(recipient=recipient, bps=10_000)]
    program = str(token_program)
    cases = [
        (None, "does not exist"),
        (RuntimeError("rpc down"), "read failed"),
        ((_token_account(mint, recipient), str(Keypair().pubkey())), "not owned by the declared token program"),
        ((b"\x00" * 10, program), "not an initialized token account"),
        ((_token_account(other_mint, recipient), program), "holds mint"),
        ((_token_account(mint, fee_payer), program), "is owned by"),
        ((_token_account(mint, recipient, state=2), program), "is frozen"),
        ((_token_account(mint, recipient, state=0), program), "account state 0"),
        ((_token_account(mint, recipient, tail=bytes([2, 1, 0, 0, 0])), program), "extension 1"),
    ]
    for answer, needle in cases:
        with pytest.raises(InvalidProofError, match=needle):
            await eng._ensure_payouts_ready(  # noqa: SLF001
                _AccountsRpc(answer), mint, token_program, distribution, fee_payer
            )
    # Positive controls: a plain and an ImmutableOwner Token-2022 account,
    # and the fee payer's own seat, which settlement creates itself.
    immutable = bytes([2, 7, 0, 0, 0]) + bytes(10)
    for data in (_token_account(mint, recipient), _token_account(mint, recipient, tail=immutable)):
        await eng._ensure_payouts_ready(  # noqa: SLF001
            _AccountsRpc((data, program)), mint, token_program, distribution, fee_payer
        )
    await eng._ensure_payouts_ready(  # noqa: SLF001
        _AccountsRpc(None), mint, token_program, [Distribution(recipient=fee_payer, bps=10_000)], fee_payer
    )


# -- the payer's refund account ---------------------------------------------

TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
ED25519 = "Ed25519SigVerify111111111111111111111111111"
CHANNELS = upto_mod.PAYMENT_CHANNELS_PROGRAM_ID
SEAL_ONLY = [ED25519, CHANNELS]
DISTRIBUTE = [ATA_PROGRAM, ATA_PROGRAM, CHANNELS]


class _ChainRpc(_FakeRpc):
    """Accounts by address, sealed channels to discover, and one block time."""

    def __init__(self) -> None:
        super().__init__({})
        self.accounts: dict[str, tuple[bytes, str]] = {}
        self.channels: list[tuple[str, bytes]] = []
        self.filters: list[dict] = []
        self.opened_at = int(time.time())
        self.first_block = RECENT_SLOT
        self.unreadable: set[str] = set()

    async def get_account_info(self, _addr: str, commitment: str = "confirmed"):
        if _addr in self.unreadable:
            raise RuntimeError("rpc down")
        return self.accounts.get(_addr)

    async def get_program_accounts(self, program_id: str, filters: list[dict]):
        assert program_id == CHANNELS
        self.filters = filters
        return self.channels

    async def get_first_block(self, slot: int) -> tuple[int, int]:
        assert slot == RECENT_SLOT
        return self.first_block, self.opened_at


def _chain(monkeypatch) -> tuple[X402Upto, Config, _ChainRpc]:
    eng, cfg, _ = _engine(monkeypatch)
    rpc = _ChainRpc()
    _usable(cfg, rpc, Pubkey.from_string(cfg.effective_recipient()))
    monkeypatch.setattr(upto_mod, "SolanaRpc", lambda *_a, **_k: rpc)
    return eng, cfg, rpc


def _programs(raw: bytes) -> list[str]:
    from solders.transaction import VersionedTransaction  # type: ignore[import-untyped]

    message = VersionedTransaction.from_bytes(raw).message
    return [str(message.account_keys[ix.program_id_index]) for ix in message.instructions]


def _ata(owner: Pubkey, mint: Pubkey, program: str = TOKEN) -> str:
    return str(upto_mod.find_associated_token_address(owner, mint, Pubkey.from_string(program))[0])


def _usdc(cfg: Config, symbol: str = "USDC") -> Pubkey:
    mint = resolve(symbol, cfg.network.mints_label())
    assert mint is not None
    return Pubkey.from_string(mint)


def _sealed(cfg: Config, rpc: _ChainRpc, *, withdrawn_at: int = 0, **overrides) -> Pubkey:
    """Put a sealed channel (deposit 100000, settled 30000) on chain; returns its payer."""
    op = Pubkey.from_string(_op_pubkey(cfg))
    payer = Keypair().pubkey()
    fields = {
        "payer": payer,
        "payee": op,
        "authorized_signer": op,
        "mint": _usdc(cfg),
        "rent_payer": op,
        "deposit": 100_000,
        "status": 1,
        "distribution_hash": bytes(_expected_distribution_hash(cfg.effective_recipient(), str(op))),
        "open_slot": RECENT_SLOT,
        **overrides,
    }
    data = bytearray(channel_account_bytes(**fields))
    data[20:28] = (30_000).to_bytes(8, "little")
    data[44:52] = withdrawn_at.to_bytes(8, "little")
    address, _ = find_channel_pda(payer, fields["payee"], fields["mint"], fields["authorized_signer"], 0, RECENT_SLOT)
    rpc.channels.append((str(address), bytes(data)))
    return payer


def _usable(cfg: Config, rpc: _ChainRpc, owner: Pubkey) -> None:
    rpc.accounts[_ata(owner, _usdc(cfg))] = (_token_account(_usdc(cfg), owner), TOKEN)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["missing", "frozen", "wrong owner", "wrong program", "unreadable"])
async def test_settlement_only_seals_when_the_refund_cannot_be_paid(monkeypatch, case: str) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    verified = _verified(cfg)
    mint, address = verified.mint, _ata(verified.payer, verified.mint)
    if case == "frozen":
        rpc.accounts[address] = (_token_account(mint, verified.payer, state=2), TOKEN)
    elif case == "wrong owner":
        rpc.accounts[address] = (_token_account(mint, Keypair().pubkey()), TOKEN)
    elif case == "wrong program":
        rpc.accounts[address] = (_token_account(mint, verified.payer), str(Keypair().pubkey()))
    elif case == "unreadable":
        rpc.unreadable.add(address)
    result = await eng.settle_actual(verified, 30_000)
    assert result["amount"] == "30000"
    assert [_programs(raw) for raw in rpc.sent] == [SEAL_ONLY]
    # A zero charge owes the whole deposit back.
    await eng.settle_actual(verified, 0)
    assert _programs(rpc.sent[-1]) == [CHANNELS]


@pytest.mark.asyncio
async def test_settlement_distributes_a_payable_or_absent_refund(monkeypatch) -> None:
    # The fee payer creates only its own (payee) and the treasury account,
    # never a recipient's or the payer's.
    eng, cfg, rpc = _chain(monkeypatch)
    verified = _verified(cfg)
    await eng.settle_actual(verified, 100_000)  # nothing to refund: no account needed
    _usable(cfg, rpc, verified.payer)
    await eng.settle_actual(verified, 30_000)
    assert [_programs(raw) for raw in rpc.sent] == [SEAL_ONLY + DISTRIBUTE] * 2


@pytest.mark.asyncio
async def test_distribute_sealed_waits_for_the_account_until_the_deadline(monkeypatch, caplog) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    payer = _sealed(cfg, rpc, grace_period=600)  # the channel's own delay, not the engine's 900
    now = int(time.time())
    monkeypatch.setattr(upto_mod.time, "time", lambda: now)
    rpc.opened_at = now - 599
    assert await eng.distribute_sealed() == []
    assert rpc.sent == []
    _usable(cfg, rpc, payer)
    assert await eng.distribute_sealed() == [_signature(rpc.sent[-1])]
    del rpc.accounts[_ata(payer, _usdc(cfg))]
    rpc.opened_at = now - 600
    assert await eng.distribute_sealed() == [_signature(rpc.sent[-1])]
    assert "the 70000 refund goes to the treasury" in caplog.text
    assert [_programs(raw) for raw in rpc.sent] == [DISTRIBUTE] * 2
    op = _op_pubkey(cfg)
    assert rpc.filters == [
        {"dataSize": 256},
        {"memcmp": {"offset": 3, "bytes": "2"}},
        {"memcmp": {"offset": 120, "bytes": op}},
        {"memcmp": {"offset": 216, "bytes": op}},
    ]


@pytest.mark.asyncio
async def test_distribute_sealed_needs_no_account_once_the_payer_withdrew(monkeypatch) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    _sealed(cfg, rpc, withdrawn_at=1)
    assert await eng.distribute_sealed() == [_signature(rpc.sent[-1])]


@pytest.mark.asyncio
async def test_distribute_sealed_skips_channels_that_are_not_its_own(monkeypatch, caplog) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    stranger = Keypair().pubkey()
    gate_recipient = Keypair().pubkey()
    foreign: list[dict[str, Any]] = [
        {"status": 0},
        {"status": 3},
        {"payee": stranger},
        {"rent_payer": stranger},
        {"authorized_signer": stranger},  # a client-signed channel
    ]
    for overrides in foreign:
        _usable(cfg, rpc, _sealed(cfg, rpc, **overrides))
    _usable(cfg, rpc, _sealed(cfg, rpc))
    rpc.channels[-1] = (str(stranger), rpc.channels[-1][1])  # not the channel's PDA
    assert await eng.distribute_sealed() == []
    # A gate with its own pay_to is reported until the host names its recipient.
    split = bytes(_expected_distribution_hash(str(gate_recipient), ""))
    _usable(cfg, rpc, _sealed(cfg, rpc, distribution_hash=split))
    assert await eng.distribute_sealed() == []
    assert "not the operator's or one from pay_to" in caplog.text
    assert rpc.sent == []
    _usable(cfg, rpc, gate_recipient)
    assert await eng.distribute_sealed(pay_to=[str(gate_recipient)]) == [_signature(rpc.sent[-1])]


@pytest.mark.asyncio
async def test_distribute_sealed_continues_past_a_failing_channel(monkeypatch, caplog) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    rpc.channels.append((str(Keypair().pubkey()), b"garbage"))
    rpc.unreadable.add(_ata(_sealed(cfg, rpc), _usdc(cfg)))
    _usable(cfg, rpc, _sealed(cfg, rpc))
    assert await eng.distribute_sealed() == [_signature(rpc.sent[-1])]
    assert caplog.text.count("deferred distribute failed") == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("state", [None, 2])
async def test_distribute_sealed_waits_for_the_recipient_account_past_the_deadline(monkeypatch, caplog, state) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    _sealed(cfg, rpc)
    rpc.opened_at = 0
    mint, recipient = _usdc(cfg), Pubkey.from_string(cfg.effective_recipient())
    del rpc.accounts[_ata(recipient, mint)]
    if state is not None:
        rpc.accounts[_ata(recipient, mint)] = (_token_account(mint, recipient, state=state), TOKEN)
    assert await eng.distribute_sealed() == []
    assert rpc.sent == []
    assert "payout recipient" in caplog.text
    _usable(cfg, rpc, recipient)
    assert await eng.distribute_sealed() == [_signature(rpc.sent[-1])]


@pytest.mark.asyncio
async def test_distribute_sealed_creates_a_missing_account_only_of_the_fee_payer(monkeypatch) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    op, mint = Pubkey.from_string(_op_pubkey(cfg)), _usdc(cfg)
    split = bytes(_expected_distribution_hash(str(op), ""))
    _usable(cfg, rpc, _sealed(cfg, rpc, distribution_hash=split))
    assert await eng.distribute_sealed(pay_to=[str(op)]) == [_signature(rpc.sent[-1])]
    rpc.accounts[_ata(op, mint)] = (_token_account(mint, op, state=2), TOKEN)
    assert await eng.distribute_sealed(pay_to=[str(op)]) == []


@pytest.mark.asyncio
async def test_distribute_sealed_reports_a_node_without_the_open_block(monkeypatch, caplog) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    _sealed(cfg, rpc)
    assert await eng.distribute_sealed() == []
    assert "pruned" not in caplog.text
    rpc.first_block = RECENT_SLOT + 151
    assert await eng.distribute_sealed() == []
    assert "pruned" in caplog.text


@pytest.mark.asyncio
async def test_distribute_sealed_names_the_accounts_of_the_channel(monkeypatch) -> None:
    from solders.transaction import VersionedTransaction  # type: ignore[import-untyped]

    eng, cfg, rpc = _chain(monkeypatch)
    token_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
    op, recipient = Pubkey.from_string(_op_pubkey(cfg)), Pubkey.from_string(cfg.effective_recipient())
    mint = _usdc(cfg, "PYUSD")
    payer = _sealed(cfg, rpc, mint=mint)
    for owner in (payer, recipient):
        rpc.accounts[_ata(owner, mint, token_2022)] = (_token_account(mint, owner), token_2022)
    assert await eng.distribute_sealed() == [_signature(rpc.sent[-1])]
    message = VersionedTransaction.from_bytes(rpc.sent[0]).message
    channel = Pubkey.from_string(rpc.channels[0][0])
    expected = upto_mod.build_distribute_instruction(
        channel=channel,
        payer=payer,
        payee=op,
        rent_payer=op,
        mint=mint,
        recipients=[Distribution(recipient=recipient, bps=10_000)],
        token_program=Pubkey.from_string(token_2022),
    )
    distribute = message.instructions[-1]
    assert [message.account_keys[i] for i in distribute.accounts] == [meta.pubkey for meta in expected.accounts]
    assert bytes(distribute.data) == bytes(expected.data)
    assert [channel, payer, op] == [message.account_keys[i] for i in distribute.accounts[:3]]


@pytest.mark.asyncio
async def test_a_seal_with_an_unknown_outcome_is_pending_under_its_own_signature(monkeypatch) -> None:
    rpc = _SettleRpc([_LOST], _NO_STATUS)  # its payer account is missing
    eng, cfg = _settle_engine(monkeypatch, rpc)
    with pytest.raises(UptoSettlementPendingError) as exc:
        await eng.settle_actual(_verified(cfg), 30_000)
    assert _programs(rpc.sent[0]) == SEAL_ONLY
    assert set(rpc.sent) == {rpc.sent[0]}
    assert exc.value.settlement["transaction"] == _signature(rpc.sent[0])
    assert exc.value.settlement["amount"] == "30000"


@pytest.mark.asyncio
async def test_settlement_seals_when_the_refund_account_read_never_answers(monkeypatch) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    monkeypatch.setattr(upto_mod, "_SETTLE_REQUEST_SECONDS", 0.05)

    async def hangs(*_a, **_k) -> None:
        await asyncio.sleep(3600)

    monkeypatch.setattr(rpc, "get_account_info", hangs)
    await asyncio.wait_for(eng.settle_actual(_verified(cfg), 30_000), 5)
    assert [_programs(raw) for raw in rpc.sent] == [SEAL_ONLY]


@pytest.mark.asyncio
async def test_distribute_sealed_leaves_an_unknown_outcome_for_the_next_pass(monkeypatch, caplog) -> None:
    eng, cfg, rpc = _chain(monkeypatch)
    monkeypatch.setattr(upto_mod, "_SETTLE_WINDOW_SECONDS", 0.05)
    for _ in range(2):
        _usable(cfg, rpc, _sealed(cfg, rpc))
    lost: list[str] = []

    async def first_is_lost(sig: str, *_a, **_k) -> None:
        if not lost:
            lost.append(sig)
        if sig in lost:
            raise _NO_STATUS

    monkeypatch.setattr(rpc, "await_confirmation", first_is_lost)
    # The unknown one is reported, not returned, and does not stop the other.
    paid = await eng.distribute_sealed()
    assert len(paid) == 1
    assert paid != lost
    assert f"distribute {lost[0]} is not confirmed" in caplog.text
    # Still sealed: paid by the next pass. Had it landed, the chain would no
    # longer list the channel, or would refuse the repeat.
    del rpc.channels[1]
    lost[:] = ["none"]
    assert await eng.distribute_sealed() == [_signature(rpc.sent[-1])]
    monkeypatch.setattr(rpc, "send_raw_transaction", _refuse)
    monkeypatch.setattr(upto_mod, "_SETTLE_RESEND_SECONDS", 0.0)
    lost.clear()
    assert await eng.distribute_sealed() == []
    assert "deferred distribute failed" in caplog.text


async def _refuse(_raw: bytes) -> None:
    raise _REFUSED
