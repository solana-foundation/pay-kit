"""A replayed session request is answered with its receipt and never served.

draft-solana-session-00 §Concurrency and Idempotency: "Replaying an already
processed request MAY return the cached receipt and MUST NOT change channel
state or deliver additional service."

Each case drives :func:`solana_pay_kit.fastapi.RequireSession` through a real
FastAPI app and counts how often the route handler runs.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest
from solana_keychain import MemorySigner
from solders.hash import Hash  # type: ignore[import-untyped]
from solders.keypair import Keypair  # type: ignore[import-untyped]
from solders.message import MessageV0  # type: ignore[import-untyped]
from solders.pubkey import Pubkey  # type: ignore[import-untyped]
from solders.system_program import TransferParams, transfer  # type: ignore[import-untyped]
from solders.transaction import VersionedTransaction  # type: ignore[import-untyped]

pytest.importorskip("fastapi")

from fastapi import Depends, FastAPI  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from solana_pay_kit.fastapi import RequireSession, install  # noqa: E402
from solana_pay_kit.protocols.mpp._paymentchannels import PROGRAM_ID, find_channel_pda  # noqa: E402
from solana_pay_kit.protocols.mpp.core.headers import format_authorization  # noqa: E402
from solana_pay_kit.protocols.mpp.core.types import PaymentChallenge, PaymentCredential  # noqa: E402
from solana_pay_kit.protocols.mpp.intents.session import (  # noqa: E402
    ClosePayload,
    OpenPayload,
    SessionAction,
    SignedVoucher,
    TopUpPayload,
    UsePayload,
    VoucherData,
    sign_session_authentication,
)
from solana_pay_kit.protocols.mpp.server.session import SessionConfig, SessionServer  # noqa: E402
from solana_pay_kit.protocols.mpp.server.session_method import Session, SessionChallengeOptions  # noqa: E402
from solana_pay_kit.protocols.mpp.server.session_store import ChannelState, MemoryChannelStore  # noqa: E402

SECRET = "session-replay-secret"
REALM = "api.test"
RECIPIENT = str(Keypair.from_seed(bytes([7] * 32)).pubkey())
PRICE = 25
REPLAYS = 10
CHALLENGED_BLOCKHASH = "4vJ9JU1bJJQpUgJ8V6hYz7xXKz4F2tN6aBrZEcD3xKhs"
CHALLENGED_SLOT = 42
LOCALNET_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"


class _Gate:
    """A FastAPI app whose one route is gated by ``RequireSession`` and
    counts the requests it served."""

    def __init__(self, session: Session) -> None:
        self.served = 0
        app = FastAPI()
        install(app, cors_origins=None)
        gate = Depends(RequireSession(session, SessionChallengeOptions(amount=str(PRICE))))

        @app.get("/paid")
        async def paid(_: Any = gate) -> dict[str, str]:  # pyright: ignore[reportUnusedFunction]
            self.served += 1
            return {"content": "paid"}

        self.client = TestClient(app)

    def get(self, credential: PaymentCredential, idempotency_key: str | None = None) -> Any:
        headers = {"Authorization": format_authorization(credential)}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        return self.client.get("/paid", headers=headers)


def _config(**overrides: Any) -> SessionConfig:
    config = SessionConfig(
        recipient=RECIPIENT,
        amount=PRICE,
        currency="USDC",
        decimals=6,
        network="localnet",
        channel_program=str(PROGRAM_ID),
        grace_period_seconds=900,
        **overrides,
    )
    config.current_slot_provider = lambda: CHALLENGED_SLOT

    async def accept_open(_: OpenPayload, __: object) -> None:
        return None

    async def accept_top_up(_: TopUpPayload) -> None:
        return None

    config.verify_open_tx = accept_open
    config.verify_top_up_tx = accept_top_up
    return config


def _session(config: SessionConfig, store: MemoryChannelStore) -> tuple[Session, SessionServer]:
    core = SessionServer(config, store).with_blockhash_cache(lambda: (CHALLENGED_BLOCKHASH, CHALLENGED_SLOT))
    session = Session(
        core=core,
        secret_key=SECRET,
        realm=REALM,
        amount=PRICE,
        currency="USDC",
        recipient=RECIPIENT,
        network="localnet",
        rpc=None,
        lifecycle=None,
    )
    return session, core


async def _challenge(core: SessionServer) -> PaymentChallenge:
    return PaymentChallenge.with_secret_key(
        secret_key=SECRET,
        realm=REALM,
        method="solana",
        intent="session",
        request=PaymentChallenge.encode_request((await core.build_challenge_request()).to_dict()),
        expires="2099-01-01T00:00:00Z",
    )


def _credential(challenge: PaymentChallenge, action: SessionAction) -> PaymentCredential:
    return PaymentCredential(challenge=challenge.to_echo(), payload=action.to_dict())


def _expect_receipt_only(response: Any) -> None:
    """The receipt appears in both the header and the body."""
    assert response.status_code == 200
    assert "payment-receipt" in response.headers
    body = response.json()
    assert "content" not in body
    assert body["intent"] == "session" and body["status"] == "success"


async def _operator_gate() -> tuple[_Gate, MemoryChannelStore, PaymentCredential]:
    payer = Keypair.from_seed(bytes([8] * 32))
    operator = Keypair.from_seed(bytes([9] * 32))
    store = MemoryChannelStore()
    session, core = _session(
        _config(operator=str(operator.pubkey()), voucher_signer="operator", operator_signer=MemorySigner(operator)),
        store,
    )
    challenge = await _challenge(core)
    authentication = await sign_session_authentication(challenge.id, RECIPIENT, MemorySigner(payer))
    await store.update_channel(
        RECIPIENT,
        lambda _: ChannelState(
            channel_id=RECIPIENT,
            authorized_signer=str(operator.pubkey()),
            payer=str(payer.pubkey()),
            deposit=1_000,
            idle_timeout_seconds=300,
            opening_challenge_id=challenge.id,
            authentication=authentication.to_dict(),
            voucher_signer="operator",
        ),
    )
    use = _credential(challenge, SessionAction.use_action(UsePayload(RECIPIENT, authentication)))
    return _Gate(session), store, use


async def test_ten_uses_under_one_idempotency_key_are_served_and_charged_once() -> None:
    gate, store, use = await _operator_gate()

    first = gate.get(use, "request-1")
    assert first.status_code == 200 and first.json() == {"content": "paid"}
    for _ in range(1, REPLAYS):
        _expect_receipt_only(gate.get(use, "request-1"))

    assert gate.served == 1
    state = await store.get_channel(RECIPIENT)
    assert state is not None and state.cumulative == PRICE and state.spent_amount == PRICE


async def test_uses_under_distinct_idempotency_keys_are_each_served_and_charged() -> None:
    gate, store, use = await _operator_gate()
    keys = ["request-1", "request-2", "request-3"]

    for key in keys:
        assert gate.get(use, key).json() == {"content": "paid"}

    assert gate.served == len(keys)
    state = await store.get_channel(RECIPIENT)
    assert state is not None and state.cumulative == PRICE * len(keys)


def _client_open(signer: Keypair) -> OpenPayload:
    """A client-signed open the server's bindings accept: the localnet USDC
    mint and the channel PDA of the open's seeds."""
    channel, _ = find_channel_pda(
        Pubkey.from_string(RECIPIENT),
        Pubkey.from_string(RECIPIENT),
        Pubkey.from_string(LOCALNET_USDC),
        signer.pubkey(),
        1,
        1,
        PROGRAM_ID,
    )
    return OpenPayload(
        channel_id=str(channel),
        payer=RECIPIENT,
        payee=RECIPIENT,
        mint=LOCALNET_USDC,
        authorized_signer=str(signer.pubkey()),
        salt=1,
        deposit_amount="1000",
        grace_period_seconds=900,
        open_slot=1,
        transaction="transaction",
    )


async def test_a_replayed_open_is_served_once() -> None:
    store = MemoryChannelStore()
    session, core = _session(_config(), store)
    gate = _Gate(session)
    payload = _client_open(Keypair.from_seed(bytes([13] * 32)))
    opened = _credential(await _challenge(core), SessionAction.open_action(payload))

    assert gate.get(opened).json() == {"content": "paid"}
    for _ in range(1, REPLAYS):
        _expect_receipt_only(gate.get(opened))

    assert gate.served == 1
    state = await store.get_channel(payload.channel_id)
    assert state is not None and state.deposit == 1_000


async def test_close_and_retry_return_only_the_receipt() -> None:
    store = MemoryChannelStore()
    session, core = _session(_config(), store)
    gate = _Gate(session)
    signer = Keypair.from_seed(bytes([13] * 32))
    payload = _client_open(signer)
    challenge = await _challenge(core)
    opened = _credential(challenge, SessionAction.open_action(payload))
    assert gate.get(opened).json() == {"content": "paid"}

    channel = payload.channel_id
    invalid = _credential(challenge, SessionAction.close_action(ClosePayload(channel)))
    assert gate.get(invalid).status_code == 402

    data = VoucherData(channel, "100")
    voucher = SignedVoucher(
        data=data,
        signer=str(signer.pubkey()),
        signature=str(signer.sign_message(data.message_bytes())),
    )
    close = _credential(challenge, SessionAction.close_action(ClosePayload(channel, voucher=voucher)))
    _expect_receipt_only(gate.get(close))
    _expect_receipt_only(gate.get(close))
    assert gate.served == 1
    state = await store.get_channel(channel)
    assert state is not None and state.close_requested_at is not None and state.cumulative == 100


async def test_a_repeated_landed_top_up_is_served_and_credited_once() -> None:
    store = MemoryChannelStore()
    session, core = _session(_config(), store)
    gate = _Gate(session)
    payload = _client_open(Keypair.from_seed(bytes([13] * 32)))
    challenge = await _challenge(core)
    await core.process_open(payload, challenge)
    payer = Keypair.from_seed(bytes([31] * 32))
    # Any decodable signed transaction: the on-chain verifier seam is stubbed.
    ix = transfer(TransferParams(from_pubkey=payer.pubkey(), to_pubkey=payer.pubkey(), lamports=1))
    tx = VersionedTransaction(MessageV0.try_compile(payer.pubkey(), [ix], [], Hash.default()), [payer])
    wire = base64.b64encode(bytes(tx)).decode()
    top_up = _credential(challenge, SessionAction.top_up_action(TopUpPayload(payload.channel_id, "250", wire)))

    assert gate.get(top_up).json() == {"content": "paid"}
    for _ in range(1, REPLAYS):
        _expect_receipt_only(gate.get(top_up))

    assert gate.served == 1
    state = await store.get_channel(payload.channel_id)
    assert state is not None and state.deposit == 1_250
