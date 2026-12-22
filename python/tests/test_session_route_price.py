"""A session credential is bound to the price of the route serving it.

Routes sharing one Session share its secret, realm, recipient and currency,
so without the binding a challenge issued by a cheap route pays for a dear
one (draft-solana-session-00 §Debit Processing computes the cost "from the
challenged `amount`")."""

from __future__ import annotations

from solana_keychain import MemorySigner
from solders.keypair import Keypair  # type: ignore[import-untyped]

from solana_pay_kit.protocols.mpp._paymentchannels import PROGRAM_ID
from solana_pay_kit.protocols.mpp.core.headers import format_authorization
from solana_pay_kit.protocols.mpp.core.types import PaymentCredential
from solana_pay_kit.protocols.mpp.intents.session import SessionAction, UsePayload, sign_session_authentication
from solana_pay_kit.protocols.mpp.server.session import SessionConfig
from solana_pay_kit.protocols.mpp.server.session_method import Session, SessionChallengeOptions
from solana_pay_kit.protocols.mpp.server.session_store import ChannelState, MemoryChannelStore

from .test_session_method import RECIPIENT, _core, _session


async def _operator_session() -> tuple[Session, MemoryChannelStore, Keypair]:
    operator = Keypair.from_seed(bytes([21] * 32))
    config = SessionConfig(
        operator=str(operator.pubkey()),
        recipient=RECIPIENT,
        amount=25,
        currency="USDC",
        network="localnet",
        channel_program=str(PROGRAM_ID),
        voucher_signer="operator",
        operator_signer=MemorySigner(operator),
    )
    store = MemoryChannelStore()
    return _session(_core(config, store)), store, operator


async def _use_header(session: Session, store: MemoryChannelStore, operator: Keypair, amount: str) -> str:
    payer = Keypair.from_seed(bytes([22] * 32))
    opening = await session.challenge(SessionChallengeOptions(expires="2030-01-01T00:00:00Z"))
    authentication = await sign_session_authentication(opening.id, RECIPIENT, MemorySigner(payer))
    if await store.get_channel(RECIPIENT) is None:
        await store.update_channel(
            RECIPIENT,
            lambda _: ChannelState(
                channel_id=RECIPIENT,
                authorized_signer=str(operator.pubkey()),
                payer=str(payer.pubkey()),
                deposit=10_000,
                idle_timeout_seconds=300,
                opening_challenge_id=opening.id,
                authentication=authentication.to_dict(),
                voucher_signer="operator",
            ),
        )
    stored = await store.get_channel(RECIPIENT)
    assert stored is not None and stored.authentication is not None
    challenge = await session.challenge(SessionChallengeOptions(amount=amount, expires="2030-01-01T00:00:00Z"))
    use = SessionAction.use_action(
        UsePayload.from_dict({"channelId": RECIPIENT, "authentication": stored.authentication})
    )
    return format_authorization(PaymentCredential(challenge=challenge.to_echo(), payload=use.to_dict()))


async def _spent(store: MemoryChannelStore) -> int:
    state = await store.get_channel(RECIPIENT)
    assert state is not None
    return state.spent_amount


async def test_handle_refuses_a_challenge_from_a_cheaper_route() -> None:
    session, store, operator = await _operator_session()
    cheap = await _use_header(session, store, operator, "100")
    refused = await session.handle(cheap, SessionChallengeOptions(amount="900"), idempotency_key="request-1")
    assert not refused.ok and refused.status == 402
    assert await _spent(store) == 0

    # Positive controls: each route accepts its own challenge at its own price.
    accepted = await session.handle(cheap, SessionChallengeOptions(amount="100"), idempotency_key="request-2")
    assert accepted.ok and await _spent(store) == 100
    dear = await _use_header(session, store, operator, "900")
    accepted = await session.handle(dear, SessionChallengeOptions(amount="900"), idempotency_key="request-3")
    assert accepted.ok and await _spent(store) == 1_000


async def test_handle_binds_the_configured_price_when_the_route_sets_none() -> None:
    session, store, operator = await _operator_session()
    cheap = await _use_header(session, store, operator, "10")
    refused = await session.handle(cheap, SessionChallengeOptions(), idempotency_key="request-1")
    assert not refused.ok and await _spent(store) == 0
    configured = await _use_header(session, store, operator, "25")
    accepted = await session.handle(configured, SessionChallengeOptions(), idempotency_key="request-2")
    assert accepted.ok and await _spent(store) == 25
