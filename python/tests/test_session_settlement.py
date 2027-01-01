"""Settlement tests for persisted final session state."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from solana_keychain import MemorySigner
from solders.keypair import Keypair  # type: ignore[import-untyped]
from solders.transaction import VersionedTransaction  # type: ignore[import-untyped]

from solana_pay_kit._paycore.errors import PaymentError
from solana_pay_kit.protocols.mpp.server import SessionOptions, new_session
from solana_pay_kit.protocols.mpp.server.session_store import ChannelState

BLOCKHASH = "EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N"


def _signature(raw_tx: bytes) -> str:
    return str(VersionedTransaction.from_bytes(raw_tx).signatures[0])


class _Response:
    def __init__(self, value: Any) -> None:
        self.value = value


class _Blockhash:
    def __init__(self) -> None:
        self.blockhash = BLOCKHASH


class _Rpc:
    def __init__(self, *, fail: bool = False, delay: bool = False) -> None:
        self.fail = fail
        self.delay = delay
        self.sent: list[bytes] = []
        self.broadcast = asyncio.Event()
        self.release = asyncio.Event()

    async def get_latest_blockhash(self, commitment: str = "confirmed") -> _Response:
        return _Response(_Blockhash())

    async def send_raw_transaction(self, raw_tx: bytes) -> _Response:
        self.sent.append(raw_tx)
        self.broadcast.set()
        if self.delay:
            await self.release.wait()
        return _Response(_signature(raw_tx))

    async def get_signature_statuses(
        self, signatures: list[str], *, search_transaction_history: bool = False
    ) -> list[dict | None]:
        if self.fail:
            return [{"err": {"InstructionError": [0, "Custom"]}}]
        return [{"err": None, "confirmationStatus": "confirmed"}]


def _session(rpc: _Rpc, merchant: Keypair, **options: Any):
    return new_session(
        SessionOptions(
            recipient=str(merchant.pubkey()),
            amount=25,
            currency="USDC",
            decimals=6,
            network="localnet",
            secret_key="a" * 64,
            signer=MemorySigner(merchant),
            rpc=rpc,  # type: ignore[arg-type]
            **options,
        )
    )


def _state(*, payer: str, voucher: bool = True) -> ChannelState:
    signer = Keypair.from_seed(bytes([2] * 32))
    channel = str(Keypair.from_seed(bytes([3] * 32)).pubkey())
    return ChannelState(
        channel_id=channel,
        authorized_signer=str(signer.pubkey()),
        payer=payer,
        rent_payer=payer,
        deposit=1_000,
        cumulative=500 if voucher else 0,
        highest_voucher_signature=(str(signer.sign_message(b"voucher")) if voucher else None),
        highest_voucher_expires_at=(4_102_444_800 if voucher else None),
        close_requested_at=1,
    )


async def _seed(session: Any, state: ChannelState) -> None:
    await session.core().store().update_channel(state.channel_id, lambda _: state)


async def test_settlement_broadcasts_and_seals_with_final_voucher() -> None:
    merchant = Keypair.from_seed(bytes([1] * 32))
    rpc = _Rpc()
    session = _session(rpc, merchant)
    state = _state(payer=str(merchant.pubkey()))
    await _seed(session, state)

    signature = await session._settle_channel(state.channel_id)
    stored = await session.core().store().get_channel(state.channel_id)
    assert signature == _signature(rpc.sent[0])
    assert len(rpc.sent) == 1
    assert stored is not None and stored.sealed and stored.settled_signature == signature
    session.shutdown()


async def test_settlement_without_voucher_is_supported_for_idle_close() -> None:
    merchant = Keypair.from_seed(bytes([4] * 32))
    rpc = _Rpc()
    session = _session(rpc, merchant)
    state = _state(payer=str(merchant.pubkey()), voucher=False)
    await _seed(session, state)
    signature = await session._settle_channel(state.channel_id)
    assert signature == _signature(rpc.sent[0])
    assert len(rpc.sent) == 1
    session.shutdown()


async def test_failed_settlement_does_not_seal_and_releases_guard() -> None:
    merchant = Keypair.from_seed(bytes([5] * 32))
    rpc = _Rpc(fail=True)
    session = _session(rpc, merchant)
    state = _state(payer=str(merchant.pubkey()))
    await _seed(session, state)
    with pytest.raises(PaymentError, match="failed on-chain"):
        await session._settle_channel(state.channel_id)
    stored = await session.core().store().get_channel(state.channel_id)
    assert stored is not None and not stored.sealed and not stored.settling
    session.shutdown()


async def test_settlement_requires_recorded_payer() -> None:
    merchant = Keypair.from_seed(bytes([6] * 32))
    rpc = _Rpc()
    session = _session(rpc, merchant)
    state = _state(payer="")
    await _seed(session, state)
    with pytest.raises(PaymentError, match="payer is unknown"):
        await session._settle_channel(state.channel_id)
    assert rpc.sent == []
    session.shutdown()


async def test_settlement_distribute_uses_the_recorded_rent_payer() -> None:
    """Non-gasless config: the channel rent was funded by an account that is
    neither the operator nor the payer. The distribute instruction must
    reference the recorded ``rent_payer`` — the on-chain check pins to it, so
    building with any other account makes the settle bundle revert forever."""
    merchant = Keypair.from_seed(bytes([8] * 32))
    rent_payer = Keypair.from_seed(bytes([9] * 32))
    rpc = _Rpc()
    session = _session(rpc, merchant)
    state = _state(payer=str(Keypair.from_seed(bytes([10] * 32)).pubkey()))
    state.rent_payer = str(rent_payer.pubkey())
    await _seed(session, state)

    signature = await session._settle_channel(state.channel_id)
    assert signature == _signature(rpc.sent[0])
    assert len(rpc.sent) == 1
    transaction = VersionedTransaction.from_bytes(rpc.sent[0])
    assert transaction.verify_with_results() == [True]
    keys = [str(key) for key in transaction.message.account_keys]
    assert str(rent_payer.pubkey()) in keys
    session.shutdown()


async def test_v2_settlement_distributes_through_the_distribution_hooks() -> None:
    """A hooked channel pays out with distributeWithHooks (12) and the
    postDistribute bundle after the recipient accounts: the hook is
    mandatory on every distribution (mpp-specs-v2 V2 Lifecycle Hooks)."""
    from solders.pubkey import Pubkey  # type: ignore[import-untyped]

    from solana_pay_kit._paycore.channel_hooks import ChannelHooks, HookAccount, HookDescriptor

    merchant = Keypair.from_seed(bytes([11] * 32))
    target = Keypair.from_seed(bytes([12] * 32)).pubkey()
    ledger = Keypair.from_seed(bytes([13] * 32)).pubkey()
    hooks = ChannelHooks(
        pre_fund=HookDescriptor(program_id=target, entrypoint=b"fund!!!!"),
        post_distribute=HookDescriptor(
            program_id=target, entrypoint=b"restore!", accounts=(HookAccount(ledger, True),)
        ),
    )
    rpc = _Rpc()
    session = _session(rpc, merchant, channel_version=2, channel_hooks=hooks)
    state = _state(payer=str(merchant.pubkey()))
    await _seed(session, state)

    signature = await session._settle_channel(state.channel_id)
    assert signature == _signature(rpc.sent[0])
    message = VersionedTransaction.from_bytes(rpc.sent[0]).message
    distribute = message.instructions[-1]
    assert bytes(distribute.data)[0] == 12
    keys = list(message.account_keys)
    tail = [keys[index] for index in distribute.accounts[-3:]]
    # target, callback authority, then the committed extra.
    assert tail[0] == target and tail[2] == ledger
    assert tail[1] not in (Pubkey.default(), target, ledger)
    session.shutdown()


def test_new_session_refuses_hooks_without_version_two() -> None:
    from solana_pay_kit._paycore.channel_hooks import ChannelHooks

    with pytest.raises(PaymentError, match="requires the V2"):
        _session(_Rpc(), Keypair.from_seed(bytes([14] * 32)), channel_hooks=ChannelHooks())


async def test_concurrent_settlement_broadcasts_once() -> None:
    merchant = Keypair.from_seed(bytes([7] * 32))
    rpc = _Rpc(delay=True)
    session = _session(rpc, merchant)
    state = _state(payer=str(merchant.pubkey()))
    await _seed(session, state)
    first = asyncio.create_task(session._settle_channel(state.channel_id))
    await rpc.broadcast.wait()
    second = await session._settle_channel(state.channel_id)
    assert second is None
    rpc.release.set()
    assert await first == _signature(rpc.sent[0])
    assert len(rpc.sent) == 1
    session.shutdown()
