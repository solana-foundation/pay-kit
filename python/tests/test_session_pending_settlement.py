"""A session settlement whose outcome was lost is found again.

The stand-in chain settles a channel once, like the program: a landed
settlement marks the channel distributed and every later one is refused.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from solders.keypair import Keypair  # type: ignore[import-untyped]
from solders.pubkey import Pubkey  # type: ignore[import-untyped]
from solders.transaction import VersionedTransaction  # type: ignore[import-untyped]

import solana_pay_kit.protocols.mpp.server.session_onchain as onchain
from solana_pay_kit._paycore.errors import PaymentError
from solana_pay_kit._paycore.paymentchannels import OPEN_SLOT_WINDOW, PAYMENT_CHANNELS_PROGRAM_ID
from solana_pay_kit._paycore.rpc import PreflightRejectedError
from solana_pay_kit._paycore.solana import SYSTEM_PROGRAM
from solana_pay_kit.protocols.mpp.intents.session import ClosePayload, SignedVoucher, VoucherData
from solana_pay_kit.protocols.mpp.server.session_method import SessionChallengeOptions, _success_receipt
from solana_pay_kit.protocols.mpp.server.session_store import ChannelState, MemoryChannelStore, PendingSettlement

from ._channel_fixture import channel_account_bytes
from .test_session_settlement import _seed, _session, _state

MERCHANT = Keypair.from_seed(bytes([1] * 32))
CHANNEL = _state(payer="").channel_id
OPEN_SLOT = 1_000
OPEN, DISTRIBUTED = 0, 3


class _Chain:
    """One node and its chain. ``mode`` decides what becomes of the next send;
    the ones after it are answered normally."""

    def __init__(self, mode: str = "ok") -> None:
        self.mode = mode
        self.sent: list[str] = []
        self.statuses: dict[str, dict[str, Any]] = {}
        self.height = 100
        self.reports_height = True
        self.slot = OPEN_SLOT + 10
        self.account: tuple[bytes, str] | None = self._channel(OPEN)
        self.channel_history: list[dict[str, Any]] = [{"signature": "open", "err": None}]
        self.on_send: Callable[[], None] | None = None
        self.searches: list[bool] = []

    @staticmethod
    def _channel(status: int) -> tuple[bytes, str]:
        key = Pubkey.default()
        data = channel_account_bytes(
            payer=key, payee=key, authorized_signer=key, mint=key, rent_payer=key, deposit=1_000, status=status
        )
        return data, PAYMENT_CHANNELS_PROGRAM_ID

    def land(self, signature: str, err: object = None, level: str | None = "confirmed") -> None:
        self.statuses[signature] = {"err": err, "confirmationStatus": level}
        if err is None:
            self.account = self._channel(DISTRIBUTED)

    @property
    def paid_out(self) -> bool:
        return self.account is None or self.account[0][3] == DISTRIBUTED

    async def get_slot(self, commitment: str = "confirmed") -> int:
        return self.slot

    async def get_latest_blockhash(self, commitment: str = "confirmed") -> Any:
        value = SimpleNamespace(blockhash=str(Keypair().pubkey()))
        if self.reports_height:
            value.last_valid_block_height = self.height + 150
        return SimpleNamespace(value=value)

    async def send_raw_transaction(self, raw_tx: bytes) -> Any:
        signature = str(VersionedTransaction.from_bytes(raw_tx).signatures[0])
        self.sent.append(signature)
        if self.on_send is not None:
            self.on_send()
        mode, self.mode = self.mode, "ok"
        if mode == "refused" or self.paid_out:
            raise PreflightRejectedError("custom program error: 0x1", code="payment_invalid")
        if mode == "never sent":
            raise ConnectionError("no route to the node")
        if mode == "fails on-chain":
            self.land(signature, err={"InstructionError": [0, "Custom"]})
        elif mode != "dropped":
            self.land(signature)
        if mode == "answer lost, fails on-chain":
            self.account = self._channel(OPEN)
            self.land(signature, err={"InstructionError": [0, "Custom"]})
        if mode.startswith("answer lost"):
            raise ConnectionError("the node took it, the answer was lost")
        if mode == "answer and status lost":
            self.hidden = self.statuses.pop(signature)
            raise ConnectionError("the node took it, the answer was lost")
        return SimpleNamespace(value=signature)

    async def get_signature_statuses(
        self, signatures: list[str], *, search_transaction_history: bool = False
    ) -> list[dict | None]:
        self.searches.append(search_transaction_history)
        return [self.statuses.get(signature) for signature in signatures]

    async def get_account_info_with_context(self, address: str, *, commitment: str) -> tuple[int, Any]:
        assert address == CHANNEL and commitment == "finalized"
        return self.slot, self.account

    async def get_signatures_for_address(self, address: str) -> list[Any]:
        assert address == CHANNEL
        return self.channel_history


@pytest.fixture(autouse=True)
def _short_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(onchain, "_FAILED_SEND_WAIT_SECONDS", 0.03)
    defaults = onchain.confirm_transaction_signature.__kwdefaults__ or {}
    monkeypatch.setitem(defaults, "timeout_seconds", 0.03)
    monkeypatch.setitem(defaults, "poll_interval_seconds", 0.01)


async def _start(chain: _Chain, **options: Any) -> Any:
    session = _session(chain, MERCHANT, **options)  # type: ignore[arg-type]
    state = _state(payer=str(MERCHANT.pubkey()))
    state.open_slot = OPEN_SLOT
    await _seed(session, state)
    return session


async def _stored(session: Any) -> ChannelState:
    state = await session.core().store().get_channel(CHANNEL)
    assert state is not None
    return state


async def _set_pending(session: Any, pending: PendingSettlement | None) -> None:
    state = await _stored(session)
    state.pending_settlement = pending
    await _seed(session, state)


async def test_the_settlement_is_stored_before_it_is_sent() -> None:
    chain = _Chain()
    session = await _start(chain)
    store = session.core().store()
    seen: list[ChannelState] = []
    chain.on_send = lambda: seen.append(store._data[CHANNEL].clone())

    signature = await session._settle_channel(CHANNEL)

    assert seen[0].pending_settlement == PendingSettlement(chain.sent[0], 250) and not seen[0].sealed
    stored = await _stored(session)
    assert stored.sealed and stored.settled_signature == signature == chain.sent[0]
    assert stored.pending_settlement is None


async def test_a_lost_answer_does_not_fail_a_close_that_landed() -> None:
    chain = _Chain("answer lost")
    session = await _start(chain)
    assert await session._settle_channel(CHANNEL) == chain.sent[0]
    assert (await _stored(session)).sealed and len(chain.sent) == 1
    await asyncio.sleep(0)
    assert session._settlements == set()


async def test_a_failed_send_is_not_waited_for_like_a_sent_settlement(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(onchain.confirm_transaction_signature.__kwdefaults__ or {}, "timeout_seconds", 60.0)
    session = await _start(_Chain("never sent"))
    with pytest.raises(PaymentError, match="in progress"):
        await asyncio.wait_for(session._settle_channel(CHANNEL), 5)


async def test_a_payout_found_later_seals_the_channel_without_a_second_send() -> None:
    chain = _Chain("answer and status lost")
    session = await _start(chain)
    with pytest.raises(PaymentError, match="in progress") as lost:
        await session._settle_channel(CHANNEL)
    # The node's own error, not that the settlement was not found.
    assert isinstance(lost.value.__cause__, ConnectionError)
    with pytest.raises(PaymentError, match="in progress") as pending:
        await session._settle_channel(CHANNEL)
    assert pending.value.code == "settlement-in-progress"
    assert not (await _stored(session)).sealed and not (await _stored(session)).settling

    chain.statuses[chain.sent[0]] = chain.hidden
    assert await session._settle_channel(CHANNEL) == chain.sent[0]
    stored = await _stored(session)
    assert stored.sealed and stored.settled_signature == chain.sent[0] and stored.pending_settlement is None
    assert len(chain.sent) == 1
    # A retry can come after the payout left the node's recent statuses.
    assert chain.searches[-1] is True


@pytest.mark.parametrize("mode", ["dropped", "never sent"])
async def test_a_settlement_that_did_not_land_is_sent_again_only_once_it_expired(mode: str) -> None:
    chain = _Chain(mode)
    session = await _start(chain)
    with pytest.raises(PaymentError, match="in progress"):
        await session._settle_channel(CHANNEL)
    # Its last valid height is 250: at 250 it can still land.
    chain.height = 250
    with pytest.raises(PaymentError, match="in progress"):
        await session._settle_channel(CHANNEL)
    assert len(chain.sent) == 1

    chain.height = 251
    assert await session._settle_channel(CHANNEL) == chain.sent[1]
    assert (await _stored(session)).sealed and len(chain.sent) == 2


@pytest.mark.parametrize("mode", ["fails on-chain", "answer lost, fails on-chain"])
async def test_a_settlement_that_failed_on_chain_is_sent_again(mode: str) -> None:
    chain = _Chain(mode)
    session = await _start(chain)
    with pytest.raises(PaymentError, match="failed on-chain"):
        await session._settle_channel(CHANNEL)
    assert not (await _stored(session)).sealed
    assert await session._settle_channel(CHANNEL) == chain.sent[1]


@pytest.mark.parametrize(
    "status",
    [
        {"err": None, "confirmationStatus": "processed"},
        {"err": {"InstructionError": [0, "Custom"]}, "confirmationStatus": "processed"},
        {"err": None, "confirmationStatus": "somewhere"},
        {"err": None, "confirmationStatus": None},
        {"err": None},
        {},
    ],
)
async def test_a_status_below_confirmed_decides_nothing(status: dict[str, Any]) -> None:
    chain = _Chain()
    session = await _start(chain)
    await _set_pending(session, PendingSettlement("earlier", 1))
    chain.statuses["earlier"] = status
    with pytest.raises(PaymentError, match="in progress"):
        await session._settle_channel(CHANNEL)
    assert chain.sent == [] and not (await _stored(session)).sealed


@pytest.mark.parametrize("mode", ["ok", "answer lost"])
async def test_a_sent_settlement_without_a_level_does_not_seal_yet(mode: str) -> None:
    chain = _Chain(mode)
    session = await _start(chain)
    land = chain.land
    chain.land = lambda signature: land(signature, level=None)  # type: ignore[method-assign, misc]
    with pytest.raises(PaymentError, match="in progress"):
        await session._settle_channel(CHANNEL)
    land(chain.sent[0])
    assert await session._settle_channel(CHANNEL) == chain.sent[0] and len(chain.sent) == 1


@pytest.mark.parametrize("failures", [1, 2])
async def test_a_store_that_fails_after_the_payout(failures: int) -> None:
    chain = _Chain()
    session = await _start(chain)
    store, errors = session.core().store(), [f"error {n + 1}" for n in range(failures)]
    update = store.update_channel

    async def down(channel_id: str, mutator: Any) -> ChannelState:
        if chain.sent and errors:
            raise ConnectionError(errors.pop(0))
        return await update(channel_id, mutator)

    store.update_channel = down
    with pytest.raises(PaymentError, match="in progress") as raised:
        await session._settle_channel(CHANNEL)
    assert raised.value.code == "settlement-in-progress" and str(raised.value.__cause__) == "error 1"
    stored = await _stored(session)
    assert stored.pending_settlement is not None and stored.settling is (failures == 2)
    if failures == 1:
        assert await session._settle_channel(CHANNEL) == chain.sent[0] and len(chain.sent) == 1


async def test_an_unreadable_node_keeps_the_settlement() -> None:
    chain = _Chain()
    session = await _start(chain)
    await _set_pending(session, PendingSettlement("earlier", 1))

    async def down(*_: object, **__: object) -> Any:
        raise ConnectionError("node down")

    chain.get_signature_statuses = down  # type: ignore[method-assign]
    with pytest.raises(PaymentError, match="in progress"):
        await session._settle_channel(CHANNEL)
    stored = await _stored(session)
    assert stored.pending_settlement == PendingSettlement("earlier", 1) and not stored.settling
    assert chain.sent == []


async def test_without_a_block_height_a_missing_settlement_is_sent_again() -> None:
    chain = _Chain("dropped")
    chain.reports_height = False
    session = await _start(chain)
    with pytest.raises(PaymentError):
        await session._settle_channel(CHANNEL)
    pending = (await _stored(session)).pending_settlement
    assert pending == PendingSettlement(chain.sent[0], 0)
    assert await session._settle_channel(CHANNEL) == chain.sent[1]


async def test_a_height_the_node_stops_reporting_keeps_the_settlement() -> None:
    chain = _Chain()
    chain.reports_height = False
    session = await _start(chain)
    await _set_pending(session, PendingSettlement("earlier", 1))
    with pytest.raises(PaymentError, match="in progress"):
        await session._settle_channel(CHANNEL)


async def test_a_refused_settlement_is_forgotten_at_once() -> None:
    chain = _Chain("refused")
    session = await _start(chain)
    with pytest.raises(PreflightRejectedError):
        await session._settle_channel(CHANNEL)
    stored = await _stored(session)
    assert stored.pending_settlement is None and not stored.sealed and not stored.settling
    assert await session._settle_channel(CHANNEL) == chain.sent[1]


async def test_a_channel_paid_out_by_an_unknown_transaction_is_sealed(caplog: pytest.LogCaptureFixture) -> None:
    chain = _Chain()
    chain.account = chain._channel(DISTRIBUTED)
    session = await _start(chain)
    assert await session._settle_channel(CHANNEL) is None
    stored = await _stored(session)
    assert stored.sealed and stored.settled_signature is None and stored.pending_settlement is None
    # What the payer got back is not known, so the receipt does not say it.
    stored.idle_timeout_seconds = 60
    assert _success_receipt(stored, "challenge", "").refunded == ""
    stored.settled_signature = "settlement"
    assert _success_receipt(stored, "challenge", "").refunded == "500"
    assert "check that 500 base units were paid out" in caplog.text


@pytest.mark.parametrize("account", [None, (b"", SYSTEM_PROGRAM)])
@pytest.mark.parametrize(
    ("slot", "history", "paid_out"),
    [
        (OPEN_SLOT + OPEN_SLOT_WINDOW + 1, [{"err": None}], True),
        # The program cannot have deleted it yet: the node lags.
        (OPEN_SLOT + OPEN_SLOT_WINDOW, [{"err": None}], False),
        # A node of another cluster.
        (OPEN_SLOT + OPEN_SLOT_WINDOW + 1, [], False),
        (OPEN_SLOT + OPEN_SLOT_WINDOW + 1, [{"err": "failed"}], False),
    ],
)
async def test_a_missing_channel_account_counts_only_after_the_open_window(
    account: Any, slot: int, history: list[dict[str, Any]], paid_out: bool
) -> None:
    chain = _Chain("refused")
    chain.account, chain.slot, chain.channel_history = account, slot, history
    session = await _start(chain)
    if paid_out:
        assert await session._settle_channel(CHANNEL) is None
    else:
        with pytest.raises(PreflightRejectedError):
            await session._settle_channel(CHANNEL)
    assert (await _stored(session)).sealed is paid_out


async def test_a_channel_account_of_another_program_does_not_count() -> None:
    chain = _Chain("refused")
    chain.account = (chain._channel(DISTRIBUTED)[0], str(MERCHANT.pubkey()))
    session = await _start(chain)
    with pytest.raises(PreflightRejectedError):
        await session._settle_channel(CHANNEL)
    assert not (await _stored(session)).sealed


async def test_an_unreadable_channel_reports_the_refusal() -> None:
    chain = _Chain("refused")
    chain.account = (b"junk", PAYMENT_CHANNELS_PROGRAM_ID)
    session = await _start(chain)
    with pytest.raises(PreflightRejectedError):
        await session._settle_channel(CHANNEL)
    assert not (await _stored(session)).sealed


async def test_two_servers_on_one_store_send_one_settlement() -> None:
    chain = _Chain()
    store = MemoryChannelStore()
    first, second = await _start(chain, store=store), _session(chain, MERCHANT, store=store)  # type: ignore[arg-type]

    # A durable store does not keep ``settling``: only the stored settlement
    # tells one server about the other's.
    async def other_server_records_first(commitment: str = "confirmed") -> Any:
        del chain.get_latest_blockhash
        await _set_pending(first, PendingSettlement("theirs", 250))
        return await chain.get_latest_blockhash(commitment)

    chain.get_latest_blockhash = other_server_records_first  # type: ignore[method-assign]
    with pytest.raises(PaymentError, match="theirs of channel .* in progress"):
        await second._settle_channel(CHANNEL)
    assert chain.sent == []
    assert (await _stored(first)).pending_settlement == PendingSettlement("theirs", 250)


async def test_a_cancelled_close_still_seals_the_channel() -> None:
    chain = _Chain()
    session = await _start(chain)
    session._lifecycle = watchdog = _Watchdog()
    state = await _stored(session)
    voucher = _voucher(state, 4_102_444_800)
    state.highest_voucher_signature = voucher.signature
    await _seed(session, state)
    waiting, answer = asyncio.Event(), asyncio.Event()
    statuses = chain.get_signature_statuses

    async def slow(*args: Any, **kwargs: Any) -> Any:
        waiting.set()
        await answer.wait()
        return await statuses(*args, **kwargs)

    chain.get_signature_statuses = slow  # type: ignore[method-assign]
    close = asyncio.create_task(session._handle_close(ClosePayload(CHANNEL, voucher=voucher)))
    await asyncio.wait_for(waiting.wait(), 5)
    close.cancel()
    with pytest.raises(asyncio.CancelledError):
        await close
    assert watchdog.calls == [60.0]
    answer.set()
    await asyncio.gather(*session._settlements)
    stored = await _stored(session)
    assert stored.sealed and stored.settled_signature == chain.sent[0] and len(chain.sent) == 1


async def test_a_settlement_stopped_with_the_server_is_found_by_the_next_one() -> None:
    chain = _Chain()
    session = await _start(chain)
    waiting = asyncio.Event()
    statuses = chain.get_signature_statuses

    async def hang(*_: object, **__: object) -> Any:
        waiting.set()
        await asyncio.Event().wait()

    chain.get_signature_statuses = hang  # type: ignore[method-assign]
    close = asyncio.create_task(session._settle_channel(CHANNEL))
    await asyncio.wait_for(waiting.wait(), 5)
    for settlement in session._settlements:
        settlement.cancel()
    with pytest.raises(asyncio.CancelledError):
        await close
    chain.get_signature_statuses = statuses  # type: ignore[method-assign]
    assert await session._settle_channel(CHANNEL) == chain.sent[0]
    assert (await _stored(session)).sealed and len(chain.sent) == 1


class _Watchdog:
    def __init__(self) -> None:
        self.calls: list[object] = []

    def touch(self, channel_id: str, delay: float | None = None) -> None:
        self.calls.append(delay)

    def remove_channel(self, channel_id: str) -> None:
        self.calls.append("removed")

    def shutdown(self) -> None:
        return None


def _voucher(state: ChannelState, expires_at: int) -> SignedVoucher:
    signer = Keypair.from_seed(bytes([2] * 32))
    data = VoucherData(CHANNEL, str(state.cumulative), expires_at)
    return SignedVoucher(
        data=data, signer=str(signer.pubkey()), signature=str(signer.sign_message(data.message_bytes()))
    )


async def test_a_failed_client_close_is_retried_by_the_watchdog() -> None:
    chain = _Chain("answer and status lost")
    session = await _start(chain)
    session._lifecycle = watchdog = _Watchdog()
    state = await _stored(session)
    voucher = _voucher(state, 4_102_444_800)
    state.highest_voucher_signature = voucher.signature
    await _seed(session, state)
    with pytest.raises(PaymentError, match="in progress"):
        await session._handle_close(ClosePayload(CHANNEL, voucher=voucher))
    assert watchdog.calls == [60.0]

    chain.statuses[chain.sent[0]] = chain.hidden
    await session._close_on_idle(CHANNEL)
    assert (await _stored(session)).sealed and len(chain.sent) == 1
    assert watchdog.calls == [60.0, "removed"]


async def test_a_late_retry_still_finds_a_settlement_that_landed() -> None:
    """The final voucher expired since: a new settlement would be refused, but
    the stored one landed in time."""
    chain = _Chain()
    session = await _start(chain)
    state = await _stored(session)
    voucher = _voucher(state, 1)
    state.highest_voucher_signature, state.highest_voucher_expires_at = voucher.signature, 1
    await _seed(session, state)
    with pytest.raises(PaymentError, match="expired"):
        await session._handle_close(ClosePayload(CHANNEL, voucher=voucher))

    state.pending_settlement = PendingSettlement("earlier", 1)
    await _seed(session, state)
    chain.land("earlier")
    forged = SignedVoucher(data=VoucherData(CHANNEL, "500", 2), signer=voucher.signer, signature=voucher.signature)
    with pytest.raises(PaymentError, match="signature"):
        await session._handle_close(ClosePayload(CHANNEL, voucher=forged))
    assert await session._handle_close(ClosePayload(CHANNEL, voucher=voucher)) == "earlier"
    assert (await _stored(session)).sealed and chain.sent == []


@pytest.mark.parametrize("level", ["confirmed", "finalized"])
async def test_a_landed_settlement_seals_at_every_level_from_confirmed(level: str) -> None:
    chain = _Chain()
    session = await _start(chain)
    await _set_pending(session, PendingSettlement("earlier", 1))
    chain.land("earlier", level=level)
    assert await session._settle_channel(CHANNEL) == "earlier"
    assert chain.sent == []


async def test_a_landed_settlement_seals_without_a_readable_height() -> None:
    chain = _Chain()
    session = await _start(chain)
    await _set_pending(session, PendingSettlement("earlier", 1))
    chain.land("earlier")

    async def down(commitment: str = "confirmed") -> Any:
        raise ConnectionError("node down")

    chain.get_latest_blockhash = down  # type: ignore[method-assign]
    assert await session._settle_channel(CHANNEL) == "earlier"


async def test_a_closed_channel_is_sealed_before_anything_is_sent_again(caplog: pytest.LogCaptureFixture) -> None:
    """The node kept no history of the settlement, but the channel shows it."""
    chain = _Chain("answer and status lost")
    session = await _start(chain)
    with pytest.raises(PaymentError, match="in progress"):
        await session._settle_channel(CHANNEL)
    chain.height = 251
    assert await session._settle_channel(CHANNEL) is None
    assert (await _stored(session)).sealed and len(chain.sent) == 1
    assert f"its settlement ({chain.sent[0]}) was not found" in caplog.text


def _without_history(chain: _Chain) -> None:
    """A node that keeps no transaction history refuses to search it."""
    recent = chain.get_signature_statuses

    async def statuses(signatures: list[str], *, search_transaction_history: bool = False) -> list[dict | None]:
        if search_transaction_history:
            raise PaymentError("RPC error: Transaction history is not available from this node", code="rpc-error")
        return await recent(signatures)

    chain.get_signature_statuses = statuses  # type: ignore[method-assign]


async def test_a_node_without_history_still_allows_a_new_settlement_after_expiry() -> None:
    chain = _Chain("dropped")
    _without_history(chain)
    session = await _start(chain)
    with pytest.raises(PaymentError, match="in progress"):
        await session._settle_channel(CHANNEL)
    with pytest.raises(PaymentError, match="in progress"):
        await session._settle_channel(CHANNEL)
    assert len(chain.sent) == 1
    chain.height = 251
    assert await session._settle_channel(CHANNEL) == chain.sent[1]


@pytest.mark.parametrize("forgotten", [False, True])
async def test_a_node_without_history_does_not_settle_a_paid_channel_again(forgotten: bool) -> None:
    chain = _Chain()
    _without_history(chain)
    session = await _start(chain)
    await _set_pending(session, PendingSettlement("earlier", 1))
    chain.land("earlier")
    if forgotten:
        chain.statuses.clear()
    assert await session._settle_channel(CHANNEL) == (None if forgotten else "earlier")
    assert (await _stored(session)).sealed and chain.sent == []


async def test_a_client_with_only_the_protocol_methods_can_settle_again() -> None:
    chain = _Chain("dropped")

    class Client:
        get_slot = chain.get_slot
        get_latest_blockhash = chain.get_latest_blockhash
        send_raw_transaction = chain.send_raw_transaction

        async def get_signature_statuses(self, signatures: list[str]) -> list[dict | None]:
            return await chain.get_signature_statuses(signatures)

    session = await _start(Client())  # type: ignore[arg-type]
    with pytest.raises(PaymentError):
        await session._settle_channel(CHANNEL)
    chain.height = 251
    assert await session._settle_channel(CHANNEL) == chain.sent[1]


@pytest.mark.parametrize(("open_slot", "slot"), [(0, 10_000), (OPEN_SLOT, None)])
async def test_a_missing_account_needs_both_slots(open_slot: int, slot: int | None) -> None:
    chain = _Chain()
    chain.account, chain.slot = None, slot  # type: ignore[assignment]
    state = _state(payer="")
    state.open_slot = open_slot
    program_id = Pubkey.from_string(PAYMENT_CHANNELS_PROGRAM_ID)
    assert await onchain.is_channel_closed(chain, state, program_id) is False


async def test_a_channel_of_a_configured_program_is_recognised() -> None:
    chain = _Chain()
    own = Keypair().pubkey()
    chain.account = (chain._channel(DISTRIBUTED)[0], str(own))
    session = await _start(chain)
    session.core().config.channel_program = str(own)
    assert await session._settle_channel(CHANNEL) is None
    assert (await _stored(session)).sealed


async def test_a_channel_sealed_by_another_server_meanwhile_is_not_settled_again() -> None:
    chain = _Chain()
    session = await _start(chain)

    async def other_server_seals_first(commitment: str = "confirmed") -> Any:
        del chain.get_latest_blockhash
        state = await _stored(session)
        state.sealed, state.settled_signature = True, "theirs"
        await _seed(session, state)
        return await chain.get_latest_blockhash(commitment)

    chain.get_latest_blockhash = other_server_seals_first  # type: ignore[method-assign]
    assert await session._settle_channel(CHANNEL) == "theirs"
    assert chain.sent == []


async def test_a_replaced_settlement_is_not_cleared() -> None:
    session = await _start(_Chain())
    await _set_pending(session, PendingSettlement("newer", 2))
    await session._clear_settlement(CHANNEL, PendingSettlement("older", 1))
    assert (await _stored(session)).pending_settlement == PendingSettlement("newer", 2)


async def test_a_settlement_in_progress_is_a_409_without_a_challenge(monkeypatch: pytest.MonkeyPatch) -> None:
    """A fresh challenge would invite the payer to pay again."""
    session = await _start(_Chain())

    async def in_progress(*_: object, **__: object) -> Any:
        raise PaymentError("settlement s of channel c is in progress", code="settlement-in-progress")

    monkeypatch.setattr(session, "verify_credential_with_outcome", in_progress)
    monkeypatch.setattr("solana_pay_kit.protocols.mpp.server.session_method.parse_authorization", lambda _: None)
    result = await session.handle("Payment x", SessionChallengeOptions())
    assert not result.ok and result.status == 409 and result.outcome is None
    assert "retry-after" in result.headers and "www-authenticate" not in {name.lower() for name in result.headers}
    assert result.body is not None and result.body["code"] == "settlement_in_progress"
