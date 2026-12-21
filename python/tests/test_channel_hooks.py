"""V2 lifecycle-hook ABI, pinned against the Rust kit fixtures in v2.rs."""

from __future__ import annotations

import pytest
from solders.pubkey import Pubkey  # type: ignore[import-untyped]

from solana_pay_kit._paycore.paymentchannels import (
    PROGRAM_ID,
    Distribution,
    OpenChannelParams,
    TopUpParams,
    build_open_instruction,
    build_top_up_instruction,
)
from solana_pay_kit._paycore.paymentchannels_v2 import (
    CANARY_PAYMENT_CHANNELS_PROGRAM,
    CANARY_PROGRAM_ID,
    CHANNEL_V2_ACCOUNT_SIZE,
    DISTRIBUTE_WITH_HOOKS_DISCRIMINATOR,
    OPEN_WITH_HOOKS_DISCRIMINATOR,
    TOP_UP_WITH_HOOKS_DISCRIMINATOR,
    WITHDRAW_PAYER_WITH_HOOKS_DISCRIMINATOR,
    ChannelHooks,
    HookAccount,
    HookDescriptor,
    build_distribute_instruction_with_hooks,
    build_open_instruction_with_hooks,
    build_top_up_instruction_with_hooks,
    build_withdraw_payer_instruction_with_hooks,
    decode_channel_hooks,
    find_callback_authority,
    resolve_channel_deployment,
    same_channel_hooks,
)
from solana_pay_kit.protocols.mpp.intents.session import SessionMethodDetails, SessionRequest


def _key(byte: int) -> str:
    return str(Pubkey.from_bytes(bytes([byte] * 32)))


def _fixture() -> ChannelHooks:
    return ChannelHooks(
        pre_fund=HookDescriptor(
            program_id=_key(8),
            entrypoint=tuple(b"prefund!"),
            accounts=(HookAccount(address=_key(9), writable=True),),
            static_data=(4, 5),
        )
    )


def test_fixed_descriptors_and_golden_commitment_match_the_rust_kit() -> None:
    hooks = _fixture()
    encoded = hooks.encode_fixed()
    assert len(encoded) == 824
    assert encoded[:32] == bytes([8] * 32)
    assert encoded[32:40] == b"prefund!"
    assert encoded[40:44] == bytes([1, 2, 4, 5])
    assert encoded[106] == 1
    assert encoded[107:] == bytes(len(encoded) - 107)
    assert hooks.config_hash().hex() == "2d8ebd54efccdcf0deceea66a270ba45bab8d6c0a6d8eab1f21a0d81f4c9cf4d"


def test_compact_open_suffix_encodes_enabled_slots_only() -> None:
    compact = _fixture().encode_open_suffix()
    assert len(compact) == 1 + 42 + 2 + 33 + 3
    assert compact[0] == 1
    assert compact[43:45] == bytes([4, 5])
    assert compact[-3:] == bytes(3)
    assert ChannelHooks().encode_open_suffix() == bytes(4)


def test_stored_v2_account_round_trips_through_the_decoder() -> None:
    hooks = _fixture()
    data = bytearray(CHANNEL_V2_ACCOUNT_SIZE)
    data[0] = 1
    data[1] = 2
    data[265:297] = hooks.config_hash()
    data[297:] = hooks.encode_fixed()
    decoded = decode_channel_hooks(bytes(data))
    assert decoded.hooks == hooks
    assert decoded.operation_sequence == 0
    assert same_channel_hooks(decoded.hooks, hooks)
    for offset in (1, 256, 265, 297 + 44, 297 + 206 + 32):
        bad = bytearray(data)
        bad[offset] = 255
        with pytest.raises(ValueError):
            decode_channel_hooks(bytes(bad))
    with pytest.raises(ValueError, match="length"):
        decode_channel_hooks(bytes(data[:256]))


def test_hooked_open_uses_discriminator_10_suffix_and_prefund_bundle() -> None:
    hooks = _fixture()
    params = OpenChannelParams(
        payer=Pubkey.from_bytes(bytes([1] * 32)),
        rent_payer=Pubkey.from_bytes(bytes([2] * 32)),
        payee=Pubkey.from_bytes(bytes([3] * 32)),
        mint=Pubkey.from_bytes(bytes([4] * 32)),
        authorized_signer=Pubkey.from_bytes(bytes([5] * 32)),
        salt=6,
        open_slot=7,
        deposit=100,
        grace_period=60,
        recipients=[],
        token_program=Pubkey.from_bytes(bytes([6] * 32)),
        program_id=PROGRAM_ID,
    )
    base = build_open_instruction(params)
    hooked = build_open_instruction_with_hooks(params, hooks)
    assert hooked.data[0] == OPEN_WITH_HOOKS_DISCRIMINATOR
    assert hooked.data[1 : len(base.data)] == base.data[1:]
    assert hooked.data[len(base.data) :] == hooks.encode_open_suffix()
    assert [meta.pubkey for meta in hooked.accounts[: len(base.accounts)]] == [meta.pubkey for meta in base.accounts]
    assert len(hooked.accounts) == len(base.accounts) + 3
    assert hooked.accounts[len(base.accounts)].pubkey == Pubkey.from_string(_key(8))
    assert not hooked.accounts[len(base.accounts)].is_signer
    channel = hooked.accounts[5].pubkey
    authority, _ = find_callback_authority(channel, hooks.config_hash(), 0, Pubkey.from_string(_key(8)), PROGRAM_ID)
    assert hooked.accounts[len(base.accounts) + 1].pubkey == authority
    assert hooked.accounts[-1].is_writable
    assert all(not meta.is_signer for meta in hooked.accounts[len(base.accounts) :])


def test_top_up_distribute_and_withdraw_use_hooked_discriminators() -> None:
    hooks = ChannelHooks(pre_fund=_fixture().pre_fund, post_distribute=_fixture().pre_fund)
    payer = Pubkey.from_bytes(bytes([1] * 32))
    channel = Pubkey.from_bytes(bytes([2] * 32))
    mint = Pubkey.from_bytes(bytes([3] * 32))
    token = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
    base = build_top_up_instruction(
        TopUpParams(payer=payer, channel=channel, mint=mint, amount=99, token_program=token, program_id=PROGRAM_ID)
    )
    top_up = build_top_up_instruction_with_hooks(
        TopUpParams(payer=payer, channel=channel, mint=mint, amount=99, token_program=token, program_id=PROGRAM_ID),
        hooks,
    )
    assert top_up.data[0] == TOP_UP_WITH_HOOKS_DISCRIMINATOR
    assert top_up.data[1:] == base.data[1:]
    distribute = build_distribute_instruction_with_hooks(
        channel=channel,
        payer=payer,
        payee=Pubkey.from_bytes(bytes([4] * 32)),
        mint=mint,
        recipients=[Distribution(recipient=Pubkey.from_bytes(bytes([5] * 32)), bps=10_000)],
        token_program=token,
        program_id=PROGRAM_ID,
        hooks=hooks,
        rent_payer=Pubkey.from_bytes(bytes([6] * 32)),
    )
    assert distribute.data[0] == DISTRIBUTE_WITH_HOOKS_DISCRIMINATOR
    withdraw = build_withdraw_payer_instruction_with_hooks(
        payer=payer,
        channel=channel,
        mint=mint,
        token_program=token,
        program_id=PROGRAM_ID,
        hooks=hooks,
    )
    assert withdraw.data == bytes([WITHDRAW_PAYER_WITH_HOOKS_DISCRIMINATOR])
    assert withdraw.accounts[0].is_signer
    assert all(not meta.is_signer for meta in withdraw.accounts[1:])


def test_deployment_binds_program_version_hooks_and_network() -> None:
    assert resolve_channel_deployment(channel_program=str(PROGRAM_ID)).version == 1
    assert resolve_channel_deployment(channel_program=CANARY_PAYMENT_CHANNELS_PROGRAM).version == 1
    assert (
        resolve_channel_deployment(channel_program=str(PROGRAM_ID), channel_version=2, network="devnet").version == 2
    )
    assert (
        resolve_channel_deployment(
            channel_program=CANARY_PROGRAM_ID,
            channel_version=2,
            channel_hooks=_fixture(),
            network="localnet",
        ).channel_hooks
        == _fixture()
    )
    with pytest.raises(ValueError, match="unknown channel program"):
        resolve_channel_deployment(channel_program=_key(5))
    with pytest.raises(ValueError, match="unsupported channel ABI version"):
        resolve_channel_deployment(channel_program=str(PROGRAM_ID), channel_version=3)
    with pytest.raises(ValueError, match="channelHooks requires the V2"):
        resolve_channel_deployment(channel_program=str(PROGRAM_ID), channel_hooks=_fixture())
    with pytest.raises(ValueError, match="devnet and localnet"):
        resolve_channel_deployment(channel_program=str(PROGRAM_ID), channel_version=2, network="mainnet")


def test_session_wire_round_trips_v2_fields_and_rejects_malformed_hooks() -> None:
    details = SessionMethodDetails(
        network="devnet",
        channel_program=str(PROGRAM_ID),
        channel_version=2,
        channel_hooks=_fixture(),
        decimals=6,
    )
    wire = details.to_dict()
    assert wire["channelVersion"] == 2
    assert wire["channelHooks"]["preFund"]["entrypoint"] == list(b"prefund!")
    assert SessionMethodDetails.from_dict(wire) == details

    request = {
        "amount": "25",
        "currency": "USDC",
        "recipient": "recipient",
        "methodDetails": {**wire, "channelVersion": "2"},
    }
    with pytest.raises(ValueError, match="channelVersion must be a JSON integer"):
        SessionRequest.from_dict(request)

    bad_entrypoint = details.to_dict()
    bad_entrypoint["channelHooks"]["preFund"]["entrypoint"] = [1, 2, 3, 4, 5, 6, 7]
    with pytest.raises(ValueError, match="exactly 8 bytes"):
        SessionMethodDetails.from_dict(bad_entrypoint)

    signer_flag = details.to_dict()
    signer_flag["channelHooks"]["preFund"]["accounts"][0]["signer"] = True
    with pytest.raises(ValueError, match="address and writable only"):
        SessionMethodDetails.from_dict(signer_flag)
