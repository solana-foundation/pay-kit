"""V2 payment-channel profile with lifecycle hooks (mpp-specs-v2 Versioned
Channel Profiles, V2 Lifecycle Hooks, V2 Channel ABI; payment-channels#102).

The wire types keep ``channelVersion`` and ``channelHooks``; the client builds
``openWithHooks`` (10) for a V2 challenge and refuses hooks without version 2
or an unknown version; the server rebuilds the hooked open from its own
policy and refuses anything else. Mirrors the vectors in
harness/vectors/session-v2-*.json.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import replace
from typing import Any

import pytest
from solana_keychain import MemorySigner
from solders.hash import Hash  # type: ignore[import-untyped]
from solders.keypair import Keypair  # type: ignore[import-untyped]
from solders.pubkey import Pubkey  # type: ignore[import-untyped]
from solders.transaction import VersionedTransaction  # type: ignore[import-untyped]

from solana_pay_kit._paycore.channel_hooks import (
    CANARY_PAYMENT_CHANNELS_PROGRAM_ID,
    CHANNEL_V2_ACCOUNT_SIZE,
    HOOK_DESCRIPTOR_SIZE,
    OPEN_WITH_HOOKS_DISCRIMINATOR,
    TOP_UP_WITH_HOOKS_DISCRIMINATOR,
    ChannelDeploymentError,
    ChannelHooks,
    ChannelVersion,
    HookAccount,
    HookDescriptor,
    decode_channel_hooks,
    find_callback_authority,
    resolve_channel_deployment,
)
from solana_pay_kit._paycore.errors import PaymentError
from solana_pay_kit._paycore.paymentchannels import PROGRAM_ID, TopUpParams, build_top_up_instruction
from solana_pay_kit._paycore.solana import resolve_mint
from solana_pay_kit._paycore.transaction import build_partially_signed_v0_transaction
from solana_pay_kit.protocols.mpp.client.payment_channels import (
    PaymentChannelOpenOptions,
    PaymentChannelSessionOpenOptions,
    create_payment_channel_session_opener,
)
from solana_pay_kit.protocols.mpp.intents.session import OpenPayload, SessionRequest, TopUpPayload
from solana_pay_kit.protocols.mpp.server import session_testkit
from solana_pay_kit.protocols.mpp.server.session import SessionConfig, SessionServer
from solana_pay_kit.protocols.mpp.server.session_store import ChannelState, MemoryChannelStore

PAYER = Keypair.from_seed(bytes([41] * 32))
SESSION_KEY = Keypair.from_seed(bytes([42] * 32))
OPERATOR = Keypair.from_seed(bytes([43] * 32))
HOOK_PROGRAM = Keypair.from_seed(bytes([44] * 32)).pubkey()
LEDGER = Keypair.from_seed(bytes([45] * 32)).pubkey()
VAULT = Keypair.from_seed(bytes([46] * 32)).pubkey()
TOKEN_PROGRAM = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
RECIPIENT = str(Keypair.from_seed(bytes([47] * 32)).pubkey())
BLOCKHASH = str(Hash.new_unique())
SLOT = 250_000_000
ENTRYPOINT = b"credit!!"


def _descriptor(**overrides: Any) -> HookDescriptor:
    fields: dict[str, Any] = {
        "program_id": HOOK_PROGRAM,
        "entrypoint": ENTRYPOINT,
        "accounts": (HookAccount(LEDGER, True), HookAccount(TOKEN_PROGRAM, False)),
        "static_data": b"\x07",
    }
    fields.update(overrides)
    return HookDescriptor(**fields)


def _hooks() -> ChannelHooks:
    """The credit-provider shape: preFund and postDistribute."""
    return ChannelHooks(pre_fund=_descriptor(), post_distribute=_descriptor(static_data=b""))


def _wire_hooks() -> dict[str, Any]:
    return _hooks().to_dict()


# ── wire ───────────────────────────────────────────────────────────────────


def _request(details: dict[str, Any]) -> dict[str, Any]:
    method_details = {"network": "devnet", "channelProgram": str(PROGRAM_ID), **details}
    return {"amount": "1", "currency": "USDC", "recipient": RECIPIENT, "methodDetails": method_details}


def test_wire_keeps_channel_version_and_hooks() -> None:
    hooks = _wire_hooks()
    decoded = SessionRequest.from_dict(_request({"channelVersion": 2, "channelHooks": hooks}))
    assert decoded.method_details.channel_version is ChannelVersion.V2
    details = decoded.to_dict()["methodDetails"]
    assert details["channelVersion"] == 2
    assert details["channelHooks"] == hooks
    # accounts and staticData are always emitted, as the Rust kit does.
    assert details["channelHooks"]["postDistribute"]["staticData"] == []


def test_wire_keeps_an_empty_hook_policy_distinct_from_absent() -> None:
    empty = SessionRequest.from_dict(_request({"channelVersion": 2, "channelHooks": {}}))
    assert empty.to_dict()["methodDetails"]["channelHooks"] == {}
    absent = SessionRequest.from_dict(_request({}))
    assert "channelHooks" not in absent.to_dict()["methodDetails"]
    assert "channelVersion" not in absent.to_dict()["methodDetails"]


def _with_descriptor_edit(edit: Any) -> dict[str, Any]:
    hooks = _wire_hooks()
    edit(hooks["preFund"])
    return _request({"channelVersion": 2, "channelHooks": hooks})


@pytest.mark.parametrize(
    ("request_json", "message"),
    [
        (_request({"channelVersion": "2", "channelHooks": {}}), "channelVersion must be a JSON integer"),
        (_request({"channelVersion": True}), "channelVersion must be a JSON integer"),
        (_request({"channelVersion": 2.0}), "channelVersion must be a JSON integer"),
        (_request({"channelVersion": 3}), "unsupported channel ABI version 3"),
        (_with_descriptor_edit(lambda d: d.update(entrypoint=list(b"credit!"))), "exactly 8 bytes"),
        (_with_descriptor_edit(lambda d: d["accounts"][0].update(signer=True)), "address and writable only"),
        (_with_descriptor_edit(lambda d: d.update(extra=1)), "unknown fields"),
        (_with_descriptor_edit(lambda d: d.update(staticData=[256])), "0 through 255"),
        (_with_descriptor_edit(lambda d: d.update(staticData=[0] * 33)), "exceeds 32 bytes"),
        (_with_descriptor_edit(lambda d: d["accounts"].append(d["accounts"][0])), "duplicate"),
        (_request({"channelVersion": 2, "channelHooks": {"preSettle": {}}}), "unknown slots"),
    ],
)
def test_wire_refuses_malformed_v2_configuration(request_json: dict[str, Any], message: str) -> None:
    with pytest.raises(ChannelDeploymentError, match=message):
        SessionRequest.from_dict(request_json)


# ── ABI encodings ──────────────────────────────────────────────────────────


def test_descriptor_construction_enforces_the_program_independent_rules() -> None:
    with pytest.raises(ChannelDeploymentError, match="zero or self target"):
        _descriptor(program_id=Pubkey.default())
    with pytest.raises(ChannelDeploymentError, match="target-aliasing"):
        _descriptor(accounts=(HookAccount(HOOK_PROGRAM, False),))
    with pytest.raises(ChannelDeploymentError, match="bounds"):
        _descriptor(accounts=tuple(HookAccount(Keypair().pubkey(), False) for _ in range(5)))


def test_open_suffix_is_the_compact_slot_encoding() -> None:
    suffix = _hooks().encode_open_suffix()
    pre_fund = bytes(HOOK_PROGRAM) + ENTRYPOINT + bytes([2, 1, 7]) + bytes(LEDGER) + b"\x01"
    pre_fund += bytes(TOKEN_PROGRAM) + b"\x00"
    post_distribute = bytes(HOOK_PROGRAM) + ENTRYPOINT + bytes([2, 0]) + bytes(LEDGER) + b"\x01"
    post_distribute += bytes(TOKEN_PROGRAM) + b"\x00"
    assert suffix == b"\x01" + pre_fund + b"\x00" + b"\x00" + b"\x01" + post_distribute
    assert ChannelHooks().encode_open_suffix() == bytes(4)


def test_fixed_descriptors_and_commitment() -> None:
    fixed = _hooks().encode_fixed()
    assert len(fixed) == 4 * HOOK_DESCRIPTOR_SIZE
    assert fixed[:32] == bytes(HOOK_PROGRAM)
    assert fixed[40:42] == bytes([2, 1]) and fixed[42] == 7 and not any(fixed[43:74])
    assert fixed[74:106] == bytes(LEDGER) and fixed[106] == 1
    assert fixed[HOOK_DESCRIPTOR_SIZE : 3 * HOOK_DESCRIPTOR_SIZE] == bytes(2 * HOOK_DESCRIPTOR_SIZE)
    assert _hooks().config_hash() == hashlib.sha256(fixed).digest()


def test_callback_authority_seeds() -> None:
    channel = Keypair().pubkey()
    config_hash = _hooks().config_hash()
    expected, _ = Pubkey.find_program_address(
        [b"channel_hook", bytes(channel), config_hash, bytes([3]), bytes(HOOK_PROGRAM)], PROGRAM_ID
    )
    assert find_callback_authority(channel, config_hash, 3, HOOK_PROGRAM, PROGRAM_ID) == expected
    with pytest.raises(ChannelDeploymentError, match="phase"):
        find_callback_authority(channel, config_hash, 4, HOOK_PROGRAM, PROGRAM_ID)


def _v2_account(hooks: ChannelHooks, *, guard: int = 0, config_hash: bytes | None = None) -> bytes:
    prefix = bytearray(256)
    prefix[0], prefix[1] = 1, 2
    commitment = hooks.config_hash() if config_hash is None else config_hash
    data = bytes(prefix) + bytes([guard]) + struct.pack("<Q", 9) + commitment + hooks.encode_fixed()
    assert len(data) == CHANNEL_V2_ACCOUNT_SIZE
    return data


def test_decode_v2_account_round_trips_and_checks_the_commitment() -> None:
    decoded = decode_channel_hooks(_v2_account(_hooks()), PROGRAM_ID)
    assert decoded.hooks == _hooks()
    assert decoded.operation_sequence == 9
    with pytest.raises(ChannelDeploymentError, match="guard"):
        decode_channel_hooks(_v2_account(_hooks(), guard=1), PROGRAM_ID)
    with pytest.raises(ChannelDeploymentError, match="hash mismatch"):
        decode_channel_hooks(_v2_account(_hooks(), config_hash=bytes(32)), PROGRAM_ID)
    with pytest.raises(ChannelDeploymentError, match="length"):
        decode_channel_hooks(_v2_account(_hooks())[:-1], PROGRAM_ID)


# ── deployment tuple ───────────────────────────────────────────────────────


def test_deployment_binds_program_version_hooks_and_network() -> None:
    v1 = resolve_channel_deployment(PROGRAM_ID, None, None, "mainnet")
    assert v1.version is ChannelVersion.V1 and v1.open_discriminator == 1
    v2 = resolve_channel_deployment(CANARY_PAYMENT_CHANNELS_PROGRAM_ID, 2, _hooks(), "devnet")
    assert v2.open_discriminator == OPEN_WITH_HOOKS_DISCRIMINATOR
    refusals: list[tuple[Any, Any, Any, str, str]] = [
        (PROGRAM_ID, None, _hooks(), "devnet", "requires the V2"),
        (PROGRAM_ID, 1, ChannelHooks(), "devnet", "requires the V2"),
        (PROGRAM_ID, 3, None, "devnet", "unsupported channel ABI version"),
        (PROGRAM_ID, 2, None, "mainnet", "only devnet and localnet"),
        (Keypair().pubkey(), 2, None, "devnet", "unknown channel program"),
        (HOOK_PROGRAM, 2, None, "devnet", "unknown channel program"),
        (PROGRAM_ID, 2, ChannelHooks(pre_fund=_descriptor(program_id=PROGRAM_ID)), "devnet", "self target"),
    ]
    for program, version, hooks, network, message in refusals:
        with pytest.raises(ChannelDeploymentError, match=message):
            resolve_channel_deployment(program, version, hooks, network)


# ── client and server ──────────────────────────────────────────────────────


def _config(**overrides: Any) -> SessionConfig:
    config = SessionConfig(
        operator=str(OPERATOR.pubkey()),
        recipient=RECIPIENT,
        amount=25,
        currency="USDC",
        decimals=6,
        network="devnet",
        minimum_deposit=100,
        suggested_deposit=1_000,
    )
    for key, value in overrides.items():
        setattr(config, key, value)
    return config


def _v2_config(hooks: ChannelHooks | None = None) -> SessionConfig:
    return _config(channel_version=2, channel_hooks=_hooks() if hooks is None else hooks)


def _server(config: SessionConfig, store: MemoryChannelStore | None = None) -> SessionServer:
    return SessionServer(config, store or MemoryChannelStore()).with_blockhash_cache(lambda: (BLOCKHASH, SLOT))


async def _open_for(request: SessionRequest) -> OpenPayload:
    opened = await create_payment_channel_session_opener(
        request,
        MemorySigner(PAYER),
        MemorySigner(SESSION_KEY),
        options=PaymentChannelSessionOpenOptions(open=PaymentChannelOpenOptions(salt=7)),
    )
    assert opened.action.open is not None
    return opened.action.open


def _open_instruction(payload: OpenPayload) -> tuple[bytes, int]:
    tx = VersionedTransaction.from_bytes(base64.b64decode(payload.transaction))
    (instruction,) = tx.message.instructions
    return bytes(instruction.data), len(instruction.accounts)


async def test_v2_server_advertises_and_accepts_the_hooked_open() -> None:
    server = _server(_v2_config())
    request = await server.build_challenge_request()
    details = request.to_dict()["methodDetails"]
    assert details["channelVersion"] == 2 and details["channelHooks"] == _wire_hooks()
    payload = await _open_for(request)
    data, account_count = _open_instruction(payload)
    assert data[0] == OPEN_WITH_HOOKS_DISCRIMINATOR
    assert data.endswith(_hooks().encode_open_suffix())
    # 14 V1 accounts, then the preFund bundle: target, authority, 2 extras.
    assert account_count == 18
    await session_testkit.verify_open_transaction_pre_broadcast(server, payload, BLOCKHASH)


async def test_v2_with_every_slot_disabled_is_still_the_hooked_family() -> None:
    server = _server(_v2_config(ChannelHooks()))
    payload = await _open_for(await server.build_challenge_request())
    data, account_count = _open_instruction(payload)
    assert data[0] == OPEN_WITH_HOOKS_DISCRIMINATOR and data.endswith(bytes(4)) and account_count == 14
    await session_testkit.verify_open_transaction_pre_broadcast(server, payload, BLOCKHASH)


async def test_servers_refuse_an_open_of_the_other_profile() -> None:
    v1_server, v2_server = _server(_config()), _server(_v2_config())
    v1_open = await _open_for(await v1_server.build_challenge_request())
    v2_open = await _open_for(await v2_server.build_challenge_request())
    for server, payload in ((v2_server, v1_open), (v1_server, v2_open)):
        with pytest.raises(PaymentError, match="exactly one open instruction"):
            await session_testkit.verify_open_transaction_pre_broadcast(server, payload, BLOCKHASH)


async def test_v2_server_refuses_an_open_committing_other_hooks() -> None:
    other = ChannelHooks(pre_fund=_descriptor(static_data=b"\x08"), post_distribute=_hooks().post_distribute)
    payload = await _open_for(await _server(_v2_config(other)).build_challenge_request())
    with pytest.raises(PaymentError, match="does not exactly match"):
        await session_testkit.verify_open_transaction_pre_broadcast(_server(_v2_config()), payload, BLOCKHASH)


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        ({"channel_version": None}, "requires the V2"),
        ({"network": "mainnet"}, "only devnet and localnet"),
        (
            {"channel_program": CANARY_PAYMENT_CHANNELS_PROGRAM_ID, "channel_version": None, "channel_hooks": None},
            "unknown channel program",
        ),
    ],
)
async def test_client_refuses_an_unsupported_channel_profile(edit: dict[str, Any], message: str) -> None:
    request = await _server(_v2_config()).build_challenge_request()
    request.method_details = replace(request.method_details, **edit)
    with pytest.raises(ValueError, match=message):
        await _open_for(request)


def test_server_refuses_an_unsupported_channel_profile_at_construction() -> None:
    with pytest.raises(ChannelDeploymentError, match="requires the V2"):
        SessionServer(_config(channel_hooks=_hooks()), MemoryChannelStore())
    with pytest.raises(ChannelDeploymentError, match="unsupported channel ABI version"):
        SessionServer(_config(channel_version=3), MemoryChannelStore())


async def test_v2_top_up_must_carry_the_funding_bundle() -> None:
    channel = Keypair.from_seed(bytes([48] * 32)).pubkey()
    state = ChannelState(
        channel_id=str(channel),
        authorized_signer=str(SESSION_KEY.pubkey()),
        deposit=1_000,
        payer=str(PAYER.pubkey()),
        rent_payer=str(PAYER.pubkey()),
        opening_challenge_id="c",
    )
    store = MemoryChannelStore()
    await store.update_channel(state.channel_id, lambda _: state)
    config = _v2_config()
    server = _server(config, store)
    v1 = build_top_up_instruction(
        TopUpParams(
            payer=PAYER.pubkey(), channel=channel, mint=Pubkey.from_string(resolve_mint("USDC", "devnet")), amount=250
        )
    )
    hooked = config.channel_deployment().top_up_instruction(v1, channel)
    assert bytes(hooked.data)[0] == TOP_UP_WITH_HOOKS_DISCRIMINATOR and len(hooked.accounts) == len(v1.accounts) + 4

    async def payload(instruction: Any) -> TopUpPayload:
        wire = await build_partially_signed_v0_transaction(
            [instruction], PAYER.pubkey(), Hash.from_string(BLOCKHASH), MemorySigner(PAYER)
        )
        return TopUpPayload(state.channel_id, "250", base64.b64encode(wire).decode())

    await session_testkit.verify_topup_pre_broadcast(server, await payload(hooked))
    with pytest.raises(PaymentError, match="unexpected instruction"):
        await session_testkit.verify_topup_pre_broadcast(server, await payload(v1))


def test_confirmed_v2_account_must_commit_the_configured_hooks() -> None:
    from solana_pay_kit.protocols.mpp.server.session_onchain import _decode_profile_channel

    deployment = _v2_config().channel_deployment()
    channel = _decode_profile_channel(_v2_account(_hooks()), deployment)
    assert channel.deposit == 0
    with pytest.raises(PaymentError, match="hooks do not match"):
        _decode_profile_channel(_v2_account(ChannelHooks()), deployment)
    with pytest.raises(PaymentError, match="invalid channel account data"):
        _decode_profile_channel(_v2_account(_hooks(), guard=1), deployment)
