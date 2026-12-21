"""V2 payment-channel profile: lifecycle hooks (payment-channels#102).

A hooked channel commits four immutable callback descriptors at ``open``
(``preFund``, ``postFund``, ``preDistribute``, ``postDistribute``). The hooked
instruction family has its own discriminators — ``openWithHooks`` (10),
``topUpWithHooks`` (11), ``distributeWithHooks`` (12),
``withdrawPayerWithHooks`` (13) — and each hooked instruction appends, after
its V1 accounts, one bundle per enabled slot of its active pair: the target
program, the callback authority PDA and the committed extra accounts.
``openWithHooks`` also appends the compact four-slot configuration after the
V1 payload.

Mirrors ``rust/crates/kit/src/core/payment_channel/v2.rs`` and the TypeScript
port in ``packages/mpp/src/shared/channel-hooks.ts``. The hook programs are
never executed here; this module only encodes what the channel program
commits and verifies.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Literal

from solders.instruction import AccountMeta, Instruction  # type: ignore[import-untyped]
from solders.pubkey import Pubkey  # type: ignore[import-untyped]

from solana_pay_kit._paycore.paymentchannels import (
    PAYMENT_CHANNELS_PROGRAM_ID,
    PROGRAM_ID,
    Distribution,
    OpenChannelParams,
    TopUpParams,
    _program_key,
    _solders_instruction,
    build_distribute_instruction,
    build_open_instruction,
    build_top_up_instruction,
    decode_channel_account,
    find_associated_token_address,
    find_channel_pda,
)
from solana_pay_kit._paycore.solana import NETWORK_DEVNET, NETWORK_LOCALNET, NETWORK_MAINNET, validate_network
from solana_pay_kit.protocols.programs.paymentchannels.accounts.channel import Channel
from solana_pay_kit.protocols.programs.paymentchannels.instructions.withdraw_payer import withdraw_payer

#: A V1 channel account (the frozen prefix of a V2 account).
CHANNEL_V1_ACCOUNT_SIZE = 256
#: A hooked (V2) channel account: the V1 prefix plus guard, sequence,
#: commitment and four descriptors.
CHANNEL_V2_ACCOUNT_SIZE = 1121
HOOK_DESCRIPTOR_SIZE = 206
HOOK_FIXED_CONFIG_SIZE = 4 * HOOK_DESCRIPTOR_SIZE
MAX_HOOK_ACCOUNTS = 4
MAX_HOOK_STATIC_DATA = 32
HOOK_ENTRYPOINT_LENGTH = 8

OPEN_WITH_HOOKS_DISCRIMINATOR = 10
TOP_UP_WITH_HOOKS_DISCRIMINATOR = 11
DISTRIBUTE_WITH_HOOKS_DISCRIMINATOR = 12
WITHDRAW_PAYER_WITH_HOOKS_DISCRIMINATOR = 13

#: Seed of the callback authority PDA, the only signer forwarded to a callback.
CALLBACK_AUTHORITY_SEED = b"channel_hook"

#: The canary deployment (``Solex.toml`` channel ``canary``). Both known
#: programs run the dual-version runtime: V1 and hooked V2 accounts load at
#: the same address, so the ABI version is explicit configuration, never
#: inferred from the program id.
CANARY_PAYMENT_CHANNELS_PROGRAM = "CHNLxBtXw7VPqd5GMcbtVoEbn4ehyaSoiHj56Ao5sWkJ"
CANARY_PROGRAM_ID = Pubkey.from_string(CANARY_PAYMENT_CHANNELS_PROGRAM)

ZERO_ADDRESS = Pubkey.from_string("11111111111111111111111111111111")

ChannelVersion = Literal[1, 2]
HookPhase = Literal[0, 1, 2, 3]
HOOK_SLOTS = ("pre_fund", "post_fund", "pre_distribute", "post_distribute")
_HOOK_SLOT_WIRE = {
    "pre_fund": "preFund",
    "post_fund": "postFund",
    "pre_distribute": "preDistribute",
    "post_distribute": "postDistribute",
}
_HOOK_SLOT_FROM_WIRE = {wire: slot for slot, wire in _HOOK_SLOT_WIRE.items()}
_HOOK_DESCRIPTOR_FIELDS = frozenset({"programId", "entrypoint", "accounts", "staticData"})
_HOOK_ACCOUNT_FIELDS = frozenset({"address", "writable"})


def _invalid(message: str) -> ValueError:
    return ValueError(f"payment-channel ABI: {message}")


def _parse_address(value: str, what: str) -> Pubkey:
    try:
        return Pubkey.from_string(value)
    except (ValueError, TypeError) as exc:
        raise _invalid(f"{what} is not a base58 address") from exc


def _hook_bytes(values: object, label: str, *, exact: int | None = None, maximum: int | None = None) -> list[int]:
    if not isinstance(values, list):
        raise ValueError(f"{label} must be a byte array")
    out: list[int] = []
    for item in values:
        if isinstance(item, bool) or not isinstance(item, int) or item < 0 or item > 255:
            raise ValueError(f"{label} bytes must be 0 through 255")
        out.append(item)
    if exact is not None and len(out) != exact:
        if label.endswith("entrypoint"):
            raise ValueError("hook descriptor entrypoint must be exactly 8 bytes")
        raise ValueError(f"{label} must be exactly {exact} bytes")
    if maximum is not None and len(out) > maximum:
        raise ValueError(f"{label} exceeds {maximum} bytes")
    return out


@dataclass(frozen=True)
class HookAccount:
    """An extra account a callback receives; never a signer."""

    address: str
    writable: bool

    def to_dict(self) -> dict[str, Any]:
        return {"address": self.address, "writable": self.writable}

    @classmethod
    def from_dict(cls, data: object) -> HookAccount:
        if not isinstance(data, dict):
            raise ValueError("hook descriptor account must be an object")
        extra = set(data) - _HOOK_ACCOUNT_FIELDS
        if extra:
            raise ValueError("hook descriptor accounts carry address and writable only")
        address = data.get("address")
        writable = data.get("writable")
        if not isinstance(address, str):
            raise ValueError("hook descriptor account address must be a string")
        if not isinstance(writable, bool):
            raise ValueError("hook descriptor account writable must be a boolean")
        return cls(address=address, writable=writable)


@dataclass(frozen=True)
class HookDescriptor:
    """One committed callback: target program, 8-byte entrypoint, extras and static context."""

    program_id: str
    entrypoint: tuple[int, ...]
    accounts: tuple[HookAccount, ...] = ()
    static_data: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "programId": self.program_id,
            "entrypoint": list(self.entrypoint),
            "accounts": [account.to_dict() for account in self.accounts],
            "staticData": list(self.static_data),
        }

    @classmethod
    def from_dict(cls, data: object) -> HookDescriptor:
        if not isinstance(data, dict):
            raise ValueError("hook descriptor must be an object")
        extra = set(data) - _HOOK_DESCRIPTOR_FIELDS
        if extra:
            raise ValueError(f"unknown hook descriptor field {sorted(extra)[0]!r}")
        program_id = data.get("programId")
        if not isinstance(program_id, str):
            raise ValueError("hook descriptor programId must be a string")
        if "entrypoint" not in data:
            raise ValueError("hook descriptor entrypoint must be exactly 8 bytes")
        entrypoint = tuple(
            _hook_bytes(data.get("entrypoint"), "hook descriptor entrypoint", exact=HOOK_ENTRYPOINT_LENGTH)
        )
        raw_accounts = data.get("accounts", [])
        if raw_accounts is None:
            raw_accounts = []
        if not isinstance(raw_accounts, list):
            raise ValueError("hook descriptor accounts must be an array")
        if len(raw_accounts) > MAX_HOOK_ACCOUNTS:
            raise ValueError("hook exceeds account or static-data bounds")
        accounts = tuple(HookAccount.from_dict(account) for account in raw_accounts)
        static_data = tuple(
            _hook_bytes(data.get("staticData", []), "hook descriptor staticData", maximum=MAX_HOOK_STATIC_DATA)
        )
        return cls(program_id=program_id, entrypoint=entrypoint, accounts=accounts, static_data=static_data)


@dataclass(frozen=True)
class ChannelHooks:
    """The four optional slots, committed at open and immutable afterwards."""

    pre_fund: HookDescriptor | None = None
    post_fund: HookDescriptor | None = None
    pre_distribute: HookDescriptor | None = None
    post_distribute: HookDescriptor | None = None

    def slots(self) -> tuple[HookDescriptor | None, ...]:
        return (self.pre_fund, self.post_fund, self.pre_distribute, self.post_distribute)

    def is_empty(self) -> bool:
        return all(slot is None for slot in self.slots())

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {}
        for slot, wire in _HOOK_SLOT_WIRE.items():
            descriptor = getattr(self, slot)
            if descriptor is not None:
                data[wire] = descriptor.to_dict()
        return data

    @classmethod
    def from_dict(cls, data: object) -> ChannelHooks:
        if not isinstance(data, dict):
            raise ValueError("channelHooks must be an object")
        extra = set(data) - set(_HOOK_SLOT_FROM_WIRE)
        if extra:
            raise ValueError(f"unknown channelHooks field {sorted(extra)[0]!r}")
        kwargs: dict[str, HookDescriptor | None] = {}
        for wire, slot in _HOOK_SLOT_FROM_WIRE.items():
            value = data.get(wire)
            kwargs[slot] = None if value is None else HookDescriptor.from_dict(value)
        return cls(**kwargs)

    def validate(self) -> None:
        for hook in self.slots():
            if hook is None:
                continue
            program = _parse_address(hook.program_id, "hook target program")
            if program == ZERO_ADDRESS:
                raise _invalid("enabled hook has zero or self target program")
            if len(hook.entrypoint) != HOOK_ENTRYPOINT_LENGTH:
                raise _invalid(f"hook entrypoint must be {HOOK_ENTRYPOINT_LENGTH} bytes")
            if len(hook.accounts) > MAX_HOOK_ACCOUNTS or len(hook.static_data) > MAX_HOOK_STATIC_DATA:
                raise _invalid("hook exceeds account or static-data bounds")
            for byte in (*hook.entrypoint, *hook.static_data):
                if isinstance(byte, bool) or not isinstance(byte, int) or byte < 0 or byte > 255:
                    raise _invalid("hook bytes must be 0 through 255")
            seen: set[Pubkey] = set()
            for account in hook.accounts:
                address = _parse_address(account.address, "hook account")
                if address in seen or address == program:
                    raise _invalid("duplicate or target-aliasing hook account")
                seen.add(address)

    def validate_for_program(self, program_id: Pubkey) -> None:
        self.validate()
        for hook in self.slots():
            if hook is not None and _parse_address(hook.program_id, "hook target program") == program_id:
                raise _invalid("enabled hook has zero or self target program")

    def encode_open_suffix(self) -> bytes:
        """Compact ``open`` suffix: enabled byte followed by only used data/accounts."""
        self.validate()
        out = bytearray()
        for hook in self.slots():
            if hook is None:
                out.append(0)
                continue
            out.append(1)
            out.extend(bytes(_parse_address(hook.program_id, "hook target program")))
            out.extend(hook.entrypoint)
            out.append(len(hook.accounts))
            out.append(len(hook.static_data))
            out.extend(hook.static_data)
            for account in hook.accounts:
                out.extend(bytes(_parse_address(account.address, "hook account")))
                out.append(1 if account.writable else 0)
        return bytes(out)

    def encode_fixed(self) -> bytes:
        """Canonical fixed account representation; unused bytes are always zero."""
        self.validate()
        out = bytearray(HOOK_FIXED_CONFIG_SIZE)
        for index, hook in enumerate(self.slots()):
            if hook is None:
                continue
            base = index * HOOK_DESCRIPTOR_SIZE
            out[base : base + 32] = bytes(_parse_address(hook.program_id, "hook target program"))
            out[base + 32 : base + 40] = bytes(hook.entrypoint)
            out[base + 40] = len(hook.accounts)
            out[base + 41] = len(hook.static_data)
            out[base + 42 : base + 42 + len(hook.static_data)] = bytes(hook.static_data)
            for slot, account in enumerate(hook.accounts):
                offset = base + 74 + slot * 33
                out[offset : offset + 32] = bytes(_parse_address(account.address, "hook account"))
                out[offset + 32] = 1 if account.writable else 0
        return bytes(out)

    def config_hash(self) -> bytes:
        return hashlib.sha256(self.encode_fixed()).digest()


def has_enabled_hooks(hooks: ChannelHooks | None) -> bool:
    return hooks is not None and not hooks.is_empty()


def same_channel_hooks(left: ChannelHooks | None, right: ChannelHooks | None) -> bool:
    return (left or ChannelHooks()).encode_fixed() == (right or ChannelHooks()).encode_fixed()


@dataclass(frozen=True)
class ChannelDeployment:
    """A known program bound to an explicit ABI version and hook policy."""

    program_id: Pubkey
    version: ChannelVersion
    channel_hooks: ChannelHooks | None = None


def resolve_deployment(program_id: Pubkey, version: int | None) -> ChannelDeployment:
    """Bind a known program to an explicit ABI version. An absent version is
    V1; version 2 selects the hooked instruction family on the same program."""
    if program_id != PROGRAM_ID and program_id != CANARY_PROGRAM_ID:
        raise _invalid("unknown channel program")
    resolved = 1 if version is None else version
    if resolved not in (1, 2):
        raise _invalid("unsupported channel ABI version")
    return ChannelDeployment(program_id=program_id, version=resolved)  # type: ignore[arg-type]


def resolve_channel_deployment(
    *,
    channel_program: str | Pubkey | None = None,
    channel_version: int | None = None,
    channel_hooks: ChannelHooks | None = None,
    network: str | None = None,
) -> ChannelDeployment:
    """Bind a channel program, ABI version, hook policy and network as one
    configured tuple (mpp-specs-v2 Versioned Channel Profiles). An absent
    version is V1; version 2 selects the hooked instruction family and is
    supported on devnet and localnet only; hooks require version 2."""
    if channel_program is None:
        program_id = PROGRAM_ID
    elif isinstance(channel_program, Pubkey):
        program_id = channel_program
    else:
        try:
            program_id = Pubkey.from_string(channel_program)
        except (ValueError, TypeError) as exc:
            raise _invalid(f"unknown channel program {channel_program}") from exc
    if program_id != PROGRAM_ID and program_id != CANARY_PROGRAM_ID:
        raise ValueError(f"unknown channel program {channel_program or program_id}")
    deployment = resolve_deployment(program_id, channel_version)
    if deployment.version == 1 and channel_hooks is not None:
        raise ValueError("channelHooks requires the V2 channel deployment (channelVersion 2)")
    if deployment.version == 2:
        if network is not None:
            validate_network(network)
            canonical = NETWORK_MAINNET if network == "mainnet-beta" else network
            if canonical not in (NETWORK_DEVNET, NETWORK_LOCALNET):
                raise ValueError("V2 channel deployment supports only devnet and localnet")
        if channel_hooks is not None:
            channel_hooks.validate_for_program(program_id)
    return ChannelDeployment(program_id=program_id, version=deployment.version, channel_hooks=channel_hooks)


def find_callback_authority(
    channel: Pubkey,
    config_hash: bytes,
    phase: int,
    target: Pubkey,
    program_id: Pubkey,
) -> tuple[Pubkey, int]:
    """Capability PDA: the program signs only this dedicated callback authority."""
    resolve_deployment(program_id, 2)
    if phase > 3 or phase < 0:
        raise _invalid("invalid callback phase")
    return Pubkey.find_program_address(
        [CALLBACK_AUTHORITY_SEED, bytes(channel), config_hash, bytes([phase]), bytes(target)],
        program_id,
    )


def _append_hooks(
    instruction: Instruction,
    channel: Pubkey,
    hooks: ChannelHooks,
    phases: range,
) -> Instruction:
    program = instruction.program_id
    resolve_deployment(program, 2)
    hooks.validate_for_program(program)
    digest = hooks.config_hash()
    accounts = list(instruction.accounts)
    slots = hooks.slots()
    for phase in phases:
        hook = slots[phase]
        if hook is None:
            continue
        target = _parse_address(hook.program_id, "hook target program")
        authority, _ = find_callback_authority(channel, digest, phase, target, program)
        accounts.append(AccountMeta(target, False, False))
        accounts.append(AccountMeta(authority, False, False))
        for account in hook.accounts:
            address = _parse_address(account.address, "hook account")
            if address in (channel, authority):
                raise _invalid("hook extra aliases channel or callback authority")
            accounts.append(AccountMeta(address, False, account.writable))
    return Instruction(program, instruction.data, accounts)


def _with_discriminator(instruction: Instruction, discriminator: int, suffix: bytes = b"") -> Instruction:
    data = bytearray(instruction.data)
    if not data:
        raise _invalid("channel instruction data is empty")
    data[0] = discriminator
    data.extend(suffix)
    return Instruction(instruction.program_id, bytes(data), list(instruction.accounts))


def build_open_instruction_with_hooks(params: OpenChannelParams, hooks: ChannelHooks) -> Instruction:
    instruction = build_open_instruction(params)
    hooked = _with_discriminator(instruction, OPEN_WITH_HOOKS_DISCRIMINATOR, hooks.encode_open_suffix())
    channel, _ = find_channel_pda(
        params.payer,
        params.payee,
        params.mint,
        params.authorized_signer,
        params.salt,
        params.open_slot,
        params.program_id,
    )
    return _append_hooks(hooked, channel, hooks, range(0, 2))


def build_top_up_instruction_with_hooks(params: TopUpParams, hooks: ChannelHooks) -> Instruction:
    instruction = build_top_up_instruction(params)
    hooked = _with_discriminator(instruction, TOP_UP_WITH_HOOKS_DISCRIMINATOR)
    return _append_hooks(hooked, params.channel, hooks, range(0, 2))


def build_distribute_instruction_with_hooks(
    *,
    channel: Pubkey,
    payer: Pubkey,
    payee: Pubkey,
    mint: Pubkey,
    recipients: list[Distribution],
    token_program: Pubkey,
    program_id: Pubkey,
    hooks: ChannelHooks,
    treasury: Pubkey | None = None,
    rent_payer: Pubkey | None = None,
) -> Instruction:
    instruction = build_distribute_instruction(
        channel=channel,
        payer=payer,
        payee=payee,
        mint=mint,
        recipients=recipients,
        token_program=token_program,
        program_id=program_id,
        treasury=treasury,
        rent_payer=rent_payer,
    )
    hooked = _with_discriminator(instruction, DISTRIBUTE_WITH_HOOKS_DISCRIMINATOR)
    return _append_hooks(hooked, channel, hooks, range(2, 4))


def build_withdraw_payer_instruction_with_hooks(
    *,
    payer: Pubkey,
    channel: Pubkey,
    mint: Pubkey,
    token_program: Pubkey,
    program_id: Pubkey,
    hooks: ChannelHooks,
) -> Instruction:
    channel_token, _ = find_associated_token_address(channel, mint, token_program)
    payer_token, _ = find_associated_token_address(payer, mint, token_program)
    generated = withdraw_payer(
        payer=_program_key(payer),
        channel=_program_key(channel),
        channel_token_account=_program_key(channel_token),
        payer_token_account=_program_key(payer_token),
        mint=_program_key(mint),
        token_program=_program_key(token_program),
    )
    instruction = _solders_instruction(generated, program_id)
    hooked = _with_discriminator(instruction, WITHDRAW_PAYER_WITH_HOOKS_DISCRIMINATOR)
    return _append_hooks(hooked, channel, hooks, range(2, 4))


@dataclass(frozen=True)
class DecodedChannelHooks:
    """The hook extension of a decoded V2 channel account."""

    hooks: ChannelHooks
    config_hash: bytes
    operation_sequence: int
    guard: int = 0


@dataclass(frozen=True)
class ChannelStateV2:
    channel: Channel
    hooks: ChannelHooks
    guard: int
    operation_sequence: int
    config_hash: bytes


def decode_channel_hooks(data: bytes, program_id: Pubkey = PROGRAM_ID) -> DecodedChannelHooks:
    """Decode the hook extension of a 1121-byte V2 channel account."""
    state = decode_channel_v2(data, program_id)
    return DecodedChannelHooks(
        hooks=state.hooks,
        config_hash=state.config_hash,
        operation_sequence=state.operation_sequence,
        guard=state.guard,
    )


def decode_channel_v2(data: bytes, program_id: Pubkey = PROGRAM_ID) -> ChannelStateV2:
    if len(data) != CHANNEL_V2_ACCOUNT_SIZE:
        raise _invalid("invalid V2 channel length")
    if data[0] != 1 or data[1] != 2 or data[3] > 3:
        raise _invalid("invalid channel length, version, or status")
    channel = decode_channel_account(data[:CHANNEL_V1_ACCOUNT_SIZE])
    if data[256] != 0:
        raise _invalid("channel callback guard is active")
    slots: list[HookDescriptor | None] = []
    for index in range(4):
        raw = data[297 + index * HOOK_DESCRIPTOR_SIZE : 297 + (index + 1) * HOOK_DESCRIPTOR_SIZE]
        if raw[:32] == bytes(32):
            if any(byte != 0 for byte in raw):
                raise _invalid("disabled hook has nonzero payload")
            slots.append(None)
            continue
        count = raw[40]
        length = raw[41]
        if count > MAX_HOOK_ACCOUNTS or length > MAX_HOOK_STATIC_DATA:
            raise _invalid("invalid hook bounds")
        if any(byte != 0 for byte in raw[42 + length : 74]) or any(byte != 0 for byte in raw[74 + count * 33 :]):
            raise _invalid("noncanonical hook padding")
        accounts: list[HookAccount] = []
        for slot in range(count):
            offset = 74 + slot * 33
            writable = raw[offset + 32]
            if writable > 1:
                raise _invalid("invalid hook writable flag")
            accounts.append(
                HookAccount(address=str(Pubkey.from_bytes(raw[offset : offset + 32])), writable=writable == 1)
            )
        slots.append(
            HookDescriptor(
                program_id=str(Pubkey.from_bytes(raw[:32])),
                entrypoint=tuple(raw[32:40]),
                accounts=tuple(accounts),
                static_data=tuple(raw[42 : 42 + length]),
            )
        )
    hooks = ChannelHooks(
        pre_fund=slots[0],
        post_fund=slots[1],
        pre_distribute=slots[2],
        post_distribute=slots[3],
    )
    hooks.validate_for_program(program_id)
    digest = hooks.config_hash()
    stored = bytes(data[265:297])
    if digest != stored:
        raise _invalid("hook configuration hash mismatch")
    sequence = int.from_bytes(data[257:265], "little")
    return ChannelStateV2(
        channel=channel,
        hooks=hooks,
        guard=0,
        operation_sequence=sequence,
        config_hash=stored,
    )


def decode_channel_for_deployment(data: bytes, deployment: ChannelDeployment, owner: Pubkey) -> ChannelStateV2:
    if owner != deployment.program_id:
        raise _invalid("channel account owner mismatch")
    resolve_deployment(deployment.program_id, deployment.version)
    if deployment.version == 2:
        return decode_channel_v2(data, deployment.program_id)
    if len(data) != CHANNEL_V1_ACCOUNT_SIZE:
        raise _invalid("invalid channel length, version, or status")
    channel = decode_channel_account(data)
    if channel.version != 1:
        raise _invalid("invalid channel length, version, or status")
    return ChannelStateV2(
        channel=channel,
        hooks=ChannelHooks(),
        guard=0,
        operation_sequence=0,
        config_hash=bytes(32),
    )


__all__ = [
    "CALLBACK_AUTHORITY_SEED",
    "CANARY_PAYMENT_CHANNELS_PROGRAM",
    "CANARY_PROGRAM_ID",
    "CHANNEL_V1_ACCOUNT_SIZE",
    "CHANNEL_V2_ACCOUNT_SIZE",
    "DISTRIBUTE_WITH_HOOKS_DISCRIMINATOR",
    "HOOK_DESCRIPTOR_SIZE",
    "HOOK_ENTRYPOINT_LENGTH",
    "HOOK_FIXED_CONFIG_SIZE",
    "HOOK_SLOTS",
    "MAX_HOOK_ACCOUNTS",
    "MAX_HOOK_STATIC_DATA",
    "OPEN_WITH_HOOKS_DISCRIMINATOR",
    "PAYMENT_CHANNELS_PROGRAM_ID",
    "TOP_UP_WITH_HOOKS_DISCRIMINATOR",
    "WITHDRAW_PAYER_WITH_HOOKS_DISCRIMINATOR",
    "ChannelDeployment",
    "ChannelHooks",
    "ChannelStateV2",
    "ChannelVersion",
    "DecodedChannelHooks",
    "HookAccount",
    "HookDescriptor",
    "build_distribute_instruction_with_hooks",
    "build_open_instruction_with_hooks",
    "build_top_up_instruction_with_hooks",
    "build_withdraw_payer_instruction_with_hooks",
    "decode_channel_for_deployment",
    "decode_channel_hooks",
    "decode_channel_v2",
    "find_callback_authority",
    "has_enabled_hooks",
    "resolve_channel_deployment",
    "resolve_deployment",
    "same_channel_hooks",
]
