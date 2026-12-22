"""V2 payment-channel profile: lifecycle hooks (payment-channels#102).

A hooked channel commits four immutable callback descriptors at ``open``
(``preFund``, ``postFund``, ``preDistribute``, ``postDistribute``). The hooked
instruction family has its own discriminators: ``openWithHooks`` (10),
``topUpWithHooks`` (11), ``distributeWithHooks`` (12) and
``withdrawPayerWithHooks`` (13). Each hooked instruction appends, after its V1
accounts, one bundle per enabled slot of its active pair: the target program,
the callback authority PDA and the committed extra accounts.
``openWithHooks`` also appends the compact four-slot configuration after the
V1 payload.

The ABI version is explicit configuration (mpp-specs-v2 Versioned Channel
Profiles): an absent ``channelVersion`` is V1, ``2`` selects the hooked family
on the same program, and a program address alone never selects an ABI.

Mirrors ``rust/crates/kit/src/core/payment_channel/v2.rs`` and
``typescript/packages/mpp/src/shared/channel-hooks.ts``. The hook programs are
never executed here; this module only encodes what the channel program
commits and verifies.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from solders.instruction import AccountMeta, Instruction  # type: ignore[import-untyped]
from solders.pubkey import Pubkey  # type: ignore[import-untyped]

from solana_pay_kit._paycore.paymentchannels import PROGRAM_ID
from solana_pay_kit._paycore.solana import _canonical_network, validate_network

__all__ = [
    "CANARY_PAYMENT_CHANNELS_PROGRAM_ID",
    "CHANNEL_V1_ACCOUNT_SIZE",
    "CHANNEL_V2_ACCOUNT_SIZE",
    "DISTRIBUTE_WITH_HOOKS_DISCRIMINATOR",
    "HOOK_DESCRIPTOR_SIZE",
    "HOOK_ENTRYPOINT_LENGTH",
    "MAX_HOOK_ACCOUNTS",
    "MAX_HOOK_STATIC_DATA",
    "OPEN_WITH_HOOKS_DISCRIMINATOR",
    "TOP_UP_WITH_HOOKS_DISCRIMINATOR",
    "WITHDRAW_PAYER_WITH_HOOKS_DISCRIMINATOR",
    "ChannelDeployment",
    "ChannelDeploymentError",
    "ChannelHooks",
    "ChannelVersion",
    "DecodedChannelHooks",
    "HookAccount",
    "HookDescriptor",
    "HookPair",
    "decode_channel_hooks",
    "find_callback_authority",
    "parse_channel_version",
    "resolve_channel_deployment",
    "with_lifecycle_hooks",
]

#: The canary deployment (``Solex.toml`` channel ``canary``), the
#: experimental V2 devnet program. Both known programs run the dual-version
#: runtime: V1 and hooked V2 accounts load at the same address.
CANARY_PAYMENT_CHANNELS_PROGRAM_ID = "CHNLxBtXw7VPqd5GMcbtVoEbn4ehyaSoiHj56Ao5sWkJ"
_CANARY_PROGRAM = Pubkey.from_string(CANARY_PAYMENT_CHANNELS_PROGRAM_ID)

OPEN_WITH_HOOKS_DISCRIMINATOR = 10
TOP_UP_WITH_HOOKS_DISCRIMINATOR = 11
DISTRIBUTE_WITH_HOOKS_DISCRIMINATOR = 12
WITHDRAW_PAYER_WITH_HOOKS_DISCRIMINATOR = 13

#: A V1 channel account (the frozen prefix of a V2 account).
CHANNEL_V1_ACCOUNT_SIZE = 256
#: A V2 channel account: the V1 prefix, guard, sequence, commitment and four descriptors.
CHANNEL_V2_ACCOUNT_SIZE = 1121
HOOK_DESCRIPTOR_SIZE = 206
HOOK_ENTRYPOINT_LENGTH = 8
MAX_HOOK_ACCOUNTS = 4
MAX_HOOK_STATIC_DATA = 32
_HOOK_SLOT_COUNT = 4
_FIXED_CONFIG_SIZE = _HOOK_SLOT_COUNT * HOOK_DESCRIPTOR_SIZE
_DESCRIPTORS_OFFSET = 297
_HOOK_ACCOUNT_ENTRY_SIZE = 33
_HOOK_ACCOUNTS_OFFSET = 74
_CALLBACK_AUTHORITY_SEED = b"channel_hook"
_ZERO_KEY = Pubkey.default()

#: Wire names of the four slots, in phase order (the ABI's slot order).
_SLOT_NAMES = ("preFund", "postFund", "preDistribute", "postDistribute")
_DESCRIPTOR_KEYS = frozenset({"programId", "entrypoint", "accounts", "staticData"})
_ACCOUNT_KEYS = frozenset({"address", "writable"})

assert _DESCRIPTORS_OFFSET + _FIXED_CONFIG_SIZE == CHANNEL_V2_ACCOUNT_SIZE
assert _HOOK_ACCOUNTS_OFFSET + MAX_HOOK_ACCOUNTS * _HOOK_ACCOUNT_ENTRY_SIZE == HOOK_DESCRIPTOR_SIZE


class ChannelDeploymentError(ValueError):
    """A hook configuration or channel deployment the V2 ABI refuses."""

    def __init__(self, message: str) -> None:
        super().__init__(f"payment-channel ABI: {message}")


class ChannelVersion(IntEnum):
    """Channel ABI profile: the audited V1 surface or the hooked V2 family."""

    V1 = 1
    V2 = 2


class HookPair(IntEnum):
    """The active hook pair of an instruction, as its first phase:
    ``open``/``topUp`` run the funding pair (phases 0 and 1),
    ``distribute``/``withdrawPayer`` the distribution pair (phases 2 and 3)."""

    FUNDING = 0
    DISTRIBUTION = 2


def parse_channel_version(raw: object) -> ChannelVersion:
    """``methodDetails.channelVersion`` as a supported profile: absent is V1,
    a JSON integer 1 or 2 selects that profile, anything else is refused
    (never downgraded to V1)."""
    if raw is None:
        return ChannelVersion.V1
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ChannelDeploymentError("channelVersion must be a JSON integer")
    if raw not in (ChannelVersion.V1, ChannelVersion.V2):
        raise ChannelDeploymentError(f"unsupported channel ABI version {raw}")
    return ChannelVersion(raw)


def _parse_key(raw: object, what: str) -> Pubkey:
    if not isinstance(raw, str):
        raise ChannelDeploymentError(f"{what} must be a base58 address string")
    try:
        return Pubkey.from_string(raw)
    except ValueError as exc:
        raise ChannelDeploymentError(f"{what} is not a base58 address") from exc


def _parse_bytes(raw: object, what: str, max_length: int) -> bytes:
    if not isinstance(raw, list):
        raise ChannelDeploymentError(f"{what} must be a byte array")
    if len(raw) > max_length:
        raise ChannelDeploymentError(f"{what} exceeds {max_length} bytes")
    for byte in raw:
        if isinstance(byte, bool) or not isinstance(byte, int) or not 0 <= byte <= 255:
            raise ChannelDeploymentError(f"{what} bytes must be integers 0 through 255")
    return bytes(raw)


@dataclass(frozen=True)
class HookAccount:
    """An extra account a callback receives; never a signer."""

    address: Pubkey
    writable: bool

    @classmethod
    def from_dict(cls, data: object) -> HookAccount:
        if not isinstance(data, dict):
            raise ChannelDeploymentError("hook descriptor account must be an object")
        if set(data) != _ACCOUNT_KEYS:
            raise ChannelDeploymentError("hook descriptor accounts carry address and writable only")
        writable = data["writable"]
        if not isinstance(writable, bool):
            raise ChannelDeploymentError("hook account writable must be a boolean")
        return cls(address=_parse_key(data["address"], "hook account"), writable=writable)

    def to_dict(self) -> dict[str, Any]:
        return {"address": str(self.address), "writable": self.writable}


@dataclass(frozen=True)
class HookDescriptor:
    """One committed callback: target program, 8-byte entrypoint, at most four
    extra accounts and at most 32 bytes of static context. Construction
    enforces the program-independent rules; the self-target rule needs the
    channel program and is checked by :meth:`ChannelHooks.validate_for_program`."""

    program_id: Pubkey
    entrypoint: bytes
    accounts: tuple[HookAccount, ...] = ()
    static_data: bytes = b""

    def __post_init__(self) -> None:
        if self.program_id == _ZERO_KEY:
            raise ChannelDeploymentError("enabled hook has zero or self target program")
        if len(self.entrypoint) != HOOK_ENTRYPOINT_LENGTH:
            raise ChannelDeploymentError("hook descriptor entrypoint must be exactly 8 bytes")
        if len(self.accounts) > MAX_HOOK_ACCOUNTS or len(self.static_data) > MAX_HOOK_STATIC_DATA:
            raise ChannelDeploymentError("hook exceeds account or static-data bounds")
        addresses = [account.address for account in self.accounts]
        if len(set(addresses)) != len(addresses) or self.program_id in addresses:
            raise ChannelDeploymentError("duplicate or target-aliasing hook account")

    @classmethod
    def from_dict(cls, data: object) -> HookDescriptor:
        """Parse a wire descriptor strictly: unknown fields are malformed
        configuration, not hints to ignore."""
        if not isinstance(data, dict):
            raise ChannelDeploymentError("hook descriptor must be an object")
        unknown = set(data) - _DESCRIPTOR_KEYS
        if unknown:
            raise ChannelDeploymentError(f"hook descriptor has unknown fields {sorted(unknown)}")
        if "programId" not in data or "entrypoint" not in data:
            raise ChannelDeploymentError("hook descriptor requires programId and entrypoint")
        entrypoint = _parse_bytes(data["entrypoint"], "hook descriptor entrypoint", HOOK_ENTRYPOINT_LENGTH)
        if len(entrypoint) != HOOK_ENTRYPOINT_LENGTH:
            raise ChannelDeploymentError("hook descriptor entrypoint must be exactly 8 bytes")
        accounts = data.get("accounts", [])
        if not isinstance(accounts, list) or len(accounts) > MAX_HOOK_ACCOUNTS:
            raise ChannelDeploymentError("hook descriptor accounts must be an array of at most 4 entries")
        return cls(
            program_id=_parse_key(data["programId"], "hook target program"),
            entrypoint=entrypoint,
            accounts=tuple(HookAccount.from_dict(account) for account in accounts),
            static_data=_parse_bytes(data.get("staticData", []), "hook staticData", MAX_HOOK_STATIC_DATA),
        )

    def to_dict(self) -> dict[str, Any]:
        # accounts and staticData are always emitted, as the Rust kit does.
        return {
            "programId": str(self.program_id),
            "entrypoint": list(self.entrypoint),
            "accounts": [account.to_dict() for account in self.accounts],
            "staticData": list(self.static_data),
        }

    def encode_compact(self) -> bytes:
        """``program | entrypoint | account_count | static_len | static |
        (address | writable) x count``, the enabled-slot body of the open suffix."""
        out = bytearray(bytes(self.program_id))
        out += self.entrypoint
        out += bytes([len(self.accounts), len(self.static_data)])
        out += self.static_data
        for account in self.accounts:
            out += bytes(account.address) + bytes([int(account.writable)])
        return bytes(out)

    def encode_fixed(self) -> bytes:
        """The 206-byte zero-padded descriptor the channel account stores."""
        out = bytearray(HOOK_DESCRIPTOR_SIZE)
        out[0:32] = bytes(self.program_id)
        out[32:40] = self.entrypoint
        out[40] = len(self.accounts)
        out[41] = len(self.static_data)
        out[42 : 42 + len(self.static_data)] = self.static_data
        for index, account in enumerate(self.accounts):
            at = _HOOK_ACCOUNTS_OFFSET + index * _HOOK_ACCOUNT_ENTRY_SIZE
            out[at : at + 32] = bytes(account.address)
            out[at + 32] = int(account.writable)
        assert len(out) == HOOK_DESCRIPTOR_SIZE
        return bytes(out)


@dataclass(frozen=True)
class ChannelHooks:
    """The four optional slots, committed at open and immutable afterwards.
    Slot order is part of the ABI, independent of JSON key order."""

    pre_fund: HookDescriptor | None = None
    post_fund: HookDescriptor | None = None
    pre_distribute: HookDescriptor | None = None
    post_distribute: HookDescriptor | None = None

    def slots(self) -> tuple[HookDescriptor | None, ...]:
        """The slots in phase order (0 ``preFund`` through 3 ``postDistribute``)."""
        return (self.pre_fund, self.post_fund, self.pre_distribute, self.post_distribute)

    @classmethod
    def from_dict(cls, data: object) -> ChannelHooks:
        """Parse ``methodDetails.channelHooks``; unknown slots are refused."""
        if not isinstance(data, dict):
            raise ChannelDeploymentError("channelHooks must be an object")
        unknown = set(data) - set(_SLOT_NAMES)
        if unknown:
            raise ChannelDeploymentError(f"channelHooks has unknown slots {sorted(unknown)}")
        slots = [HookDescriptor.from_dict(data[name]) if name in data else None for name in _SLOT_NAMES]
        return cls(*slots)

    def to_dict(self) -> dict[str, Any]:
        return {
            name: descriptor.to_dict()
            for name, descriptor in zip(_SLOT_NAMES, self.slots(), strict=True)
            if descriptor is not None
        }

    def validate_for_program(self, program_id: Pubkey) -> None:
        """No enabled slot targets the channel program it is committed on."""
        for descriptor in self.slots():
            if descriptor is not None and descriptor.program_id == program_id:
                raise ChannelDeploymentError("enabled hook has zero or self target program")

    def encode_open_suffix(self) -> bytes:
        """The compact configuration ``openWithHooks`` appends after the V1
        open payload: per slot an enabled byte, then the descriptor body."""
        out = bytearray()
        for descriptor in self.slots():
            out.append(0 if descriptor is None else 1)
            if descriptor is not None:
                out += descriptor.encode_compact()
        return bytes(out)

    def encode_fixed(self) -> bytes:
        """The four fixed descriptors (824 bytes); a disabled slot is all zero."""
        out = b"".join(
            bytes(HOOK_DESCRIPTOR_SIZE) if descriptor is None else descriptor.encode_fixed()
            for descriptor in self.slots()
        )
        assert len(out) == _FIXED_CONFIG_SIZE
        return out

    def config_hash(self) -> bytes:
        """SHA-256 of the fixed descriptors: the on-chain commitment."""
        return hashlib.sha256(self.encode_fixed()).digest()


@dataclass(frozen=True)
class ChannelDeployment:
    """A channel program bound to an explicit ABI version and hook policy.
    Build one with :func:`resolve_channel_deployment`."""

    program_id: Pubkey
    version: ChannelVersion
    hooks: ChannelHooks | None = field(default=None)

    def __post_init__(self) -> None:
        if self.version is ChannelVersion.V1 and self.hooks is not None:
            raise ChannelDeploymentError("channelHooks requires the V2 channel deployment (channelVersion 2)")

    @property
    def committed_hooks(self) -> ChannelHooks:
        """The hook policy a V2 channel commits (every slot disabled when
        none is configured)."""
        return self.hooks if self.hooks is not None else ChannelHooks()

    @property
    def open_discriminator(self) -> int:
        """The ``open`` instruction tag of this profile."""
        return OPEN_WITH_HOOKS_DISCRIMINATOR if self.version is ChannelVersion.V2 else 1

    def open_instruction(self, v1_open: Instruction, channel: Pubkey) -> Instruction:
        """The profile's ``open``: the V1 instruction as is, or
        ``openWithHooks`` with the compact configuration and funding bundle."""
        if self.version is ChannelVersion.V1:
            return v1_open
        hooks = self.committed_hooks
        return with_lifecycle_hooks(
            v1_open,
            channel=channel,
            discriminator=OPEN_WITH_HOOKS_DISCRIMINATOR,
            hooks=hooks,
            pair=HookPair.FUNDING,
            suffix=hooks.encode_open_suffix(),
        )

    def top_up_instruction(self, v1_top_up: Instruction, channel: Pubkey) -> Instruction:
        """The profile's ``topUp``: V1 as is, or ``topUpWithHooks`` with the funding bundle."""
        if self.version is ChannelVersion.V1:
            return v1_top_up
        return with_lifecycle_hooks(
            v1_top_up,
            channel=channel,
            discriminator=TOP_UP_WITH_HOOKS_DISCRIMINATOR,
            hooks=self.committed_hooks,
            pair=HookPair.FUNDING,
        )

    def distribute_instruction(self, v1_distribute: Instruction, channel: Pubkey) -> Instruction:
        """The profile's ``distribute``: V1 as is, or ``distributeWithHooks``
        with the distribution bundle after the recipient accounts."""
        if self.version is ChannelVersion.V1:
            return v1_distribute
        return with_lifecycle_hooks(
            v1_distribute,
            channel=channel,
            discriminator=DISTRIBUTE_WITH_HOOKS_DISCRIMINATOR,
            hooks=self.committed_hooks,
            pair=HookPair.DISTRIBUTION,
        )


def resolve_channel_deployment(
    program: str | Pubkey,
    version: object,
    hooks: ChannelHooks | None,
    network: str,
) -> ChannelDeployment:
    """Bind a channel program, ABI version, hook policy and network as one
    configured tuple (mpp-specs-v2 Versioned Channel Profiles).

    An absent version is V1 and keeps the V1 rules of its caller; an unknown
    version is refused; hooks require version 2; version 2 needs one of the
    two known dual-version programs and is supported on devnet and localnet
    only. Mirrors ``channel_deployment::resolve_for_network``.
    """
    program_id = program if isinstance(program, Pubkey) else _parse_key(program, "channelProgram")
    parsed = parse_channel_version(version)
    deployment = ChannelDeployment(program_id=program_id, version=parsed, hooks=hooks)
    if parsed is ChannelVersion.V2:
        if program_id not in (PROGRAM_ID, _CANARY_PROGRAM):
            raise ChannelDeploymentError(f"unknown channel program {program_id} for the V2 profile")
        validate_network(network)
        if _canonical_network(network) not in ("devnet", "localnet"):
            raise ChannelDeploymentError("V2 channel deployment supports only devnet and localnet")
        deployment.committed_hooks.validate_for_program(program_id)
    return deployment


def find_callback_authority(
    channel: Pubkey, config_hash: bytes, phase: int, target: Pubkey, program_id: Pubkey
) -> Pubkey:
    """The callback authority PDA: seeds ``["channel_hook", channel,
    configHash, phase, target]`` under the channel program. The program signs
    the callback CPI with it alone; the escrow authority is never forwarded."""
    if not 0 <= phase < _HOOK_SLOT_COUNT:
        raise ChannelDeploymentError("invalid callback phase")
    if len(config_hash) != 32:
        raise ChannelDeploymentError("hook configuration hash must be 32 bytes")
    authority, _ = Pubkey.find_program_address(
        [_CALLBACK_AUTHORITY_SEED, bytes(channel), config_hash, bytes([phase]), bytes(target)],
        program_id,
    )
    return authority


def _hook_bundle(channel: Pubkey, hooks: ChannelHooks, pair: HookPair, program_id: Pubkey) -> list[AccountMeta]:
    """Per enabled slot of ``pair``: the target program and callback authority
    (read-only) and the committed extras with their declared writability,
    never signers."""
    config_hash = hooks.config_hash()
    slots = hooks.slots()
    out: list[AccountMeta] = []
    for phase in (int(pair), int(pair) + 1):
        descriptor = slots[phase]
        if descriptor is None:
            continue
        authority = find_callback_authority(channel, config_hash, phase, descriptor.program_id, program_id)
        out.append(AccountMeta(descriptor.program_id, False, False))
        out.append(AccountMeta(authority, False, False))
        for account in descriptor.accounts:
            if account.address in (channel, authority):
                raise ChannelDeploymentError("hook extra aliases channel or callback authority")
            out.append(AccountMeta(account.address, False, account.writable))
    return out


def with_lifecycle_hooks(
    instruction: Instruction,
    *,
    channel: Pubkey,
    discriminator: int,
    hooks: ChannelHooks,
    pair: HookPair,
    suffix: bytes = b"",
) -> Instruction:
    """Turn a V1 channel instruction into its hooked variant: the tag is
    replaced, ``suffix`` (the open's compact configuration) is appended to
    the data and the active pair's bundle to the accounts. The V1 accounts
    and arguments are unchanged."""
    assert discriminator in (
        OPEN_WITH_HOOKS_DISCRIMINATOR,
        TOP_UP_WITH_HOOKS_DISCRIMINATOR,
        DISTRIBUTE_WITH_HOOKS_DISCRIMINATOR,
        WITHDRAW_PAYER_WITH_HOOKS_DISCRIMINATOR,
    )
    program_id = instruction.program_id
    hooks.validate_for_program(program_id)
    data = bytes(instruction.data)
    if not data:
        raise ChannelDeploymentError("channel instruction has no discriminator")
    hooked_data = bytes([discriminator]) + data[1:] + suffix
    accounts = [*instruction.accounts, *_hook_bundle(channel, hooks, pair, program_id)]
    return Instruction(program_id, hooked_data, accounts)


@dataclass(frozen=True)
class DecodedChannelHooks:
    """The hook extension of a decoded V2 channel account."""

    #: SHA-256 commitment stored at bytes 265..297.
    config_hash: bytes
    hooks: ChannelHooks
    #: Operation sequence, u64 little-endian at bytes 257..265.
    operation_sequence: int


def _decode_descriptor(raw: bytes) -> HookDescriptor | None:
    assert len(raw) == HOOK_DESCRIPTOR_SIZE
    if raw[:32] == bytes(32):
        if any(raw):
            raise ChannelDeploymentError("disabled hook has nonzero payload")
        return None
    count, length = raw[40], raw[41]
    if count > MAX_HOOK_ACCOUNTS or length > MAX_HOOK_STATIC_DATA:
        raise ChannelDeploymentError("invalid hook bounds")
    if any(raw[42 + length : _HOOK_ACCOUNTS_OFFSET]) or any(
        raw[_HOOK_ACCOUNTS_OFFSET + count * _HOOK_ACCOUNT_ENTRY_SIZE :]
    ):
        raise ChannelDeploymentError("noncanonical hook padding")
    accounts = []
    for index in range(count):
        at = _HOOK_ACCOUNTS_OFFSET + index * _HOOK_ACCOUNT_ENTRY_SIZE
        if raw[at + 32] > 1:
            raise ChannelDeploymentError("invalid hook writable flag")
        accounts.append(HookAccount(address=Pubkey.from_bytes(raw[at : at + 32]), writable=raw[at + 32] == 1))
    return HookDescriptor(
        program_id=Pubkey.from_bytes(raw[:32]),
        entrypoint=raw[32:40],
        accounts=tuple(accounts),
        static_data=raw[42 : 42 + length],
    )


def decode_channel_hooks(data: bytes, program_id: Pubkey) -> DecodedChannelHooks:
    """Decode the hook extension of a 1121-byte V2 channel account: layout
    version 2, idle guard, canonical zero padding, and a commitment equal to
    the SHA-256 of the stored descriptors. The V1 prefix (bytes 0..256) is
    left to the generated ``Channel`` decoder. Mirrors
    ``payment_channels_v2::decode_channel``."""
    if len(data) != CHANNEL_V2_ACCOUNT_SIZE:
        raise ChannelDeploymentError("invalid V2 channel length")
    if data[0] != 1 or data[1] != ChannelVersion.V2:
        raise ChannelDeploymentError("invalid channel discriminator or version")
    if data[CHANNEL_V1_ACCOUNT_SIZE] != 0:
        raise ChannelDeploymentError("channel callback guard is active")
    (operation_sequence,) = struct.unpack_from("<Q", data, 257)
    stored_hash = bytes(data[265:_DESCRIPTORS_OFFSET])
    slots = [
        _decode_descriptor(bytes(data[at : at + HOOK_DESCRIPTOR_SIZE]))
        for at in range(_DESCRIPTORS_OFFSET, CHANNEL_V2_ACCOUNT_SIZE, HOOK_DESCRIPTOR_SIZE)
    ]
    hooks = ChannelHooks(*slots)
    hooks.validate_for_program(program_id)
    if hooks.config_hash() != stored_hash:
        raise ChannelDeploymentError("hook configuration hash mismatch")
    return DecodedChannelHooks(config_hash=stored_hash, hooks=hooks, operation_sequence=operation_sequence)
