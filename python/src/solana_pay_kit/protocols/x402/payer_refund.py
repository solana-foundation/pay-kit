"""Whether a sealed ``distribute`` can pay the payer's refund.

On a sealed channel the payment-channels program pays ``deposit - settled`` to
the payer's associated token account, and to the protocol treasury when that
account cannot take it. Servers check the account first and hold back the
``distribute`` until it can be paid, up to a deadline. Mirrors the Rust
``core/payment_channel/payer_refund.rs``.
"""

from __future__ import annotations

import logging
import struct

from solders.pubkey import Pubkey  # type: ignore[import-untyped]

from solana_pay_kit._paycore.paymentchannels import find_associated_token_address
from solana_pay_kit._paycore.rpc import SolanaRpc

__all__ = ["payout_problem", "refund_cleared", "unusable_settlement_account"]

_log = logging.getLogger(__name__)

_TOKEN_ACCOUNT_LEN = 165
_TOKEN_ACCOUNT_INITIALIZED = 1
_TOKEN_ACCOUNT_FROZEN = 2
_TOKEN_ACCOUNT_TYPE = 2
_EXTENSION_IMMUTABLE_OWNER = 7


def unusable_settlement_account(
    program: Pubkey, data: bytes, owner: Pubkey, mint: Pubkey, token_program: Pubkey
) -> str | None:
    """Why the token account at an owner's ATA cannot receive a payout, or
    ``None`` when it can: an initialized, unfrozen account of the declared
    token program, for ``mint`` and ``owner``, with no extension outside the
    allowlist (``ImmutableOwner``)."""
    if program != token_program:
        return "is not owned by the declared token program"
    if len(data) < _TOKEN_ACCOUNT_LEN:
        return "is not an initialized token account"
    account_mint = Pubkey.from_bytes(data[0:32])
    account_owner = Pubkey.from_bytes(data[32:64])
    state = data[108]
    if account_mint != mint:
        return f"holds mint {account_mint} rather than {mint}"
    if account_owner != owner:
        return f"is owned by {account_owner} rather than {owner}"
    if state == _TOKEN_ACCOUNT_FROZEN:
        return "is frozen"
    extension = _unsupported_extension(data)
    if extension is not None:
        return f"carries token account extension {extension}, which this server will not settle through"
    if state != _TOKEN_ACCOUNT_INITIALIZED:
        return f"is in account state {state}"
    return None


def _unsupported_extension(data: bytes) -> int | None:
    if len(data) == _TOKEN_ACCOUNT_LEN:
        return None
    if data[_TOKEN_ACCOUNT_LEN] != _TOKEN_ACCOUNT_TYPE:
        return data[_TOKEN_ACCOUNT_LEN]
    cursor = _TOKEN_ACCOUNT_LEN + 1
    while cursor < len(data):
        if not any(data[cursor:]):
            return None
        if cursor + 4 > len(data):
            return 0xFFFF
        extension, length = struct.unpack_from("<HH", data, cursor)
        if extension != _EXTENSION_IMMUTABLE_OWNER:
            return extension
        cursor += 4 + length
        if cursor > len(data):
            return 0xFFFF
    return None


async def payout_problem(rpc: SolanaRpc, owner: Pubkey, mint: Pubkey, token_program: Pubkey) -> str | None:
    """Why ``owner``'s token account cannot take a payout, or ``None`` when it
    can. Raises when the account cannot be read."""
    address, _ = find_associated_token_address(owner, mint, token_program)
    account = await rpc.get_account_info(str(address))
    reason = (
        "does not exist"
        if account is None
        else unusable_settlement_account(Pubkey.from_string(account[1]), account[0], owner, mint, token_program)
    )
    return None if reason is None else f"token account {address} of {owner} {reason}"


def refund_cleared(channel_id: str, problem: str, refund: int, until: int, now: int) -> bool:
    """Whether to distribute despite ``problem``: only from ``until`` on, when
    the refund is forfeited so the payer cannot hold the payout hostage."""
    if now >= until:
        _log.warning(
            "channel %s: payer refund: %s past the deadline; distributing, the %d refund goes to the treasury",
            channel_id,
            problem,
            refund,
        )
        return True
    _log.warning(
        "channel %s: payer refund: %s; not distributing the %d refund until it can be paid, or until %d",
        channel_id,
        problem,
        refund,
        until,
    )
    return False
