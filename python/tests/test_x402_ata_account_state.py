"""ATA creation depends on initialized token state, not address funding."""

import base64
from types import SimpleNamespace
from typing import cast
from unittest.mock import AsyncMock

import pytest
from solana_keychain import MemorySigner
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.transaction import VersionedTransaction

from solana_pay_kit._paycore.mints import derive_ata, resolve
from solana_pay_kit._paycore.rpc import SolanaRpc
from solana_pay_kit._paycore.solana import ASSOCIATED_TOKEN_PROGRAM, TOKEN_2022_PROGRAM, TOKEN_PROGRAM
from solana_pay_kit.protocols.x402.client.exact import build_payment
from solana_pay_kit.protocols.x402.exact.types import X402AcceptsEntry


@pytest.mark.parametrize("program", [TOKEN_PROGRAM, TOKEN_2022_PROGRAM])
@pytest.mark.parametrize("flavor", ["thin", "solana"])
@pytest.mark.parametrize("state", ["prefunded", "uninitialized", "initialized", "missing"])
async def test_marked_ata_is_omitted_only_for_initialized_token_accounts(program, flavor, state):
    signer = MemorySigner(Keypair.from_seed(bytes([7]) * 32))
    recipient = str(Keypair.from_seed(bytes([13]) * 32).pubkey())
    mint = resolve("USDC", "devnet")
    assert mint is not None
    # Both token programs share the 165-byte base layout and state byte 108.
    data = bytearray(165)
    data[:32] = bytes(Pubkey.from_string(mint))
    data[32:64] = bytes(Pubkey.from_string(recipient))
    data[108] = 1 if state == "initialized" else 0
    owner = "11111111111111111111111111111111" if state == "prefunded" else program
    raw = b"" if state == "prefunded" else bytes(data)
    account = None if state == "missing" else SimpleNamespace(owner=Pubkey.from_string(owner), data=raw)
    if flavor == "thin":
        rpc = SolanaRpc("http://localhost:8899")
        encoded = None if account is None else {"owner": owner, "data": [base64.b64encode(raw).decode(), "base64"]}
        rpc._call = AsyncMock(return_value={"value": [encoded]})
    else:
        rpc = SimpleNamespace(get_multiple_accounts=AsyncMock(return_value=SimpleNamespace(value=[account])))
    offer = cast(
        "X402AcceptsEntry",
        {
            "scheme": "exact",
            "network": "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
            "asset": mint,
            "amount": "1000",
            "payTo": recipient,
            "maxTimeoutSeconds": 60,
            "extra": {
                "feePayer": str(Keypair.from_seed(bytes([11]) * 32).pubkey()),
                "decimals": 6,
                "tokenProgram": program,
                "ataCreationRequired": True,
                "recentBlockhash": "11111111111111111111111111111111",
            },
        },
    )
    try:
        envelope = await build_payment(signer, rpc, offer)
    finally:
        if flavor == "thin":
            await rpc.aclose()
    payload = envelope.get("payload")
    assert payload is not None
    encoded = payload.get("transaction")
    assert isinstance(encoded, str)
    transaction = VersionedTransaction.from_bytes(base64.b64decode(encoded))
    message = transaction.message
    creations = [
        instruction
        for instruction in message.instructions
        if str(message.account_keys[instruction.program_id_index]) == ASSOCIATED_TOKEN_PROGRAM
    ]
    assert len(creations) == (0 if state == "initialized" else 1)
    if creations:
        assert str(message.account_keys[creations[0].accounts[1]]) == derive_ata(recipient, mint, program)
