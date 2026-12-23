"""Tests for server/mpp module."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from solana_keychain import MemorySigner
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import MessageV0
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.system_program import TransferParams, transfer
from solders.transaction import VersionedTransaction

from solana_pay_kit._paycore.errors import ChallengeExpiredError, ChallengeMismatchError, PaymentError, ReplayError
from solana_pay_kit._paycore.rpc import PreflightRejectedError, _RpcError
from solana_pay_kit._paycore.solana import MEMO_PROGRAM, TOKEN_2022_PROGRAM, MethodDetails, Split
from solana_pay_kit._paycore.store import MemoryStore, consumed_signature_key
from solana_pay_kit._paycore.transaction import TRANSACTION_VERSION_NOT_REPORTED
from solana_pay_kit.protocols.mpp.core.types import ChallengeEcho, PaymentCredential
from solana_pay_kit.protocols.mpp.intents.charge import ChargeRequest
from solana_pay_kit.protocols.mpp.server.charge import (
    ChargeOptions,
    Config,
    Mpp,
    _verify_local_transaction_intent,
    _verify_parsed_memo_instructions,
    _verify_parsed_sol_transfers,
    _verify_parsed_spl_transfers,
)

TEST_SECRET = "test-secret-key-that-is-long-enough-for-hmac-sha256"
TEST_RECIPIENT = "11111111111111111111111111111112"
VALID_SIGNATURE = "1111111111111111111111111111111111111111111111111111111111111111"
# The push-mode policy table every server SDK runs (RULINGS C7).
PUSH_POLICIES: list[dict[str, Any]] = json.loads(
    (Path(__file__).resolve().parents[2] / "harness" / "test" / "fixtures" / "charge-push-policy.json").read_text()
)
TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
USDC_DEVNET = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"
ATA_PROGRAM = Pubkey.from_string("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
TEST_BLOCKHASH = "4vJ9JU1bJJQpUgJ8V6hYz7xXKz4F2tN6aBrZEcD3xKhs"


def _expected_from_challenge(challenge) -> ChargeRequest:
    """Build the route's expected ChargeRequest from a challenge this test issued.

    Audit #2: ``verify_credential`` (which trusted the echoed amount) was
    removed; callers must verify against an explicit expected request. These
    tests issue the challenge themselves via ``mpp.charge*`` so the expected is
    just the decoded issued request — the amount-pinning security property is
    exercised by the dedicated ``verify_credential_with_expected`` mismatch
    tests, not these path tests.
    """
    return ChargeRequest.from_dict(challenge.decode_request())


def _verify(mpp: Mpp, credential: PaymentCredential, challenge) -> Any:
    """Verify a credential against the expected request decoded from ``challenge``."""
    return mpp.verify_credential_with_expected(credential, _expected_from_challenge(challenge))


def _derive_ata(owner: str, mint: str, token_program: str = TOKEN_PROGRAM) -> str:
    """Derive ATA address for test helpers."""
    owner_pk = Pubkey.from_string(owner)
    mint_pk = Pubkey.from_string(mint)
    tp_pk = Pubkey.from_string(token_program)
    ata, _ = Pubkey.find_program_address([bytes(owner_pk), bytes(tp_pk), bytes(mint_pk)], ATA_PROGRAM)
    return str(ata)


def _build_sol_transaction(recipient: str, lamports: int, memo: str = "") -> str:
    signer = Keypair()
    instructions = [
        transfer(
            TransferParams(
                from_pubkey=signer.pubkey(),
                to_pubkey=Pubkey.from_string(recipient),
                lamports=lamports,
            )
        )
    ]
    if memo:
        instructions.append(Instruction(Pubkey.from_string(MEMO_PROGRAM), memo.encode("utf-8"), []))

    blockhash = Hash.from_string(TEST_BLOCKHASH)
    message = MessageV0.try_compile(signer.pubkey(), instructions, [], blockhash)
    transaction = VersionedTransaction(message, [signer])

    import base64

    return base64.b64encode(bytes(transaction)).decode("ascii")


def _build_spl_transfer_checked_transaction(
    recipient: str,
    mint: str,
    amount: int,
    memo: str = "",
    token_program: str = TOKEN_PROGRAM,
    decimals: int = 6,
) -> str:
    signer = Keypair()
    source = Pubkey.new_unique()
    destination = Pubkey.from_string(_derive_ata(recipient, mint, token_program))
    mint_key = Pubkey.from_string(mint)
    data = bytes([12]) + amount.to_bytes(8, "little") + bytes([decimals])
    instructions = [
        Instruction(
            Pubkey.from_string(token_program),
            data,
            [
                AccountMeta(source, False, True),
                AccountMeta(mint_key, False, False),
                AccountMeta(destination, False, True),
                AccountMeta(signer.pubkey(), True, False),
            ],
        )
    ]
    if memo:
        instructions.append(Instruction(Pubkey.from_string(MEMO_PROGRAM), memo.encode("utf-8"), []))

    blockhash = Hash.from_string(TEST_BLOCKHASH)
    message = MessageV0.try_compile(signer.pubkey(), instructions, [], blockhash)
    transaction = VersionedTransaction(message, [signer])

    import base64

    return base64.b64encode(bytes(transaction)).decode("ascii")


class FakeResponse:
    def __init__(self, value):
        self.value = value


def _wire_signature(raw: bytes) -> str:
    """The first signature of a signed wire transaction, as a node reports it."""
    return str(VersionedTransaction.from_bytes(raw).signatures[0])


class FakeRPC:
    def __init__(self, tx=None, send_value=None, statuses=None, token_accounts=None):
        self.tx = tx
        self.send_value = send_value
        self.statuses = statuses if statuses is not None else [{"err": None}]
        self.token_accounts = token_accounts or {}
        self.sent = []

    async def get_transaction(self, *_args, **_kwargs):
        return FakeResponse(self.tx)

    async def send_raw_transaction(self, raw: bytes):
        self.sent.append(raw)
        return FakeResponse(self.send_value if self.send_value is not None else _wire_signature(raw))

    async def confirm_transaction(self, *_args, **_kwargs):
        return FakeResponse(self.statuses)

    async def await_confirmation(self, *_args, **_kwargs):
        """Mirror the discriminated-error behaviour of the real RPC client
        so tests that drive the post-L8 settlement path see the same
        success / failure / timeout signals as production."""
        status = (self.statuses or [{}])[0]
        err = status.get("err") if isinstance(status, dict) else None
        if err is not None:
            from solana_pay_kit._paycore.errors import PaymentError

            raise PaymentError(
                f"transaction failed on-chain: {err}",
                code="transaction-failed",
            )


@pytest.fixture
def mpp() -> Mpp:
    rpc = FakeRPC(
        tx={
            "meta": {"err": None},
            "version": 0,
            "transaction": {
                "message": {
                    "instructions": [
                        {
                            "programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                            "parsed": {
                                "type": "transferChecked",
                                "info": {
                                    "destination": _derive_ata(TEST_RECIPIENT, USDC_DEVNET),
                                    "mint": USDC_DEVNET,
                                    "tokenAmount": {"amount": "1000000"},
                                },
                            },
                        }
                    ]
                }
            },
        },
        token_accounts={_derive_ata(TEST_RECIPIENT, USDC_DEVNET): {"owner": TEST_RECIPIENT, "mint": USDC_DEVNET}},
    )
    config = Config(
        recipient=TEST_RECIPIENT,
        currency="USDC",
        decimals=6,
        network="devnet",
        secret_key=TEST_SECRET,
        rpc=rpc,
        store=MemoryStore(),
        # Audit #5: this shared fixture exercises push-mode (signature) paths,
        # which are opt-in. Enable it here so those tests reach the settlement
        # logic; the default-off behavior is covered by dedicated tests.
        accept_push_mode=True,
    )
    return Mpp(config)


class TestConfig:
    def test_missing_recipient_raises(self):
        with pytest.raises(PaymentError, match="recipient"):
            Mpp(Config(recipient="", secret_key=TEST_SECRET, store=MemoryStore()))

    def test_missing_secret_key_raises(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("MPP_SECRET_KEY", raising=False)
        with pytest.raises(PaymentError, match="secret key"):
            Mpp(Config(recipient=TEST_RECIPIENT, secret_key="", store=MemoryStore()))

    def test_defaults(self, mpp: Mpp):
        # Audit #15: default realm is derived per-recipient, not the shared
        # "MPP Payment" namespace.
        from solana_pay_kit._paycore.solana import derive_default_realm

        assert mpp.realm == derive_default_realm(TEST_RECIPIENT)
        assert "devnet" in mpp.rpc_url


class TestCharge:
    def test_charge_creates_challenge(self, mpp: Mpp):
        challenge = mpp.charge("1.00")
        assert challenge.id != ""
        assert challenge.method == "solana"
        assert challenge.intent == "charge"
        assert challenge.verify(TEST_SECRET)

    def test_charge_with_options(self, mpp: Mpp):
        options = ChargeOptions(
            description="Test payment",
            external_id="ext-1",
            expires="2099-01-01T00:00:00Z",
        )
        challenge = mpp.charge_with_options("0.50", options)
        assert challenge.description == "Test payment"
        assert challenge.expires == "2099-01-01T00:00:00Z"

    def test_charge_converts_units(self, mpp: Mpp):
        challenge = mpp.charge("1.50")
        request = challenge.decode_request()
        assert request["amount"] == "1500000"

    def test_charge_includes_recipient(self, mpp: Mpp):
        challenge = mpp.charge("1.00")
        request = challenge.decode_request()
        assert request["recipient"] == TEST_RECIPIENT
        # RULINGS C1: the configured symbol is resolved to the mint on the wire.
        assert request["currency"] == USDC_DEVNET

    def test_charge_with_splits(self, mpp: Mpp):
        vendor = str(Pubkey.new_unique())
        processor = str(Pubkey.new_unique())
        options = ChargeOptions(
            splits=[
                {
                    "recipient": vendor,
                    "amount": "500000",
                    "memo": "Vendor payout",
                },
                {"recipient": processor, "amount": "29000"},
            ],
        )
        challenge = mpp.charge_with_options("1.00", options)
        request = challenge.decode_request()
        md = request["methodDetails"]
        assert "splits" in md
        assert len(md["splits"]) == 2
        assert md["splits"][0]["amount"] == "500000"
        assert md["splits"][0]["memo"] == "Vendor payout"

    def test_charge_without_splits_omitted(self, mpp: Mpp):
        challenge = mpp.charge("1.00")
        request = challenge.decode_request()
        md = request["methodDetails"]
        assert "splits" not in md

    @pytest.mark.parametrize(
        ("currency", "expected_program"),
        [
            ("USDC", TOKEN_PROGRAM),
            ("USDT", TOKEN_PROGRAM),
            ("PYUSD", TOKEN_2022_PROGRAM),
            ("USDG", TOKEN_2022_PROGRAM),
            ("CASH", TOKEN_2022_PROGRAM),
        ],
    )
    def test_charge_includes_known_stablecoin_token_program(self, currency: str, expected_program: str):
        handler = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency=currency,
                decimals=6,
                network="mainnet-beta",
                secret_key=TEST_SECRET,
                rpc=FakeRPC(),
                store=MemoryStore(),
            )
        )
        challenge = handler.charge("1.00")
        request = challenge.decode_request()
        assert request["methodDetails"]["tokenProgram"] == expected_program


class TestVerifyCredential:
    async def test_challenge_mismatch(self, mpp: Mpp):
        echo = ChallengeEcho(id="bad-id", realm="r", method="solana", intent="charge", request="e30")
        credential = PaymentCredential(
            challenge=echo,
            payload={"type": "transaction", "transaction": "abc"},
        )
        with pytest.raises(ChallengeMismatchError):
            await mpp.verify_credential_with_expected(
                credential, ChargeRequest(amount="0", currency="USDC", recipient=TEST_RECIPIENT)
            )

    async def test_challenge_expired(self, mpp: Mpp):
        challenge = mpp.charge_with_options("1.00", ChargeOptions(expires="2020-01-01T00:00:00Z"))
        echo = challenge.to_echo()
        credential = PaymentCredential(
            challenge=echo,
            payload={"type": "transaction", "transaction": "abc"},
        )
        with pytest.raises(ChallengeExpiredError):
            await _verify(mpp, credential, challenge)

    async def test_invalid_payload_type(self, mpp: Mpp):
        challenge = mpp.charge("1.00")
        echo = challenge.to_echo()
        credential = PaymentCredential(
            challenge=echo,
            payload={"type": "unknown"},
        )
        with pytest.raises(PaymentError, match="invalid payload type"):
            await _verify(mpp, credential, challenge)

    async def test_replay_protection(self, mpp: Mpp):
        challenge = mpp.charge("1.00")
        echo = challenge.to_echo()
        credential = PaymentCredential(
            challenge=echo,
            payload={"type": "signature", "signature": VALID_SIGNATURE},
        )
        # First call succeeds
        receipt = await _verify(mpp, credential, challenge)
        assert receipt.is_success()

        # Second call with same signature fails
        with pytest.raises(ReplayError):
            await _verify(mpp, credential, challenge)

    async def test_missing_transaction(self, mpp: Mpp):
        challenge = mpp.charge("1.00")
        echo = challenge.to_echo()
        credential = PaymentCredential(
            challenge=echo,
            payload={"type": "transaction", "transaction": ""},
        )
        with pytest.raises(PaymentError, match="missing transaction"):
            await _verify(mpp, credential, challenge)

    async def test_missing_signature(self, mpp: Mpp):
        challenge = mpp.charge("1.00")
        echo = challenge.to_echo()
        credential = PaymentCredential(
            challenge=echo,
            payload={"type": "signature", "signature": ""},
        )
        with pytest.raises(PaymentError, match="missing signature"):
            await _verify(mpp, credential, challenge)

    async def test_signature_fee_payer_rejected(self, mpp: Mpp):
        options = ChargeOptions(fee_payer=True)
        challenge = mpp.charge_with_options("1.00", options)
        echo = challenge.to_echo()
        credential = PaymentCredential(
            challenge=echo,
            payload={"type": "signature", "signature": "sig456"},
        )
        with pytest.raises(PaymentError, match="fee sponsorship"):
            await _verify(mpp, credential, challenge)

    async def test_signature_verification_fetches_and_checks_transaction(self):
        recipient_ata = _derive_ata(TEST_RECIPIENT, USDC_DEVNET)
        tx = {
            "meta": {"err": None},
            "version": 0,
            "transaction": {
                "message": {
                    "instructions": [
                        {
                            "programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                            "parsed": {
                                "type": "transferChecked",
                                "info": {
                                    "destination": recipient_ata,
                                    "mint": USDC_DEVNET,
                                    "tokenAmount": {"amount": "1000000"},
                                },
                            },
                        }
                    ]
                }
            },
        }
        rpc = FakeRPC(tx=tx, token_accounts={recipient_ata: {"owner": TEST_RECIPIENT, "mint": USDC_DEVNET}})
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
                accept_push_mode=True,  # Audit #5: push-mode is opt-in
            )
        )
        challenge = mpp.charge("1.00")
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={"type": "signature", "signature": VALID_SIGNATURE},
        )

        receipt = await _verify(mpp, credential, challenge)
        assert receipt.is_success()
        assert receipt.reference == credential.payload["signature"]

    async def test_signature_verification_checks_external_id_memo(self):
        tx = {
            "meta": {"err": None},
            "version": 0,
            "transaction": {
                "message": {
                    "instructions": [
                        {
                            "program": "system",
                            "parsed": {"type": "transfer", "info": {"destination": TEST_RECIPIENT, "lamports": "1000"}},
                        },
                        {"program": "spl-memo", "parsed": "order-123"},
                    ]
                }
            },
        }
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="SOL",
                decimals=9,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
                accept_push_mode=True,  # Audit #5: push-mode is opt-in
            )
        )
        challenge = mpp.charge_with_options("0.000001", ChargeOptions(external_id="order-123"))
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={"type": "signature", "signature": VALID_SIGNATURE},
        )

        receipt = await _verify(mpp, credential, challenge)
        assert receipt.is_success()
        assert receipt.external_id == "order-123"

    async def test_transaction_verification_broadcasts_and_checks_transaction(self):
        tx = {
            "meta": {"err": None},
            "version": 0,
            "transaction": {
                "message": {
                    "instructions": [
                        {
                            "program": "system",
                            "parsed": {"type": "transfer", "info": {"destination": TEST_RECIPIENT, "lamports": "1000"}},
                        }
                    ]
                }
            },
        }
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="SOL",
                decimals=9,
                network="mainnet-beta",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
            )
        )
        challenge = mpp.charge_with_options("0.000001", ChargeOptions())
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={
                "type": "transaction",
                "transaction": _build_sol_transaction(TEST_RECIPIENT, 1000),
            },
        )

        receipt = await _verify(mpp, credential, challenge)
        assert receipt.is_success()
        assert receipt.reference == _wire_signature(rpc.sent[0])

    async def test_transaction_verification_rejects_wrong_recipient_before_broadcast(self):
        tx = {"meta": {"err": None}, "version": 0, "transaction": {"message": {"instructions": []}}}
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="SOL",
                decimals=9,
                network="mainnet-beta",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
            )
        )
        challenge = mpp.charge_with_options("0.000001", ChargeOptions())
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={
                "type": "transaction",
                "transaction": _build_sol_transaction(str(Pubkey.new_unique()), 1000),
            },
        )

        with pytest.raises(PaymentError, match="no matching SOL transfer"):
            await _verify(mpp, credential, challenge)
        assert rpc.sent == []

    async def test_transaction_verification_rejects_wrong_amount_before_broadcast(self):
        tx = {"meta": {"err": None}, "version": 0, "transaction": {"message": {"instructions": []}}}
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="SOL",
                decimals=9,
                network="mainnet-beta",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
            )
        )
        challenge = mpp.charge_with_options("0.000001", ChargeOptions())
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={
                "type": "transaction",
                "transaction": _build_sol_transaction(TEST_RECIPIENT, 999),
            },
        )

        with pytest.raises(PaymentError, match="no matching SOL transfer"):
            await _verify(mpp, credential, challenge)
        assert rpc.sent == []

    async def test_transaction_verification_rejects_missing_memo_before_broadcast(self):
        tx = {"meta": {"err": None}, "version": 0, "transaction": {"message": {"instructions": []}}}
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="SOL",
                decimals=9,
                network="mainnet-beta",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
            )
        )
        challenge = mpp.charge_with_options("0.000001", ChargeOptions(external_id="order-123"))
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={
                "type": "transaction",
                "transaction": _build_sol_transaction(TEST_RECIPIENT, 1000),
            },
        )

        with pytest.raises(PaymentError, match="No memo instruction found"):
            await _verify(mpp, credential, challenge)
        assert rpc.sent == []

    async def test_token_transaction_verification_broadcasts_matching_transaction(self):
        recipient_ata = _derive_ata(TEST_RECIPIENT, USDC_DEVNET)
        tx = {
            "meta": {"err": None},
            "version": 0,
            "transaction": {
                "message": {
                    "instructions": [
                        {
                            "programId": TOKEN_PROGRAM,
                            "parsed": {
                                "type": "transferChecked",
                                "info": {
                                    "destination": recipient_ata,
                                    "mint": USDC_DEVNET,
                                    "tokenAmount": {"amount": "1000000"},
                                },
                            },
                        }
                    ]
                }
            },
        }
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
            )
        )
        challenge = mpp.charge_with_options("1.00", ChargeOptions())
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={
                "type": "transaction",
                "transaction": _build_spl_transfer_checked_transaction(TEST_RECIPIENT, USDC_DEVNET, 1000000),
            },
        )

        receipt = await _verify(mpp, credential, challenge)
        assert receipt.is_success()
        assert rpc.sent

    async def test_token_transaction_verification_rejects_wrong_recipient_before_broadcast(self):
        tx = {"meta": {"err": None}, "version": 0, "transaction": {"message": {"instructions": []}}}
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
            )
        )
        challenge = mpp.charge_with_options("1.00", ChargeOptions())
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={
                "type": "transaction",
                "transaction": _build_spl_transfer_checked_transaction(str(Pubkey.new_unique()), USDC_DEVNET, 1000000),
            },
        )

        with pytest.raises(PaymentError, match="no matching token transfer"):
            await _verify(mpp, credential, challenge)
        assert rpc.sent == []

    async def test_token_transaction_verification_rejects_wrong_amount_before_broadcast(self):
        tx = {"meta": {"err": None}, "version": 0, "transaction": {"message": {"instructions": []}}}
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
            )
        )
        challenge = mpp.charge_with_options("1.00", ChargeOptions())
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={
                "type": "transaction",
                "transaction": _build_spl_transfer_checked_transaction(TEST_RECIPIENT, USDC_DEVNET, 999999),
            },
        )

        with pytest.raises(PaymentError, match="no matching token transfer"):
            await _verify(mpp, credential, challenge)
        assert rpc.sent == []

    async def test_token_transaction_verification_rejects_missing_memo_before_broadcast(self):
        tx = {"meta": {"err": None}, "version": 0, "transaction": {"message": {"instructions": []}}}
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
            )
        )
        challenge = mpp.charge_with_options("1.00", ChargeOptions(external_id="order-123"))
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={
                "type": "transaction",
                "transaction": _build_spl_transfer_checked_transaction(TEST_RECIPIENT, USDC_DEVNET, 1000000),
            },
        )

        with pytest.raises(PaymentError, match="No memo instruction found"):
            await _verify(mpp, credential, challenge)
        assert rpc.sent == []


class TestParsedTransferVerification:
    def test_sol_verifier_rejects_duplicate_split_reuse(self):
        request = ChargeRequest(amount="1000", currency="sol", recipient="recipient-1")
        details = MethodDetails(
            splits=[
                Split(recipient="recipient-2", amount="100"),
                Split(recipient="recipient-2", amount="100"),
            ]
        )
        instructions = [
            {
                "program": "system",
                "parsed": {"type": "transfer", "info": {"destination": "recipient-1", "lamports": "800"}},
            },
            {
                "program": "system",
                "parsed": {"type": "transfer", "info": {"destination": "recipient-2", "lamports": "100"}},
            },
        ]

        with pytest.raises(PaymentError, match="no matching SOL transfer"):
            _verify_parsed_sol_transfers(instructions, request, details)

    def test_sol_verifier_matches_same_recipient_by_amount(self):
        request = ChargeRequest(amount="1000", currency="sol", recipient="recipient-1")
        details = MethodDetails(splits=[Split(recipient="recipient-1", amount="200")])
        instructions = [
            {
                "program": "system",
                "parsed": {"type": "transfer", "info": {"destination": "recipient-1", "lamports": "800"}},
            },
            {
                "program": "system",
                "parsed": {"type": "transfer", "info": {"destination": "recipient-1", "lamports": "200"}},
            },
        ]

        _verify_parsed_sol_transfers(instructions, request, details)

    def test_spl_verifier_rejects_wrong_mint(self):
        # Use real pubkeys for mint addresses
        expected_mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        wrong_mint = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB"
        recipient = "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY"
        request = ChargeRequest(amount="1000", currency=expected_mint, recipient=recipient)
        details = MethodDetails(token_program=TOKEN_PROGRAM)
        instructions = [
            {
                "programId": TOKEN_PROGRAM,
                "parsed": {
                    "type": "transferChecked",
                    "info": {
                        "destination": _derive_ata(recipient, wrong_mint),
                        "mint": wrong_mint,
                        "tokenAmount": {"amount": "1000"},
                    },
                },
            }
        ]

        with pytest.raises(PaymentError, match="no matching token transfer"):
            _verify_parsed_spl_transfers(instructions, request, details)

    def test_spl_verifier_matches_same_recipient_by_amount(self):
        recipient = "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY"
        mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        primary_ata = _derive_ata(recipient, mint)
        # Same recipient for split — same ATA
        request = ChargeRequest(amount="1000", currency=mint, recipient=recipient)
        details = MethodDetails(
            token_program=TOKEN_PROGRAM,
            splits=[Split(recipient=recipient, amount="200")],
        )
        instructions = [
            {
                "programId": TOKEN_PROGRAM,
                "parsed": {
                    "type": "transferChecked",
                    "info": {
                        "destination": primary_ata,
                        "mint": mint,
                        "tokenAmount": {"amount": "800"},
                    },
                },
            },
            {
                "programId": TOKEN_PROGRAM,
                "parsed": {
                    "type": "transferChecked",
                    "info": {
                        "destination": primary_ata,
                        "mint": mint,
                        "tokenAmount": {"amount": "200"},
                    },
                },
            },
        ]

        _verify_parsed_spl_transfers(instructions, request, details)

    @pytest.mark.parametrize(
        "memo_instruction",
        [
            {"program": "spl-memo", "parsed": "order-123"},
            {"programId": MEMO_PROGRAM, "parsed": {"info": {"memo": "order-123"}}},
            {"programId": MEMO_PROGRAM, "parsed": {"info": {"data": "order-123"}}},
        ],
    )
    def test_memo_verifier_accepts_external_id_shapes(self, memo_instruction: dict):
        request = ChargeRequest(amount="1000", currency="sol", recipient="recipient-1", external_id="order-123")
        details = MethodDetails()

        _verify_parsed_memo_instructions([memo_instruction], request, details)

    def test_memo_verifier_accepts_split_memo(self):
        request = ChargeRequest(amount="1000", currency="sol", recipient="recipient-1")
        details = MethodDetails(splits=[Split(recipient="recipient-2", amount="200", memo="platform fee")])
        instructions = [{"programId": MEMO_PROGRAM, "parsed": "platform fee"}]

        _verify_parsed_memo_instructions(instructions, request, details)

    def test_memo_verifier_rejects_missing_external_id_memo(self):
        request = ChargeRequest(amount="1000", currency="sol", recipient="recipient-1", external_id="order-123")
        details = MethodDetails()

        with pytest.raises(PaymentError, match="No memo instruction found for externalId memo"):
            _verify_parsed_memo_instructions([], request, details)

    def test_memo_verifier_rejects_unexpected_memo(self):
        request = ChargeRequest(amount="1000", currency="sol", recipient="recipient-1")
        details = MethodDetails()
        instructions = [{"programId": MEMO_PROGRAM, "parsed": "unexpected"}]

        with pytest.raises(PaymentError, match="unexpected Memo Program instruction"):
            _verify_parsed_memo_instructions(instructions, request, details)

    def test_memo_verifier_requires_distinct_duplicate_memos(self):
        request = ChargeRequest(amount="1000", currency="sol", recipient="recipient-1", external_id="same")
        details = MethodDetails(splits=[Split(recipient="recipient-2", amount="200", memo="same")])
        instructions = [{"programId": MEMO_PROGRAM, "parsed": "same"}]

        with pytest.raises(PaymentError, match="No memo instruction found for split memo"):
            _verify_parsed_memo_instructions(instructions, request, details)


class TestMemoV1Rejected:
    """L2 lock: charge verifier MUST reject Solana memo v1 (Memo1Uhk...).

    Memo v1 has a different instruction shape from memo v2 (no signer check)
    and would let a tampered transaction slip past the v2-only matcher used in
    _verify_parsed_memo_instructions. Mirrors PHP fde0efb + Ruby + Rust + Lua.
    """

    _MEMO_V1 = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo"

    def _build_tx_with_memo_v1(self) -> str:
        signer = Keypair()
        instructions = [
            transfer(
                TransferParams(
                    from_pubkey=signer.pubkey(),
                    to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                    lamports=1000,
                )
            ),
            Instruction(
                Pubkey.from_string(self._MEMO_V1),
                b"hello from memo v1",
                [],
            ),
        ]
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(signer.pubkey(), instructions, [], blockhash)
        transaction = VersionedTransaction(message, [signer])
        import base64

        return base64.b64encode(bytes(transaction)).decode("ascii")

    def test_decode_rejects_memo_v1(self):
        from solana_pay_kit.protocols.mpp.server.charge import _decode_legacy_payment_instructions

        tx_b64 = self._build_tx_with_memo_v1()
        with pytest.raises(PaymentError, match="memo v1"):
            _decode_legacy_payment_instructions(tx_b64)

    def test_parsed_memo_verifier_rejects_memo_v1(self):
        """Push-mode (signature credential) reaches
        ``_verify_parsed_memo_instructions`` without going through the
        pre-broadcast decoder. The matcher must reject a Memo v1
        program ID directly so push-mode matches pull-mode behaviour.
        """
        request = ChargeRequest(amount="1000", currency="sol", recipient="recipient-1")
        details = MethodDetails()
        v1_instruction = {
            "programId": self._MEMO_V1,
            "parsed": {"type": "memo", "info": "tampered"},
        }
        with pytest.raises(PaymentError, match="memo v1"):
            _verify_parsed_memo_instructions([v1_instruction], request, details)


class TestL8SettlementOrdering:
    """L8 lock: broadcast → consume_signature → await_confirmation.

    The previous order (consume → broadcast → await with a rollback on
    failure) had a fatal flaw: a confirmation timeout after a successful
    broadcast triggered the rollback, which deleted the consume marker,
    so a retry could re-broadcast the same transaction and double-pay.
    Mirrors lua/mpp/server/charge_handler.lua docstring and the cross-SDK
    L8 lock that landed on Rust + Ruby + PHP in PR #96 / #102.
    """

    class _OrderingRPC:
        """Stub RPC that records the order of calls so the test can assert
        broadcast happened before the store insert."""

        def __init__(self, ordering: list[str], confirm_value):
            self._ordering = ordering
            self._confirm_value = confirm_value
            self.tx: dict[str, object] | None = {
                "meta": {"err": None},
                "version": 0,
                "transaction": {
                    "message": {
                        "instructions": [
                            {
                                "programId": TOKEN_PROGRAM,
                                "parsed": {
                                    "type": "transferChecked",
                                    "info": {
                                        "destination": _derive_ata(TEST_RECIPIENT, USDC_DEVNET),
                                        "mint": USDC_DEVNET,
                                        "tokenAmount": {"amount": "1000000"},
                                    },
                                },
                            }
                        ]
                    }
                },
            }

        async def send_raw_transaction(self, raw: bytes):
            self._ordering.append("send_raw_transaction")
            self.sent_signature = _wire_signature(raw)
            return FakeResponse(self.sent_signature)

        async def confirm_transaction(self, *_args, **_kwargs):
            self._ordering.append("confirm_transaction")
            return FakeResponse(self._confirm_value)

        async def await_confirmation(self, *_args, **_kwargs):
            self._ordering.append("await_confirmation")
            status = (self._confirm_value or [{}])[0]
            err = status.get("err") if isinstance(status, dict) else None
            if err is not None:
                from solana_pay_kit._paycore.errors import PaymentError

                raise PaymentError(
                    f"transaction failed on-chain: {err}",
                    code="transaction-failed",
                )

        async def get_transaction(self, *_args, **_kwargs):
            self._ordering.append("get_transaction")
            return FakeResponse(self.tx)

    class _RecordingStore:
        def __init__(self, ordering: list[str]):
            self._ordering = ordering
            self._data: dict = {}

        async def get(self, key):
            return self._data.get(key)

        async def put(self, key, value):
            self._data[key] = value

        async def delete(self, key):
            self._ordering.append("store.delete")
            self._data.pop(key, None)

        async def put_if_absent(self, key, value):
            self._ordering.append("store.put_if_absent")
            if key in self._data:
                return False
            self._data[key] = value
            return True

    def _build_credential(self, mpp_handler: Mpp):
        transaction = _build_spl_transfer_checked_transaction(TEST_RECIPIENT, USDC_DEVNET, 1_000_000)
        challenge = mpp_handler.charge("1.00")
        echo = challenge.to_echo()
        credential = PaymentCredential(
            challenge=echo,
            payload={"type": "transaction", "transaction": transaction},
        )
        return credential, transaction, challenge

    async def test_claim_before_broadcast_then_await(self):
        ordering: list[str] = []
        rpc = self._OrderingRPC(ordering, [{"err": None}])
        store = self._RecordingStore(ordering)
        from solana_pay_kit._paycore.store import Store  # noqa: F401  ensure protocol import

        handler = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=store,
            )
        )
        credential, _tx, challenge = self._build_credential(handler)

        receipt = await _verify(handler, credential, challenge)
        assert receipt.is_success()

        # The signature is claimed (as a pending record) before it leaves, so
        # an ambiguous send still leaves it tracked; it is never released
        # after broadcast. Assertions are positional, not equality.
        broadcast_idx = ordering.index("send_raw_transaction")
        consume_idx = ordering.index("store.put_if_absent")
        confirm_idx = ordering.index("await_confirmation")
        assert consume_idx < broadcast_idx, f"claim must precede broadcast; saw {ordering}"
        assert broadcast_idx < confirm_idx, f"broadcast must precede await; saw {ordering}"
        assert "store.delete" not in ordering

    async def test_confirm_timeout_after_broadcast_does_not_rollback_consume(self):
        """The headline L8 bug: a confirm-timeout post-broadcast used to
        delete the consume marker on the way out. After L8, the marker
        MUST survive so a retry of the same credential hits the consumed
        check first and cannot re-broadcast."""
        ordering: list[str] = []
        # confirm returns no-ok statuses -> handler raises transaction-not-found
        rpc = self._OrderingRPC(ordering, [{"err": "Timeout"}])
        store = self._RecordingStore(ordering)

        handler = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=store,
            )
        )
        credential, _tx, challenge = self._build_credential(handler)

        with pytest.raises(PaymentError):
            await _verify(handler, credential, challenge)

        # The consume marker must still be present after the timeout: the
        # signature is on the wire and may finalize asynchronously.
        assert "store.put_if_absent" in ordering
        assert "store.delete" not in ordering, (
            "L8 regression: consume marker must not be rolled back after a "
            "successful broadcast even if confirmation times out"
        )

    async def test_b34_signature_credential_with_fee_payer_rejected_before_rpc(self):
        """B34 lock: signature-mode credential against a challenge that
        carries feePayer=true MUST be rejected by the server before any
        RPC call. The push-mode contract is that the client already
        broadcast the transaction; if the challenge says the server is
        the fee payer, the client could not have signed it as fee payer
        without the server's key, so the credential is structurally
        impossible. Mirrors the audit v2 row 34 spec gap fix.
        """
        ordering: list[str] = []

        class _NoRPC:
            async def get_transaction(self, *_a, **_kw):
                ordering.append("get_transaction")
                return FakeResponse(None)

            async def send_raw_transaction(self, *_a, **_kw):
                ordering.append("send_raw_transaction")
                return FakeResponse(None)

            async def confirm_transaction(self, *_a, **_kw):
                ordering.append("confirm_transaction")
                return FakeResponse(None)

            async def await_confirmation(self, *_a, **_kw):
                ordering.append("await_confirmation")

        rpc = _NoRPC()
        from solana_pay_kit._paycore.store import MemoryStore

        handler = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
                accept_push_mode=True,  # Audit #5: reach the fee-sponsorship check
            )
        )
        # Build a challenge with feePayer=true via ChargeOptions.
        challenge = handler.charge_with_options("1.00", ChargeOptions(fee_payer=True))
        echo = challenge.to_echo()
        credential = PaymentCredential(
            challenge=echo,
            payload={"type": "signature", "signature": VALID_SIGNATURE},
        )

        with pytest.raises(PaymentError, match="fee sponsorship"):
            await _verify(handler, credential, challenge)

        # Critical: the rejection happened BEFORE any RPC call. A signature
        # credential under feePayer is a structural error; we never look up
        # the transaction on chain.
        assert ordering == [], f"B34 violation: rejection must happen before RPC; saw {ordering}"

    async def test_signature_keyed_consume_not_credential_keyed(self):
        """A retry of the same credential MUST collide on the on-chain
        signature, not on the credential-payload bytes. Keying by credential
        bytes used to let a retry with the same payload look like a fresh
        request whenever the signature differed."""
        ordering: list[str] = []
        rpc = self._OrderingRPC(ordering, [{"err": None}])
        store = self._RecordingStore(ordering)

        handler = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=store,
            )
        )
        credential, _tx, challenge = self._build_credential(handler)
        await _verify(handler, credential, challenge)

        # Inspect the store: the consume key must include the on-chain
        # signature of the broadcast transaction, not the credential
        # transaction prefix.
        keys = list(store._data.keys())
        assert any(rpc.sent_signature in key for key in keys), (
            f"consume key must be keyed by on-chain signature; saw {keys}"
        )


class _PendingRPC(TestL8SettlementOrdering._OrderingRPC):
    """Ordering RPC whose send can fail and whose status the test controls."""

    def __init__(self, send_error: Exception | None = None):
        super().__init__([], [{"err": None}])
        self.send_error = send_error
        self.status: dict | None = None
        self.sends = 0
        self.status_error: Exception | None = None
        self.confirm_error: Exception | None = None
        self.fetch_error: Exception | None = None
        self.status_history: list[bool] = []

    async def send_raw_transaction(self, raw: bytes):
        self.sends += 1
        if self.send_error is not None:
            raise self.send_error
        return await super().send_raw_transaction(raw)

    async def get_signature_statuses(self, _signatures, *, search_transaction_history: bool = False):
        self.status_history.append(search_transaction_history)
        if self.status_error is not None:
            raise self.status_error
        return [self.status]

    async def await_confirmation(self, *args, **kwargs):
        if self.confirm_error is not None:
            raise self.confirm_error
        return await super().await_confirmation(*args, **kwargs)

    async def get_transaction(self, *args, **kwargs):
        if self.fetch_error is not None:
            raise self.fetch_error
        return await super().get_transaction(*args, **kwargs)


class TestAmbiguousBroadcast:
    """SOLA1-301: only a preflight rejection proves the node did not forward
    the transaction. Any other send error leaves the charge pending under the
    locally derived signature, so the client retries the same credential and
    is never invited to pay a replacement while the original can still land."""

    def _handler(self, rpc, store) -> Mpp:
        return Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=store,
            )
        )

    def _credential(self, handler: Mpp):
        transaction = _build_spl_transfer_checked_transaction(TEST_RECIPIENT, USDC_DEVNET, 1_000_000)
        challenge = handler.charge("1.00")
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={"type": "transaction", "transaction": transaction},
        )
        signature = _wire_signature(base64.b64decode(transaction))
        return credential, challenge, signature

    @pytest.mark.parametrize(
        "send_error",
        [
            httpx.ReadTimeout("response lost after the node accepted the transaction"),
            _RpcError("Internal error", code="payment_invalid"),
        ],
    )
    async def test_ambiguous_send_error_is_pending_not_failed(self, send_error):
        rpc = _PendingRPC(send_error=send_error)
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)

        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "settlement-in-progress"
        assert exc.value.retryable
        record = await store.get(consumed_signature_key(signature))
        assert record == {"state": "pending", "challengeId": credential.challenge.id}

        # Not confirmed yet: still pending, and the retry never rebroadcasts.
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "settlement-in-progress"
        assert rpc.sends == 1

        # The transaction did land: the identical retry gets the receipt, once.
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        receipt = await _verify(handler, credential, challenge)
        assert receipt.reference == signature
        assert rpc.sends == 1
        with pytest.raises(ReplayError):
            await _verify(handler, credential, challenge)

    @pytest.mark.parametrize(
        "error",
        [_RpcError("Node is unhealthy", code="payment_invalid"), httpx.ConnectError("connection refused")],
    )
    async def test_failed_confirmation_read_after_the_send_is_pending(self, error):
        """The payment was handed to the node; a status read that fails is
        never proof it did not land, so the charge stays pending (not a fresh
        402) and the same credential reconciles it once the node answers."""
        rpc = _PendingRPC()
        rpc.confirm_error = error
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "settlement-in-progress"
        assert await store.get(consumed_signature_key(signature)) == {
            "state": "pending",
            "challengeId": credential.challenge.id,
        }
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        receipt = await _verify(handler, credential, challenge)
        assert receipt.reference == signature
        assert rpc.sends == 1

    async def test_failed_status_read_while_reconciling_is_pending(self):
        rpc = _PendingRPC(send_error=httpx.ReadTimeout("lost"))
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)
        with pytest.raises(PaymentError):
            await _verify(handler, credential, challenge)
        rpc.status_error = _RpcError("Node is behind", code="payment_invalid")
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "settlement-in-progress"
        rpc.status_error = None
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        assert (await _verify(handler, credential, challenge)).reference == signature

    async def test_failed_transaction_fetch_after_confirmation_is_pending(self):
        rpc = _PendingRPC()
        rpc.fetch_error = _RpcError("Node is unhealthy", code="payment_invalid")
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "settlement-in-progress"
        rpc.fetch_error = None
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        assert (await _verify(handler, credential, challenge)).reference == signature
        assert rpc.sends == 1

    async def test_reconciling_reads_status_with_transaction_history(self):
        """A retry may come after the payment left the node's recent status
        cache; the reconciliation read searches the node's history."""
        rpc = _PendingRPC(send_error=httpx.ReadTimeout("lost"))
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, _signature = self._credential(handler)
        with pytest.raises(PaymentError):
            await _verify(handler, credential, challenge)
        rpc.status = {"err": None, "confirmationStatus": "finalized"}
        await _verify(handler, credential, challenge)
        assert rpc.status_history == [True]

    async def test_pending_charge_reconciles_after_its_challenge_expires(self, monkeypatch):
        from solana_pay_kit.protocols.mpp.core.types import PaymentChallenge

        rpc = _PendingRPC(send_error=httpx.ReadTimeout("lost"))
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "settlement-in-progress"

        monkeypatch.setattr(PaymentChallenge, "is_expired", lambda self, now=None: True)
        # Expired but still unresolved: in progress, not expired.
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "settlement-in-progress"
        # It landed: the same credential is granted once, without a rebroadcast.
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        receipt = await _verify(handler, credential, challenge)
        assert receipt.reference == signature
        assert rpc.sends == 1
        # Granted once: the charge is no longer pending, so it is just expired.
        with pytest.raises(ChallengeExpiredError):
            await _verify(handler, credential, challenge)

    async def test_expired_credential_never_starts_a_payment(self, monkeypatch):
        from solana_pay_kit.protocols.mpp.core.types import PaymentChallenge

        rpc = _PendingRPC()
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)
        monkeypatch.setattr(PaymentChallenge, "is_expired", lambda self, now=None: True)
        with pytest.raises(ChallengeExpiredError):
            await _verify(handler, credential, challenge)
        assert rpc.sends == 0
        assert await store.get(consumed_signature_key(signature)) is None

    async def test_expired_credential_cannot_reconcile_another_challenges_pending_charge(self, monkeypatch):
        from solana_pay_kit.protocols.mpp.core.types import PaymentChallenge

        rpc = _PendingRPC(send_error=httpx.ReadTimeout("lost"))
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, _signature = self._credential(handler)
        with pytest.raises(PaymentError):
            await _verify(handler, credential, challenge)
        other = handler.charge_with_options("1.00", ChargeOptions(description="another route"))
        replayed = PaymentCredential(challenge=other.to_echo(), payload=credential.payload)
        monkeypatch.setattr(PaymentChallenge, "is_expired", lambda self, now=None: True)
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        with pytest.raises(ChallengeExpiredError):
            await _verify(handler, replayed, other)

    async def test_forged_client_signature_is_refused_before_it_is_claimed(self):
        """A signature copied from any landed transaction must not name the
        charge: it is refused before the claim, and nothing is sent."""
        from solders.signature import Signature
        from solders.transaction import VersionedTransaction as _Vtx

        rpc = _PendingRPC(send_error=_RpcError("Transaction signature verification failure", code="payment_invalid"))
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, _signature = self._credential(handler)
        tx = _Vtx.from_bytes(base64.b64decode(credential.payload["transaction"]))
        forged = Signature(bytes([7]) * 64)
        tx = _Vtx.populate(tx.message, [forged])
        credential = PaymentCredential(
            challenge=credential.challenge,
            payload={"type": "transaction", "transaction": base64.b64encode(bytes(tx)).decode()},
        )
        for _ in range(2):
            with pytest.raises(PaymentError) as exc:
                await _verify(handler, credential, challenge)
            assert exc.value.code == "invalid-payload"
        assert rpc.sends == 0
        assert await store.get(consumed_signature_key(str(forged))) is None

    @staticmethod
    def _two_signer_transaction() -> VersionedTransaction:
        """A USDC charge paid by one key with fees paid by another: two
        required signers, both signed, as it would have landed."""
        fee_payer, authority = Keypair(), Keypair()
        destination = Pubkey.from_string(_derive_ata(TEST_RECIPIENT, USDC_DEVNET, TOKEN_PROGRAM))
        data = bytes([12]) + (1_000_000).to_bytes(8, "little") + bytes([6])
        transfer = Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            data,
            [
                AccountMeta(Pubkey.new_unique(), False, True),
                AccountMeta(Pubkey.from_string(USDC_DEVNET), False, False),
                AccountMeta(destination, False, True),
                AccountMeta(authority.pubkey(), True, False),
            ],
        )
        message = MessageV0.try_compile(fee_payer.pubkey(), [transfer], [], Hash.from_string(TEST_BLOCKHASH))
        assert message.header.num_required_signatures == 2
        return VersionedTransaction(message, [fee_payer, authority])

    def _two_signer_credential(self, handler: Mpp, transaction: VersionedTransaction):
        challenge = handler.charge("1.00")
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={"type": "transaction", "transaction": base64.b64encode(bytes(transaction)).decode()},
        )
        return credential, challenge

    async def test_landed_two_signer_payment_truncated_to_its_first_signature_is_refused_before_it_is_claimed(self):
        """Every present signature verifies, but the message requires two: the
        truncated wire names the landed transaction without authorizing this
        charge. It is refused before the claim, and nothing is sent, so a
        retry can never reconcile it on the landed transaction's status."""
        landed = self._two_signer_transaction()
        truncated = VersionedTransaction.populate(landed.message, [landed.signatures[0]])
        assert all(truncated.verify_with_results())  # what the old check relied on

        rpc = _PendingRPC(send_error=_RpcError("Transaction signature verification failure", code="payment_invalid"))
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}  # the landed transaction's status
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge = self._two_signer_credential(handler, truncated)
        for _ in range(2):
            with pytest.raises(PaymentError) as exc:
                await _verify(handler, credential, challenge)
            assert exc.value.code == "invalid-payload"
        assert rpc.sends == 0
        assert await store.get(consumed_signature_key(str(landed.signatures[0]))) is None

    async def test_fully_signed_two_signer_payment_settles(self):
        """Positive control: the same payment with both signatures settles."""
        transaction = self._two_signer_transaction()
        rpc = _PendingRPC()
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge = self._two_signer_credential(handler, transaction)
        receipt = await _verify(handler, credential, challenge)
        assert receipt.reference == str(transaction.signatures[0])
        assert rpc.sends == 1

    async def test_already_processed_with_a_fresh_claim_is_a_replay(self):
        """The node already processed this exact transaction, but this store
        never claimed it (another worker's per-process store, or a restart):
        granting it again would serve one payment twice."""
        rpc = _PendingRPC(
            send_error=_RpcError("This transaction has already been processed", code="signature_consumed")
        )
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)
        for _ in range(2):  # the retry does not reconcile it into a receipt either
            with pytest.raises(ReplayError):
                await _verify(handler, credential, challenge)
        record = await store.get(consumed_signature_key(signature))
        assert record is not None and record["state"] == "consumed"

    async def test_pending_charge_cannot_be_reconciled_by_another_challenge(self):
        rpc = _PendingRPC(send_error=httpx.ReadTimeout("lost"))
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, _signature = self._credential(handler)
        with pytest.raises(PaymentError):
            await _verify(handler, credential, challenge)
        other = handler.charge_with_options("1.00", ChargeOptions(description="another route"))
        assert other.id != credential.challenge.id
        replayed = PaymentCredential(challenge=other.to_echo(), payload=credential.payload)
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        with pytest.raises(ReplayError):
            await _verify(handler, replayed, other)

    async def test_preflight_rejection_fails_and_releases_the_claim(self):
        rpc = _PendingRPC(send_error=PreflightRejectedError("Transaction simulation failed", code="payment_invalid"))
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)

        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "transaction-failed"
        assert await store.get(consumed_signature_key(signature)) is None

        # Positive control: once the node accepts it, the same transaction settles.
        rpc.send_error = None
        receipt = await _verify(handler, credential, challenge)
        assert receipt.reference == signature

    async def test_rpc_reporting_another_signature_is_not_authoritative(self):
        rpc = _PendingRPC()

        async def send(raw: bytes):
            rpc.sends += 1
            return FakeResponse(VALID_SIGNATURE)

        rpc.send_raw_transaction = send  # type: ignore[method-assign]
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "settlement-in-progress"
        record = await store.get(consumed_signature_key(signature))
        assert record is not None and record["state"] == "pending"


class _UnconfirmedRPC(_PendingRPC):
    """Broadcast is accepted, but polling never sees a status until set."""

    async def await_confirmation(self, *_args, **_kwargs):
        if self.status is None:
            raise PaymentError("timed out awaiting confirmation", code="transaction-not-found")
        if self.status.get("err") is not None:
            raise PaymentError("transaction failed on-chain", code="transaction-failed")


class TestMissingStatusNeverFails:
    """SOLA1-299: a null signature status is never proof the transaction did
    not execute (the node may lag or lack history), so it never fails a
    pending charge; only an explicit on-chain error does."""

    _handler = TestAmbiguousBroadcast._handler
    _credential = TestAmbiguousBroadcast._credential

    async def test_missing_status_keeps_the_charge_pending(self):
        rpc = _UnconfirmedRPC()
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)

        for _ in range(2):  # the broadcast, then a reconciling retry
            with pytest.raises(PaymentError) as exc:
                await _verify(handler, credential, challenge)
            assert exc.value.code == "settlement-in-progress"
            record = await store.get(consumed_signature_key(signature))
            assert record is not None and record["state"] == "pending"

        # When the status does surface, the same retry is granted.
        rpc.status = {"err": None, "confirmationStatus": "finalized"}
        receipt = await _verify(handler, credential, challenge)
        assert receipt.reference == signature

    async def test_confirmed_but_unretrievable_transaction_stays_pending(self):
        rpc = _UnconfirmedRPC()
        rpc.status = {"err": None, "confirmationStatus": "confirmed"}
        tx = rpc.tx
        rpc.tx = None
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, signature = self._credential(handler)
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "settlement-in-progress"
        rpc.tx = tx
        assert (await _verify(handler, credential, challenge)).reference == signature

    async def test_explicit_on_chain_failure_is_definitive(self):
        rpc = _UnconfirmedRPC()
        rpc.status = {"err": {"InstructionError": [0, {"Custom": 1}]}}
        store = MemoryStore()
        handler = self._handler(rpc, store)
        credential, challenge, _signature = self._credential(handler)
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "transaction-failed"
        # A reconciling retry sees the same explicit failure.
        with pytest.raises(PaymentError) as exc:
            await _verify(handler, credential, challenge)
        assert exc.value.code == "transaction-failed"


class TestOneFundingAuthority:
    """SOLA1-349: a sponsor pays a signature fee per required signer, so every
    payment leg must be funded by one authority and the only signers may be
    the fee payer and that authority."""

    SPLIT_RECIPIENT = "11111111111111111111111111111113"

    def _sponsored(self, fee_payer: Keypair, currency: str, amount: int, decimals: int | None = None):
        request = ChargeRequest(amount=str(amount), currency=currency, recipient=TEST_RECIPIENT)
        details = MethodDetails(
            network="devnet",
            decimals=decimals,
            fee_payer=True,
            fee_payer_key=str(fee_payer.pubkey()),
            splits=[Split(recipient=self.SPLIT_RECIPIENT, amount="200000")],
        )
        return request, details

    def _unsigned_tx(self, instructions: list[Instruction], fee_payer: Keypair, *clients: Keypair) -> str:
        """The client's wire before the cosign: ``clients`` sign their slots,
        the sponsor's fee-payer slot (and any other) stays a placeholder."""
        from solders.message import to_bytes_versioned

        message = MessageV0.try_compile(fee_payer.pubkey(), instructions, [], Hash.from_string(TEST_BLOCKHASH))
        signers = message.header.num_required_signatures
        by_key = {client.pubkey(): client for client in clients}
        signed = to_bytes_versioned(message)
        signatures = [
            by_key[key].sign_message(signed) if key in by_key else Signature.default()
            for key in message.account_keys[:signers]
        ]
        tx = VersionedTransaction.populate(message, signatures)
        return base64.b64encode(bytes(tx)).decode("ascii")

    def _sol(self, source: Pubkey, destination: str, lamports: int) -> Instruction:
        return transfer(
            TransferParams(from_pubkey=source, to_pubkey=Pubkey.from_string(destination), lamports=lamports)
        )

    def _spl(self, authority: Pubkey, owner: str, amount: int) -> Instruction:
        data = bytes([12]) + amount.to_bytes(8, "little") + bytes([6])
        return Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            data,
            [
                AccountMeta(Pubkey.new_unique(), False, True),
                AccountMeta(Pubkey.from_string(USDC_DEVNET), False, False),
                AccountMeta(Pubkey.from_string(_derive_ata(owner, USDC_DEVNET)), False, True),
                AccountMeta(authority, True, False),
            ],
        )

    def test_sol_split_legs_must_share_one_funding_authority(self):
        fee_payer, payer, other = Keypair(), Keypair(), Keypair()
        request, details = self._sponsored(fee_payer, "SOL", 1_000_000)
        mixed = self._unsigned_tx(
            [
                self._sol(payer.pubkey(), TEST_RECIPIENT, 800_000),
                self._sol(other.pubkey(), self.SPLIT_RECIPIENT, 200_000),
            ],
            fee_payer,
        )
        with pytest.raises(PaymentError, match="share one funding authority"):
            _verify_local_transaction_intent(mixed, request, details)

        one = self._unsigned_tx(
            [
                self._sol(payer.pubkey(), TEST_RECIPIENT, 800_000),
                self._sol(payer.pubkey(), self.SPLIT_RECIPIENT, 200_000),
            ],
            fee_payer,
            payer,
        )
        _verify_local_transaction_intent(one, request, details)

    def test_spl_split_legs_must_share_one_funding_authority(self):
        fee_payer, payer, other = Keypair(), Keypair(), Keypair()
        request, details = self._sponsored(fee_payer, USDC_DEVNET, 1_000_000, decimals=6)
        mixed = self._unsigned_tx(
            [
                self._spl(payer.pubkey(), TEST_RECIPIENT, 800_000),
                self._spl(other.pubkey(), self.SPLIT_RECIPIENT, 200_000),
            ],
            fee_payer,
        )
        with pytest.raises(PaymentError, match="share one funding authority"):
            _verify_local_transaction_intent(mixed, request, details)

        one = self._unsigned_tx(
            [
                self._spl(payer.pubkey(), TEST_RECIPIENT, 800_000),
                self._spl(payer.pubkey(), self.SPLIT_RECIPIENT, 200_000),
            ],
            fee_payer,
            payer,
        )
        _verify_local_transaction_intent(one, request, details)

    def test_extra_signer_that_funds_nothing_is_rejected(self):
        fee_payer, payer, extra = Keypair(), Keypair(), Keypair()
        request, details = self._sponsored(fee_payer, "SOL", 1_000_000)
        primary = self._sol(payer.pubkey(), TEST_RECIPIENT, 800_000)
        split = self._sol(payer.pubkey(), self.SPLIT_RECIPIENT, 200_000)
        padded = Instruction(split.program_id, split.data, [*split.accounts, AccountMeta(extra.pubkey(), True, False)])
        tx = self._unsigned_tx([primary, padded], fee_payer)
        with pytest.raises(PaymentError, match="unexpected signer"):
            _verify_local_transaction_intent(tx, request, details)


class TestVerifyRefusesUnauthorizedSignatures:
    """RULINGS SIG1: charge verification itself refuses a transaction whose
    client signature does not verify, or whose signature list is short of
    the required signers, before anything claims, co-signs or sends it. Only
    the server's own fee-payer slot may still be empty before the cosign."""

    AMOUNT = 1_000_000

    def _payment(self, authority: Pubkey) -> Instruction:
        data = bytes([12]) + self.AMOUNT.to_bytes(8, "little") + bytes([6])
        return Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            data,
            [
                AccountMeta(Pubkey.new_unique(), False, True),
                AccountMeta(Pubkey.from_string(USDC_DEVNET), False, False),
                AccountMeta(Pubkey.from_string(_derive_ata(TEST_RECIPIENT, USDC_DEVNET)), False, True),
                AccountMeta(authority, True, False),
            ],
        )

    def _request(self, fee_payer: Keypair | None = None) -> tuple[ChargeRequest, MethodDetails]:
        request = ChargeRequest(amount=str(self.AMOUNT), currency=USDC_DEVNET, recipient=TEST_RECIPIENT)
        details = MethodDetails(
            network="devnet",
            decimals=6,
            fee_payer=fee_payer is not None,
            fee_payer_key=str(fee_payer.pubkey()) if fee_payer is not None else "",
        )
        return request, details

    @staticmethod
    def _b64(tx: VersionedTransaction) -> str:
        return base64.b64encode(bytes(tx)).decode("ascii")

    def _self_paid(self) -> VersionedTransaction:
        payer = Keypair()
        message = MessageV0.try_compile(
            payer.pubkey(), [self._payment(payer.pubkey())], [], Hash.from_string(TEST_BLOCKHASH)
        )
        return VersionedTransaction(message, [payer])

    def _sponsored(self, fee_payer: Keypair) -> VersionedTransaction:
        payer = Keypair()
        message = MessageV0.try_compile(
            fee_payer.pubkey(), [self._payment(payer.pubkey())], [], Hash.from_string(TEST_BLOCKHASH)
        )
        assert message.header.num_required_signatures == 2
        from solders.message import to_bytes_versioned

        client = payer.sign_message(to_bytes_versioned(message))
        return VersionedTransaction.populate(message, [Signature.default(), client])

    def test_signed_self_paid_payment_is_accepted(self):
        request, details = self._request()
        _verify_local_transaction_intent(self._b64(self._self_paid()), request, details)

    def test_forged_client_signature_is_rejected(self):
        tx = self._self_paid()
        forged = VersionedTransaction.populate(tx.message, [Signature(bytes([7]) * 64)])
        request, details = self._request()
        with pytest.raises(PaymentError, match="signature verification failed") as exc:
            _verify_local_transaction_intent(self._b64(forged), request, details)
        assert exc.value.code == "invalid-payload"

    def test_sponsored_payment_with_empty_fee_payer_slot_is_accepted(self):
        fee_payer = Keypair()
        request, details = self._request(fee_payer)
        tx = self._sponsored(fee_payer)
        _verify_local_transaction_intent(
            self._b64(tx), request, details, expected_fee_payer_pubkey=str(fee_payer.pubkey())
        )

    def test_sponsored_forged_client_signature_is_rejected(self):
        fee_payer = Keypair()
        request, details = self._request(fee_payer)
        tx = self._sponsored(fee_payer)
        forged = VersionedTransaction.populate(tx.message, [Signature.default(), Signature(bytes([7]) * 64)])
        with pytest.raises(PaymentError, match="signature verification failed") as exc:
            _verify_local_transaction_intent(
                self._b64(forged), request, details, expected_fee_payer_pubkey=str(fee_payer.pubkey())
            )
        assert exc.value.code == "invalid-payload"

    def test_sponsored_truncated_signature_list_is_rejected(self):
        fee_payer = Keypair()
        request, details = self._request(fee_payer)
        tx = self._sponsored(fee_payer)
        truncated = VersionedTransaction.populate(tx.message, [Signature.default()])
        with pytest.raises(PaymentError, match="signature verification failed") as exc:
            _verify_local_transaction_intent(
                self._b64(truncated), request, details, expected_fee_payer_pubkey=str(fee_payer.pubkey())
            )
        assert exc.value.code == "invalid-payload"

    def test_only_the_server_fee_payer_slot_may_be_empty(self):
        """An unsponsored charge has no server slot: an empty payer slot is
        an unsigned transaction."""
        tx = self._self_paid()
        unsigned = VersionedTransaction.populate(tx.message, [Signature.default()])
        request, details = self._request()
        with pytest.raises(PaymentError, match="signature verification failed"):
            _verify_local_transaction_intent(self._b64(unsigned), request, details)


class TestCoSignSplitBounds:
    """Greptile follow-up: ``_co_sign_with_fee_payer`` MUST validate that
    the fee-payer account index falls inside the required-signers block
    before splicing the signature into the wire transaction. Splicing at
    ``1 + idx * 64`` for an out-of-range index would overwrite message
    bytes and produce a corrupted transaction the cluster rejects
    opaquely.
    """

    async def test_fee_payer_in_readonly_unsigned_block_is_rejected(self):
        from solders.hash import Hash
        from solders.instruction import AccountMeta, Instruction
        from solders.keypair import Keypair
        from solders.pubkey import Pubkey
        from solders.system_program import TransferParams, transfer

        from solana_pay_kit.protocols.mpp.server.charge import _co_sign_with_fee_payer

        # Build a transaction whose only signer is ``real_signer``. Then
        # reference ``rogue_fee_payer.pubkey()`` in a readonly-unsigned
        # account meta. The fee-payer key exists in account_keys but its
        # index lands in the readonly-unsigned region, outside the
        # required-signers block.
        real_signer = Keypair()
        rogue_fee_payer = Keypair()
        recipient = Pubkey.from_string(TEST_RECIPIENT)

        transfer_ix = transfer(
            TransferParams(
                from_pubkey=real_signer.pubkey(),
                to_pubkey=recipient,
                lamports=1000,
            )
        )
        # A second instruction that touches the rogue pubkey as a readonly
        # non-signer account; this places it in the readonly-unsigned
        # block of the compiled message.
        touch_rogue = Instruction(
            Pubkey.from_string(MEMO_PROGRAM),
            b"touch",
            [AccountMeta(rogue_fee_payer.pubkey(), False, False)],
        )

        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(real_signer.pubkey(), [transfer_ix, touch_rogue], [], blockhash)
        transaction = VersionedTransaction(message, [real_signer])
        import base64

        tx_b64 = base64.b64encode(bytes(transaction)).decode("ascii")

        # The rogue pubkey is present in account_keys but its index is >=
        # num_required_signatures (== 1 here). Splicing at that slot would
        # overwrite message bytes.
        with pytest.raises(PaymentError, match="outside the required-signers block"):
            await _co_sign_with_fee_payer(tx_b64, MemorySigner(rogue_fee_payer))

    async def test_fee_payer_at_required_slot_co_signs(self):
        # Positive control: when the fee-payer pubkey IS the first
        # required signer, the splice succeeds. Verifies the new bounds
        # check did not regress the happy path.
        from solders.hash import Hash
        from solders.keypair import Keypair
        from solders.pubkey import Pubkey
        from solders.system_program import TransferParams, transfer

        from solana_pay_kit.protocols.mpp.server.charge import _co_sign_with_fee_payer

        fee_payer = Keypair()
        recipient = Pubkey.from_string(TEST_RECIPIENT)

        ix = transfer(
            TransferParams(
                from_pubkey=fee_payer.pubkey(),
                to_pubkey=recipient,
                lamports=1000,
            )
        )
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(fee_payer.pubkey(), [ix], [], blockhash)
        # Leave the signature slot zeroed so cosign can fill it.
        transaction = VersionedTransaction.populate(message, [Signature.default()])
        import base64

        tx_b64 = base64.b64encode(bytes(transaction)).decode("ascii")

        signed_b64 = await _co_sign_with_fee_payer(tx_b64, MemorySigner(fee_payer))
        # Splice succeeded if the result is decodable and the signature
        # slot is no longer all zeros.
        signed_bytes = base64.b64decode(signed_b64)
        # Skip the 1-byte num_sigs prefix; first 64 bytes after are the
        # fee-payer signature slot.
        assert signed_bytes[1:65] != b"\x00" * 64

    async def test_fee_payer_at_non_zero_signer_slot_is_rejected(self):
        """Greptile follow-up: the fee payer must occupy ``account_keys[0]``.

        A client that places the server's fee-payer pubkey at any other
        required-signer slot (e.g. slot 1) could trick the server into
        producing a signature usable for an unrelated instruction that
        also requires that key. Mirrors the Rust spine's
        ``expected_fee_payer`` invariant.
        """
        from solders.hash import Hash
        from solders.keypair import Keypair
        from solders.pubkey import Pubkey
        from solders.system_program import TransferParams, transfer

        from solana_pay_kit.protocols.mpp.server.charge import _co_sign_with_fee_payer

        # Put a different real signer at slot 0 (the actual fee payer),
        # and reference the server's would-be fee-payer pubkey as the
        # transfer source so it lands in the required-signers block at
        # slot 1.
        real_signer = Keypair()
        rogue_fee_payer = Keypair()
        recipient = Pubkey.from_string(TEST_RECIPIENT)

        ix = transfer(
            TransferParams(
                from_pubkey=rogue_fee_payer.pubkey(),
                to_pubkey=recipient,
                lamports=1000,
            )
        )
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        # payer=real_signer keeps account_keys[0] = real_signer; the
        # transfer source becomes a second required signer at slot 1.
        message = MessageV0.try_compile(real_signer.pubkey(), [ix], [], blockhash)
        transaction = VersionedTransaction(message, [real_signer, rogue_fee_payer])

        import base64

        tx_b64 = base64.b64encode(bytes(transaction)).decode("ascii")

        with pytest.raises(PaymentError, match="must occupy account index 0"):
            await _co_sign_with_fee_payer(tx_b64, MemorySigner(rogue_fee_payer))


class TestComputeBudgetGuard:
    """Compute-budget allowlist parity with Rust / PHP / Ruby.

    SetComputeUnitLimit and SetComputeUnitPrice are the only accepted
    instruction shapes; values must stay at or under the per-instruction
    caps. Mirrors ``validate_compute_budget_instruction`` in
    ``rust/src/server/charge.rs`` and the matching PHP / Ruby validators.
    """

    _COMPUTE_BUDGET = "ComputeBudget111111111111111111111111111111"

    @staticmethod
    def _build_tx_with_compute_budget_data(data: bytes) -> str:
        signer = Keypair()
        instructions = [
            Instruction(Pubkey.from_string(TestComputeBudgetGuard._COMPUTE_BUDGET), data, []),
            transfer(
                TransferParams(
                    from_pubkey=signer.pubkey(),
                    to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                    lamports=1000,
                )
            ),
        ]
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(signer.pubkey(), instructions, [], blockhash)
        transaction = VersionedTransaction(message, [signer])
        import base64

        return base64.b64encode(bytes(transaction)).decode("ascii")

    def test_set_compute_unit_limit_at_cap_is_accepted(self):
        from solana_pay_kit.protocols.mpp.server.charge import (
            MAX_COMPUTE_UNIT_LIMIT,
            _decode_legacy_payment_instructions,
        )

        data = bytes([2]) + MAX_COMPUTE_UNIT_LIMIT.to_bytes(4, "little")
        tx_b64 = self._build_tx_with_compute_budget_data(data)
        # No exception: the transfer is decoded and the compute-budget
        # instruction is silently accepted (not surfaced in the parsed list).
        out = _decode_legacy_payment_instructions(tx_b64)
        assert any(item.get("program") == "system" for item in out)
        assert not any(item.get("programId") == self._COMPUTE_BUDGET for item in out)

    def test_set_compute_unit_limit_over_cap_is_rejected(self):
        from solana_pay_kit.protocols.mpp.server.charge import (
            MAX_COMPUTE_UNIT_LIMIT,
            _decode_legacy_payment_instructions,
        )

        over = MAX_COMPUTE_UNIT_LIMIT + 1
        data = bytes([2]) + over.to_bytes(4, "little")
        tx_b64 = self._build_tx_with_compute_budget_data(data)
        with pytest.raises(PaymentError) as exc:
            _decode_legacy_payment_instructions(tx_b64)
        assert exc.value.code == "compute-budget-cap-exceeded"
        assert str(MAX_COMPUTE_UNIT_LIMIT) in str(exc.value)
        assert str(over) in str(exc.value)

    def test_set_compute_unit_price_over_cap_is_rejected(self):
        from solana_pay_kit.protocols.mpp.server.charge import (
            MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS,
            _decode_legacy_payment_instructions,
        )

        over = MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS + 1
        data = bytes([3]) + over.to_bytes(8, "little")
        tx_b64 = self._build_tx_with_compute_budget_data(data)
        with pytest.raises(PaymentError) as exc:
            _decode_legacy_payment_instructions(tx_b64)
        assert exc.value.code == "compute-budget-cap-exceeded"
        assert str(MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS) in str(exc.value)
        assert str(over) in str(exc.value)

    def test_unknown_compute_budget_discriminator_is_rejected(self):
        from solana_pay_kit.protocols.mpp.server.charge import _decode_legacy_payment_instructions

        # Discriminator 0 (RequestUnits) is no longer a permitted shape
        # in the MPP allowlist; reject as invalid payload.
        data = bytes([0, 0, 0, 0, 0])
        tx_b64 = self._build_tx_with_compute_budget_data(data)
        with pytest.raises(PaymentError) as exc:
            _decode_legacy_payment_instructions(tx_b64)
        assert exc.value.code == "compute-budget-invalid"

    def test_canonical_code_maps_to_payment_invalid(self):
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code

        assert canonical_code("compute-budget-cap-exceeded") == CODE_PAYMENT_INVALID
        assert canonical_code("compute-budget-invalid") == CODE_PAYMENT_INVALID


class TestSplitsCountGuard:
    """Splits-count cap parity with Rust / PHP / Ruby.

    A challenge advertising more than ``MAX_SPLITS`` (8) split recipients
    is rejected before transaction verification so the verifier never
    walks an unbounded ATA list or transfer list. Mirrors the Rust guard
    in ``verify_versioned_transaction_pre_broadcast`` and the matching
    PHP / Ruby counts.
    """

    @staticmethod
    def _make_request_with_n_splits(n: int) -> tuple[ChargeRequest, MethodDetails]:
        request = ChargeRequest(amount="10000", currency="USDC", recipient=TEST_RECIPIENT)
        splits = [Split(recipient=TEST_RECIPIENT, amount="1") for _ in range(n)]
        details = MethodDetails(splits=splits)
        return request, details

    def test_splits_at_cap_is_accepted(self):
        from solana_pay_kit.protocols.mpp.server.charge import MAX_SPLITS, _build_expected_transfers

        request, details = self._make_request_with_n_splits(MAX_SPLITS)
        out = _build_expected_transfers(request, details)
        # primary + 8 splits = 9 entries
        assert len(out) == MAX_SPLITS + 1

    def test_splits_over_cap_is_rejected(self):
        from solana_pay_kit.protocols.mpp.server.charge import MAX_SPLITS, _build_expected_transfers

        observed = MAX_SPLITS + 1
        request, details = self._make_request_with_n_splits(observed)
        with pytest.raises(PaymentError) as exc:
            _build_expected_transfers(request, details)
        assert exc.value.code == "too-many-splits"
        assert str(observed) in str(exc.value)
        assert str(MAX_SPLITS) in str(exc.value)

    def test_canonical_code_maps_to_payment_invalid(self):
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code

        assert canonical_code("too-many-splits") == CODE_PAYMENT_INVALID


class TestInstructionAllowlist:
    """SECURITY: strict no-leftovers allowlist for the fee-payer co-sign path.

    The verifier MUST reject any instruction that is not on the canonical
    allowlist (ComputeBudget, Memo v2 matching an expected memo, System
    Program transfer matching an expected payment transfer, SPL
    transferChecked matching an expected payment transfer, ATA idempotent
    create for a charge-recipient owner). Without this guard a malicious
    client could include the valid payment plus an extra System Program
    transfer FROM the fee payer account TO an attacker, and the server
    would co-sign the entire transaction and DRAIN fee-payer SOL.
    Mirrors ``validate_instruction_allowlist`` in
    ``rust/src/server/charge.rs``.
    """

    AMOUNT_LAMPORTS = 1000
    ATTACKER = "11111111111111111111111111111113"

    def _request_and_details(self) -> tuple[ChargeRequest, MethodDetails]:
        request = ChargeRequest(
            amount=str(self.AMOUNT_LAMPORTS),
            currency="SOL",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(network="devnet")
        return request, details

    def _build_tx(self, instructions: list[Instruction], fee_payer: Keypair) -> str:
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(fee_payer.pubkey(), instructions, [], blockhash)
        transaction = VersionedTransaction(message, [fee_payer])
        import base64

        return base64.b64encode(bytes(transaction)).decode("ascii")

    def test_valid_payment_with_compute_budget_is_accepted(self):
        """Positive control: a charge transaction with a permitted
        ComputeBudget SetComputeUnitLimit alongside the required transfer
        must pass the allowlist."""
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request, details = self._request_and_details()
        compute_budget = Instruction(
            Pubkey.from_string("ComputeBudget111111111111111111111111111111"),
            bytes([2]) + (50_000).to_bytes(4, "little"),
            [],
        )
        payment = transfer(
            TransferParams(
                from_pubkey=fee_payer.pubkey(),
                to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                lamports=self.AMOUNT_LAMPORTS,
            )
        )
        tx_b64 = self._build_tx([compute_budget, payment], fee_payer)
        # Must not raise.
        _verify_local_transaction_intent(tx_b64, request, details)

    def test_valid_payment_with_extra_system_transfer_to_attacker_is_rejected(self):
        """SECURITY: an attacker tacks an extra System Program transfer
        onto the valid payment. The transfer pulls fee-payer SOL to an
        attacker address. Without the allowlist this would be co-signed
        and broadcast, draining the fee payer. MUST be rejected with
        the canonical ``payment_invalid`` code before co-sign."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request, details = self._request_and_details()
        payment = transfer(
            TransferParams(
                from_pubkey=fee_payer.pubkey(),
                to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                lamports=self.AMOUNT_LAMPORTS,
            )
        )
        drain = transfer(
            TransferParams(
                from_pubkey=fee_payer.pubkey(),
                to_pubkey=Pubkey.from_string(self.ATTACKER),
                lamports=999_999_999,
            )
        )
        tx_b64 = self._build_tx([payment, drain], fee_payer)
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(tx_b64, request, details)
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID
        assert "unexpected" in str(exc.value).lower()

    def test_valid_payment_with_extra_spl_transfer_is_rejected(self):
        """SECURITY: an attacker includes the valid SOL payment plus an
        SPL Token transfer instruction. The native-SOL allowlist must
        reject any Token Program instruction since a native-SOL charge
        never legitimately carries one."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request, details = self._request_and_details()
        payment = transfer(
            TransferParams(
                from_pubkey=fee_payer.pubkey(),
                to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                lamports=self.AMOUNT_LAMPORTS,
            )
        )
        # Crafted SPL transferChecked targeting an attacker mint.
        attacker_mint = Pubkey.new_unique()
        attacker_dest = Pubkey.new_unique()
        spl_drain = Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            bytes([12]) + (1).to_bytes(8, "little") + bytes([6]),
            [
                AccountMeta(Pubkey.new_unique(), False, True),
                AccountMeta(attacker_mint, False, False),
                AccountMeta(attacker_dest, False, True),
                AccountMeta(fee_payer.pubkey(), True, False),
            ],
        )
        tx_b64 = self._build_tx([payment, spl_drain], fee_payer)
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(tx_b64, request, details)
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID

    def test_valid_payment_with_unknown_program_is_rejected(self):
        """SECURITY: an arbitrary BPF program invocation alongside the
        valid payment is not on the allowlist and must be rejected."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request, details = self._request_and_details()
        payment = transfer(
            TransferParams(
                from_pubkey=fee_payer.pubkey(),
                to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                lamports=self.AMOUNT_LAMPORTS,
            )
        )
        unknown = Instruction(Pubkey.new_unique(), b"\x00", [])
        tx_b64 = self._build_tx([payment, unknown], fee_payer)
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(tx_b64, request, details)
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID
        assert "unexpected" in str(exc.value).lower()

    def test_valid_payment_with_memo_v1_is_rejected(self):
        """L2 lock parity: memo v1 is rejected even when the v2 verifier
        would otherwise let extra memos slip past as unmatched."""
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request, details = self._request_and_details()
        payment = transfer(
            TransferParams(
                from_pubkey=fee_payer.pubkey(),
                to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                lamports=self.AMOUNT_LAMPORTS,
            )
        )
        memo_v1 = Instruction(
            Pubkey.from_string("Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo"),
            b"hi",
            [],
        )
        tx_b64 = self._build_tx([payment, memo_v1], fee_payer)
        with pytest.raises(PaymentError, match="memo v1"):
            _verify_local_transaction_intent(tx_b64, request, details)

    def test_valid_spl_payment_with_ata_create_for_required_split_is_accepted(self):
        """Positive control: SPL payment can legitimately include an
        idempotent ATA create for a SPLIT recipient that declared
        ``ataCreationRequired=true``. Mirrors Rust spine policy:
        ``allowed_ata_owners`` is the set of required-split owners; the
        primary recipient is never in that set.
        """
        from solana_pay_kit._paycore.solana import (
            ASSOCIATED_TOKEN_PROGRAM,
            Split,
        )
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        split_recipient = "8wXtPeU6557ETkp9WHFY1n1EcU6NxDvbAggHGsMYiHsB"
        request = ChargeRequest(
            amount="1000000",
            currency="USDC",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(
            network="devnet",
            token_program=TOKEN_PROGRAM,
            decimals=6,
            splits=[
                Split(
                    recipient=split_recipient,
                    amount="100000",
                    ata_creation_required=True,
                ),
            ],
        )
        mint = USDC_DEVNET
        recipient_ata = _derive_ata(TEST_RECIPIENT, mint, TOKEN_PROGRAM)
        split_ata = _derive_ata(split_recipient, mint, TOKEN_PROGRAM)
        # Idempotent ATA create for the REQUIRED SPLIT recipient.
        ata_create = Instruction(
            Pubkey.from_string(ASSOCIATED_TOKEN_PROGRAM),
            b"\x01",
            [
                AccountMeta(fee_payer.pubkey(), True, True),
                AccountMeta(Pubkey.from_string(split_ata), False, True),
                AccountMeta(Pubkey.from_string(split_recipient), False, False),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string("11111111111111111111111111111111"), False, False),
                AccountMeta(Pubkey.from_string(TOKEN_PROGRAM), False, False),
            ],
        )
        # SPL transfer covering the primary leg.
        source = Pubkey.new_unique()
        spl_primary = bytes([12]) + (900_000).to_bytes(8, "little") + bytes([6])
        primary_transfer = Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            spl_primary,
            [
                AccountMeta(source, False, True),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string(recipient_ata), False, True),
                AccountMeta(fee_payer.pubkey(), True, False),
            ],
        )
        # SPL transfer covering the split leg.
        spl_split = bytes([12]) + (100_000).to_bytes(8, "little") + bytes([6])
        split_transfer = Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            spl_split,
            [
                AccountMeta(source, False, True),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string(split_ata), False, True),
                AccountMeta(fee_payer.pubkey(), True, False),
            ],
        )
        tx_b64 = self._build_tx([ata_create, primary_transfer, split_transfer], fee_payer)
        # Must not raise.
        _verify_local_transaction_intent(tx_b64, request, details)

    def test_missing_required_ata_create_is_rejected(self):
        """SECURITY: a split flagged ``ataCreationRequired=true`` whose
        create-ATA-idempotent instruction is omitted must be rejected.

        Mirrors rust ``validate_instruction_allowlist`` tail
        (server/charge.rs:1362-1368): the required-ATA-owner set must be fully
        covered by create-ATA instructions. Without the enforcement a sponsored
        credential that drops the demanded create is cosigned and broadcast,
        under-creating the recipient ATA. Same transaction as the positive
        control above MINUS the ata_create instruction.
        """
        from solana_pay_kit._paycore.solana import Split
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        split_recipient = "8wXtPeU6557ETkp9WHFY1n1EcU6NxDvbAggHGsMYiHsB"
        request = ChargeRequest(amount="1000000", currency="USDC", recipient=TEST_RECIPIENT)
        details = MethodDetails(
            network="devnet",
            token_program=TOKEN_PROGRAM,
            decimals=6,
            splits=[Split(recipient=split_recipient, amount="100000", ata_creation_required=True)],
        )
        mint = USDC_DEVNET
        recipient_ata = _derive_ata(TEST_RECIPIENT, mint, TOKEN_PROGRAM)
        split_ata = _derive_ata(split_recipient, mint, TOKEN_PROGRAM)
        source = Pubkey.new_unique()
        primary_transfer = Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            bytes([12]) + (900_000).to_bytes(8, "little") + bytes([6]),
            [
                AccountMeta(source, False, True),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string(recipient_ata), False, True),
                AccountMeta(fee_payer.pubkey(), True, False),
            ],
        )
        split_transfer = Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            bytes([12]) + (100_000).to_bytes(8, "little") + bytes([6]),
            [
                AccountMeta(source, False, True),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string(split_ata), False, True),
                AccountMeta(fee_payer.pubkey(), True, False),
            ],
        )
        # NOTE: the demanded create-ATA for the required split is intentionally absent.
        tx_b64 = self._build_tx([primary_transfer, split_transfer], fee_payer)
        with pytest.raises(PaymentError, match="missing required ATA creation"):
            _verify_local_transaction_intent(tx_b64, request, details)

    def test_ata_create_for_primary_recipient_is_rejected(self):
        """SECURITY: even the top-level recipient is NOT a valid ATA-create
        owner under fee-payer sponsorship. Only splits with
        ``ataCreationRequired=true`` are allowed (Rust spine policy).
        Without this, a malicious client could get the fee payer to spend
        SOL on rent for a primary-recipient ATA the route did not authorize.
        """
        from solana_pay_kit._paycore.solana import ASSOCIATED_TOKEN_PROGRAM
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request = ChargeRequest(
            amount="1000000",
            currency="USDC",
            recipient=TEST_RECIPIENT,
        )
        # No splits, no ataCreationRequired -> allowed_ata_owners empty.
        details = MethodDetails(network="devnet", token_program=TOKEN_PROGRAM, decimals=6)
        mint = USDC_DEVNET
        recipient_ata = _derive_ata(TEST_RECIPIENT, mint, TOKEN_PROGRAM)
        ata_create = Instruction(
            Pubkey.from_string(ASSOCIATED_TOKEN_PROGRAM),
            b"\x01",
            [
                AccountMeta(fee_payer.pubkey(), True, True),
                AccountMeta(Pubkey.from_string(recipient_ata), False, True),
                AccountMeta(Pubkey.from_string(TEST_RECIPIENT), False, False),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string("11111111111111111111111111111111"), False, False),
                AccountMeta(Pubkey.from_string(TOKEN_PROGRAM), False, False),
            ],
        )
        source = Pubkey.new_unique()
        spl_data = bytes([12]) + (1_000_000).to_bytes(8, "little") + bytes([6])
        spl_transfer = Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            spl_data,
            [
                AccountMeta(source, False, True),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string(recipient_ata), False, True),
                AccountMeta(fee_payer.pubkey(), True, False),
            ],
        )
        tx_b64 = self._build_tx([ata_create, spl_transfer], fee_payer)
        with pytest.raises(PaymentError, match="not authorized"):
            _verify_local_transaction_intent(tx_b64, request, details)

    def test_ata_create_for_attacker_owner_is_rejected(self):
        """SECURITY: an ATA create for an owner that is NOT a charge
        recipient must be rejected so the attacker cannot get the fee
        payer to fund an arbitrary ATA rent."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit._paycore.solana import ASSOCIATED_TOKEN_PROGRAM
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request = ChargeRequest(
            amount="1000000",
            currency="USDC",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(network="devnet", token_program=TOKEN_PROGRAM, decimals=6)
        mint = USDC_DEVNET
        # ATA create for attacker owner.
        attacker_ata = _derive_ata(self.ATTACKER, mint, TOKEN_PROGRAM)
        ata_create = Instruction(
            Pubkey.from_string(ASSOCIATED_TOKEN_PROGRAM),
            b"\x01",
            [
                AccountMeta(fee_payer.pubkey(), True, True),
                AccountMeta(Pubkey.from_string(attacker_ata), False, True),
                AccountMeta(Pubkey.from_string(self.ATTACKER), False, False),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string("11111111111111111111111111111111"), False, False),
                AccountMeta(Pubkey.from_string(TOKEN_PROGRAM), False, False),
            ],
        )
        # Required transfer to actual recipient.
        recipient_ata = _derive_ata(TEST_RECIPIENT, mint, TOKEN_PROGRAM)
        source = Pubkey.new_unique()
        spl_data = bytes([12]) + (1_000_000).to_bytes(8, "little") + bytes([6])
        spl_transfer = Instruction(
            Pubkey.from_string(TOKEN_PROGRAM),
            spl_data,
            [
                AccountMeta(source, False, True),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string(recipient_ata), False, True),
                AccountMeta(fee_payer.pubkey(), True, False),
            ],
        )
        tx_b64 = self._build_tx([ata_create, spl_transfer], fee_payer)
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(tx_b64, request, details)
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID


class TestFeePayerSourceDrainProtection:
    """SECURITY: when methodDetails.feePayer is true, neither the System
    Program transfer branch nor the SPL transferChecked branch may accept
    an instruction that sources lamports / tokens from the configured
    fee-payer. Mirrors the rust spine ``verify_sol_transfer_instructions``
    and ``verify_spl_transfer_instructions`` fee-payer source checks.

    Without these guards, a malicious client whose challenge advertised
    feePayer=true could craft a payment whose transfer is funded by the
    fee-payer itself; the allowlist would pass (correct destination,
    correct amount, correct mint) and the server would co-sign, draining
    the fee-payer balance.
    """

    AMOUNT = 1_000_000
    PYUSD_DEVNET_MINT = "CXk2AMBfi3TwaEL2468s6zP8xq9NxTXjp9gjMgzeUynM"

    def _build_tx(self, instructions: list[Instruction], fee_payer: Keypair) -> str:
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(fee_payer.pubkey(), instructions, [], blockhash)
        transaction = VersionedTransaction(message, [fee_payer])
        import base64

        return base64.b64encode(bytes(transaction)).decode("ascii")

    def _spl_transfer_checked(
        self,
        source_ata: str,
        mint: str,
        destination_ata: str,
        authority: Pubkey,
        amount: int,
        decimals: int,
        token_program: str,
    ) -> Instruction:
        data = bytes([12]) + amount.to_bytes(8, "little") + bytes([decimals])
        return Instruction(
            Pubkey.from_string(token_program),
            data,
            [
                AccountMeta(Pubkey.from_string(source_ata), False, True),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string(destination_ata), False, True),
                AccountMeta(authority, True, False),
            ],
        )

    def test_sol_drain_with_fee_payer_as_source_is_rejected(self):
        """SECURITY: SOL transfer FROM the configured fee-payer TO the
        recipient matches destination + amount, but the source IS the
        fee-payer; the server would otherwise co-sign and drain fee-payer
        SOL beyond the network fee. MUST be rejected with payment_invalid."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request = ChargeRequest(
            amount="1000",
            currency="SOL",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(
            network="devnet",
            fee_payer=True,
            fee_payer_key=str(fee_payer.pubkey()),
        )
        drain_payment = transfer(
            TransferParams(
                from_pubkey=fee_payer.pubkey(),
                to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                lamports=1000,
            )
        )
        tx_b64 = self._build_tx([drain_payment], fee_payer)
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(tx_b64, request, details)
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID
        assert "fee payer" in str(exc.value).lower()

    def test_spl_drain_with_fee_payer_ata_as_source_is_rejected(self):
        """SECURITY: SPL transferChecked from the fee-payer's ATA to the
        recipient ATA with fee-payer as authority. Without the source-ATA
        check the allowlist accepts the transfer (correct mint, amount,
        destination), the server co-signs, and the fee-payer's token
        balance is drained. MUST be rejected with payment_invalid."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request = ChargeRequest(
            amount=str(self.AMOUNT),
            currency="USDC",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(
            network="devnet",
            token_program=TOKEN_PROGRAM,
            decimals=6,
            fee_payer=True,
            fee_payer_key=str(fee_payer.pubkey()),
        )
        mint = USDC_DEVNET
        recipient_ata = _derive_ata(TEST_RECIPIENT, mint, TOKEN_PROGRAM)
        fee_payer_ata = _derive_ata(str(fee_payer.pubkey()), mint, TOKEN_PROGRAM)
        drain = self._spl_transfer_checked(
            source_ata=fee_payer_ata,
            mint=mint,
            destination_ata=recipient_ata,
            authority=fee_payer.pubkey(),
            amount=self.AMOUNT,
            decimals=6,
            token_program=TOKEN_PROGRAM,
        )
        tx_b64 = self._build_tx([drain], fee_payer)
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(tx_b64, request, details)
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID
        assert "fee payer" in str(exc.value).lower()

    def test_spl_token_2022_drain_with_fee_payer_ata_as_source_is_rejected(self):
        """SECURITY: same drain shape on the Token-2022 program id (PYUSD
        devnet mint, derived under TOKEN_2022_PROGRAM). The fee-payer
        source check must hold for both token program ids."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        request = ChargeRequest(
            amount=str(self.AMOUNT),
            currency="PYUSD",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(
            network="devnet",
            token_program=TOKEN_2022_PROGRAM,
            decimals=6,
            fee_payer=True,
            fee_payer_key=str(fee_payer.pubkey()),
        )
        mint = self.PYUSD_DEVNET_MINT
        recipient_ata = _derive_ata(TEST_RECIPIENT, mint, TOKEN_2022_PROGRAM)
        fee_payer_ata = _derive_ata(str(fee_payer.pubkey()), mint, TOKEN_2022_PROGRAM)
        drain = self._spl_transfer_checked(
            source_ata=fee_payer_ata,
            mint=mint,
            destination_ata=recipient_ata,
            authority=fee_payer.pubkey(),
            amount=self.AMOUNT,
            decimals=6,
            token_program=TOKEN_2022_PROGRAM,
        )
        tx_b64 = self._build_tx([drain], fee_payer)
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(tx_b64, request, details)
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID
        assert "fee payer" in str(exc.value).lower()

    def test_legitimate_spl_payment_with_fee_payer_cosign_is_accepted(self):
        """Positive control: a legitimate SPL payment with the fee-payer
        co-signing for network fees but the transfer authority and source
        ATA owned by a separate sender keypair MUST be accepted. The
        fee-payer source check must not over-block legitimate co-sign
        transfers."""
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        fee_payer = Keypair()
        sender = Keypair()
        request = ChargeRequest(
            amount=str(self.AMOUNT),
            currency="USDC",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(
            network="devnet",
            token_program=TOKEN_PROGRAM,
            decimals=6,
            fee_payer=True,
            fee_payer_key=str(fee_payer.pubkey()),
        )
        mint = USDC_DEVNET
        recipient_ata = _derive_ata(TEST_RECIPIENT, mint, TOKEN_PROGRAM)
        sender_ata = _derive_ata(str(sender.pubkey()), mint, TOKEN_PROGRAM)
        legit = self._spl_transfer_checked(
            source_ata=sender_ata,
            mint=mint,
            destination_ata=recipient_ata,
            authority=sender.pubkey(),
            amount=self.AMOUNT,
            decimals=6,
            token_program=TOKEN_PROGRAM,
        )
        # Build with fee_payer as the tx fee-payer; sender co-signs the
        # SPL authority slot.
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(fee_payer.pubkey(), [legit], [], blockhash)
        transaction = VersionedTransaction(message, [fee_payer, sender])
        import base64

        tx_b64 = base64.b64encode(bytes(transaction)).decode("ascii")
        # Must not raise.
        _verify_local_transaction_intent(tx_b64, request, details)


class TestFeePayerPubkeySourceOfTruth:
    """SECURITY: the fee-payer pubkey used to detect drain attempts in the
    allowlist MUST come from the server-side signing context, NOT from
    client-echoed ``methodDetails.feePayerKey``. A malicious client can set
    the echoed key to an attacker-controlled pubkey, which would let the
    drain-detection check compare against the wrong pubkey while the real
    server keypair still signs and broadcasts the transfer.

    Mirrors the rust ``expected_fee_payer`` invariant: the server is the
    sole source of truth for which key it intends to sign with.
    """

    AMOUNT = 1_000_000

    def _build_tx(self, instructions: list[Instruction], fee_payer: Keypair) -> str:
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(fee_payer.pubkey(), instructions, [], blockhash)
        transaction = VersionedTransaction(message, [fee_payer])
        import base64

        return base64.b64encode(bytes(transaction)).decode("ascii")

    def _spl_transfer_checked(
        self,
        source_ata: str,
        mint: str,
        destination_ata: str,
        authority: Pubkey,
        amount: int,
        decimals: int,
        token_program: str,
    ) -> Instruction:
        data = bytes([12]) + amount.to_bytes(8, "little") + bytes([decimals])
        return Instruction(
            Pubkey.from_string(token_program),
            data,
            [
                AccountMeta(Pubkey.from_string(source_ata), False, True),
                AccountMeta(Pubkey.from_string(mint), False, False),
                AccountMeta(Pubkey.from_string(destination_ata), False, True),
                AccountMeta(authority, True, False),
            ],
        )

    def test_sol_drain_with_tampered_echoed_fee_payer_key_is_rejected(self):
        """Attack: client echoes ``methodDetails.feePayerKey = ATTACKER``
        but the real server fee-payer signer is SERVER. The malicious
        transaction sources lamports FROM SERVER. Without the server-context
        fix the allowlist compares the source against ATTACKER, finds no
        match, and lets the transfer through; the server then co-signs
        and drains itself. MUST be rejected with payment_invalid."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        server_fee_payer = Keypair()
        attacker = Keypair()
        request = ChargeRequest(
            amount="1000",
            currency="SOL",
            recipient=TEST_RECIPIENT,
        )
        # Client-echoed key points at the attacker, not at the real server.
        details = MethodDetails(
            network="devnet",
            fee_payer=True,
            fee_payer_key=str(attacker.pubkey()),
        )
        drain_payment = transfer(
            TransferParams(
                from_pubkey=server_fee_payer.pubkey(),
                to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                lamports=1000,
            )
        )
        tx_b64 = self._build_tx([drain_payment], server_fee_payer)
        # Server threads its own pubkey; the mismatch check fires first.
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(
                tx_b64,
                request,
                details,
                expected_fee_payer_pubkey=str(server_fee_payer.pubkey()),
            )
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID

    def test_spl_drain_with_tampered_echoed_fee_payer_key_is_rejected(self):
        """SPL variant: client echoes a bogus fee-payer key, the drain
        transfer is sourced from the real server fee-payer's ATA. MUST
        be rejected with payment_invalid."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        server_fee_payer = Keypair()
        attacker = Keypair()
        request = ChargeRequest(
            amount=str(self.AMOUNT),
            currency="USDC",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(
            network="devnet",
            token_program=TOKEN_PROGRAM,
            decimals=6,
            fee_payer=True,
            fee_payer_key=str(attacker.pubkey()),
        )
        mint = USDC_DEVNET
        recipient_ata = _derive_ata(TEST_RECIPIENT, mint, TOKEN_PROGRAM)
        server_fee_payer_ata = _derive_ata(str(server_fee_payer.pubkey()), mint, TOKEN_PROGRAM)
        drain = self._spl_transfer_checked(
            source_ata=server_fee_payer_ata,
            mint=mint,
            destination_ata=recipient_ata,
            authority=server_fee_payer.pubkey(),
            amount=self.AMOUNT,
            decimals=6,
            token_program=TOKEN_PROGRAM,
        )
        tx_b64 = self._build_tx([drain], server_fee_payer)
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(
                tx_b64,
                request,
                details,
                expected_fee_payer_pubkey=str(server_fee_payer.pubkey()),
            )
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID

    def test_echoed_fee_payer_key_mismatch_with_server_signer_is_rejected(self):
        """Pre-allowlist sanity check: when both ``details.fee_payer`` is
        true AND an echoed ``fee_payer_key`` is present AND a server
        signer pubkey is threaded, a mismatch MUST be rejected with the
        canonical ``payment_invalid`` code so a tampered echoed key cannot
        slip through even if the rest of the transaction happens to be
        well-formed."""
        from solana_pay_kit._paycore.errors import CODE_PAYMENT_INVALID, canonical_code
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        server_fee_payer = Keypair()
        attacker = Keypair()
        request = ChargeRequest(
            amount="1000",
            currency="SOL",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(
            network="devnet",
            fee_payer=True,
            fee_payer_key=str(attacker.pubkey()),
        )
        # A perfectly well-formed payment from a third-party sender.
        sender = Keypair()
        payment = transfer(
            TransferParams(
                from_pubkey=sender.pubkey(),
                to_pubkey=Pubkey.from_string(TEST_RECIPIENT),
                lamports=1000,
            )
        )
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(server_fee_payer.pubkey(), [payment], [], blockhash)
        transaction = VersionedTransaction(message, [server_fee_payer, sender])
        import base64

        tx_b64 = base64.b64encode(bytes(transaction)).decode("ascii")
        with pytest.raises(PaymentError) as exc:
            _verify_local_transaction_intent(
                tx_b64,
                request,
                details,
                expected_fee_payer_pubkey=str(server_fee_payer.pubkey()),
            )
        assert canonical_code(exc.value.code) == CODE_PAYMENT_INVALID
        assert "feepayerkey" in str(exc.value).lower() or "fee-payer" in str(exc.value).lower()

    def test_legitimate_payment_with_matching_echoed_and_server_keys_is_accepted(self):
        """Positive control: client echoes the correct server fee-payer
        pubkey, transaction is well-formed with a third-party sender.
        Must not raise."""
        from solana_pay_kit.protocols.mpp.server.charge import _verify_local_transaction_intent

        server_fee_payer = Keypair()
        sender = Keypair()
        request = ChargeRequest(
            amount=str(self.AMOUNT),
            currency="USDC",
            recipient=TEST_RECIPIENT,
        )
        details = MethodDetails(
            network="devnet",
            token_program=TOKEN_PROGRAM,
            decimals=6,
            fee_payer=True,
            fee_payer_key=str(server_fee_payer.pubkey()),
        )
        mint = USDC_DEVNET
        recipient_ata = _derive_ata(TEST_RECIPIENT, mint, TOKEN_PROGRAM)
        sender_ata = _derive_ata(str(sender.pubkey()), mint, TOKEN_PROGRAM)
        legit = self._spl_transfer_checked(
            source_ata=sender_ata,
            mint=mint,
            destination_ata=recipient_ata,
            authority=sender.pubkey(),
            amount=self.AMOUNT,
            decimals=6,
            token_program=TOKEN_PROGRAM,
        )
        blockhash = Hash.from_string(TEST_BLOCKHASH)
        message = MessageV0.try_compile(server_fee_payer.pubkey(), [legit], [], blockhash)
        transaction = VersionedTransaction(message, [server_fee_payer, sender])
        import base64

        tx_b64 = base64.b64encode(bytes(transaction)).decode("ascii")
        _verify_local_transaction_intent(
            tx_b64,
            request,
            details,
            expected_fee_payer_pubkey=str(server_fee_payer.pubkey()),
        )


class TestAuditServerConfigGuards:
    """Boot-time config guards: #24 secret length, #15 realm, #37 network."""

    def _base(self, **overrides: Any) -> Config:
        # Annotated so pyright doesn't widen the heterogeneous literals to a
        # union and then reject every Config(**kwargs) parameter.
        kwargs: dict[str, Any] = dict(
            recipient=TEST_RECIPIENT,
            currency="USDC",
            decimals=6,
            network="devnet",
            secret_key=TEST_SECRET,
            store=MemoryStore(),
        )
        kwargs.update(overrides)
        return Config(**kwargs)

    def test_rejects_short_secret_key(self):
        with pytest.raises(PaymentError, match="at least 32 bytes"):
            Mpp(self._base(secret_key="too-short"))

    def test_rejects_short_env_secret_key(self, monkeypatch: pytest.MonkeyPatch):
        # Audit #24: the env-var path must apply the same floor.
        monkeypatch.setenv("MPP_SECRET_KEY", "x")
        with pytest.raises(PaymentError, match="at least 32 bytes"):
            Mpp(self._base(secret_key=""))

    def test_accepts_secret_key_at_minimum(self):
        Mpp(self._base(secret_key="a" * 32))  # exactly 32 bytes

    def test_rejects_explicit_empty_realm(self):
        with pytest.raises(PaymentError, match="realm must not be empty"):
            Mpp(self._base(realm=""))

    def test_default_realm_is_derived(self):
        from solana_pay_kit._paycore.solana import derive_default_realm

        mpp = Mpp(self._base())
        assert mpp.realm == derive_default_realm(TEST_RECIPIENT)

    def test_explicit_realm_used_verbatim(self):
        mpp = Mpp(self._base(realm="Acme API"))
        assert mpp.realm == "Acme API"

    def test_rejects_unknown_network(self):
        with pytest.raises(PaymentError, match="unknown network"):
            Mpp(self._base(network="testnet"))

    def test_rejects_mainnet_beta_is_canonicalized(self):
        # mainnet-beta is accepted (alias) and canonicalized.
        mpp = Mpp(self._base(network="mainnet-beta", currency="USDC"))
        assert mpp._network == "mainnet"


class TestAuditPushModeOptIn:
    """Audit #5: push (type=signature) is rejected unless opted in."""

    def _mpp(self, accept_push: bool):
        return Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="SOL",
                decimals=9,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=FakeRPC(tx={"meta": {"err": None}, "version": 0, "transaction": {"message": {"instructions": []}}}),
                store=MemoryStore(),
                accept_push_mode=accept_push,
            )
        )

    async def test_push_rejected_by_default(self):
        mpp = self._mpp(accept_push=False)
        challenge = mpp.charge("0.000001")
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={"type": "signature", "signature": VALID_SIGNATURE},
        )
        with pytest.raises(PaymentError, match="push mode"):
            await _verify(mpp, credential, challenge)

    @pytest.mark.parametrize("policy", PUSH_POLICIES, ids=[policy["name"] for policy in PUSH_POLICIES])
    async def test_only_explicit_opt_in_accepts_a_signature(self, policy):
        # Shared with the TypeScript and Ruby servers (RULINGS C7).
        rpc = CountingRPC()
        flags = {"accept_push_mode": policy["acceptPushMode"]} if "acceptPushMode" in policy else {}
        store = MemoryStore()
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="SOL",
                decimals=9,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=store,
                **flags,
            )
        )
        challenge = mpp.charge("0.000001")
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={"type": "signature", "signature": VALID_SIGNATURE},
        )

        with pytest.raises(PaymentError) as rejected:
            await _verify(mpp, credential, challenge)

        refused_by_policy = "push mode) credentials are not accepted" in str(rejected.value)
        assert refused_by_policy is not policy["allowed"]
        assert (rpc.get_transaction_calls > 0) is policy["allowed"]
        assert await store.get(consumed_signature_key(VALID_SIGNATURE)) is None


class TestSignatureReportedVersion:
    """Push-mode parity with Rust ``core::tx::check_reported_version``: the
    node returns whatever ``maxSupportedTransactionVersion`` allows, so the
    server polices the reported ``version`` itself, before the signature is
    consumed, with the same policy the decode boundary applies to transaction
    bytes: legacy is accepted as version 0, a missing version is refused.
    """

    @staticmethod
    def _sol_tx(**overrides: Any) -> dict[str, Any]:
        tx: dict[str, Any] = {
            "meta": {"err": None},
            "version": 0,
            "transaction": {
                "message": {
                    "instructions": [
                        {
                            "program": "system",
                            "parsed": {"type": "transfer", "info": {"destination": TEST_RECIPIENT, "lamports": "1000"}},
                        }
                    ]
                }
            },
        }
        tx.update(overrides)
        return tx

    def _mpp(self, tx: dict[str, Any]) -> tuple[Mpp, FakeRPC]:
        rpc = FakeRPC(tx=tx)
        mpp = Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="SOL",
                decimals=9,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=rpc,
                store=MemoryStore(),
                accept_push_mode=True,
            )
        )
        return mpp, rpc

    @staticmethod
    def _credential(mpp: Mpp):
        challenge = mpp.charge("0.000001")
        credential = PaymentCredential(
            challenge=challenge.to_echo(),
            payload={"type": "signature", "signature": VALID_SIGNATURE},
        )
        return credential, challenge

    async def test_legacy_reported_version_accepted(self):
        # A pre-cutover client's landed legacy transaction settles like v0.
        mpp, _rpc = self._mpp(self._sol_tx(version="legacy"))
        credential, challenge = self._credential(mpp)
        receipt = await _verify(mpp, credential, challenge)
        assert receipt.is_success()
        assert receipt.reference == VALID_SIGNATURE

    async def test_missing_reported_version_rejected(self):
        tx = self._sol_tx()
        del tx["version"]
        mpp, _rpc = self._mpp(tx)
        credential, challenge = self._credential(mpp)
        with pytest.raises(PaymentError) as exc:
            await _verify(mpp, credential, challenge)
        assert str(exc.value) == TRANSACTION_VERSION_NOT_REPORTED
        assert exc.value.code == "invalid-payload"

    async def test_unknown_reported_version_rejected(self):
        mpp, _rpc = self._mpp(self._sol_tx(version=7))
        credential, challenge = self._credential(mpp)
        with pytest.raises(PaymentError, match="transaction version 7 is not accepted") as exc:
            await _verify(mpp, credential, challenge)
        assert exc.value.code == "invalid-payload"

    async def test_v0_reported_version_accepted(self):
        mpp, _rpc = self._mpp(self._sol_tx(version=0))
        credential, challenge = self._credential(mpp)
        receipt = await _verify(mpp, credential, challenge)
        assert receipt.is_success()
        assert receipt.reference == VALID_SIGNATURE


class TestAuditSplitIssuanceGuards:
    """Audit #21 / #38: split validation and primary-in-splits at issuance."""

    def _mpp(self, fee_payer_signer=None):
        return Mpp(
            Config(
                recipient=TEST_RECIPIENT,
                currency="USDC",
                decimals=6,
                network="devnet",
                secret_key=TEST_SECRET,
                rpc=FakeRPC(),
                store=MemoryStore(),
                fee_payer_signer=fee_payer_signer,
            )
        )

    def test_rejects_invalid_split_recipient_at_issuance(self):
        mpp = self._mpp()
        with pytest.raises(PaymentError, match="not a valid pubkey"):
            mpp.charge_with_options("1.00", ChargeOptions(splits=[{"recipient": "bogus", "amount": "1000"}]))

    def test_rejects_duplicate_split_recipient_at_issuance(self):
        mpp = self._mpp()
        r = str(Pubkey.new_unique())
        with pytest.raises(PaymentError, match="duplicate"):
            mpp.charge_with_options(
                "1.00",
                ChargeOptions(splits=[{"recipient": r, "amount": "1"}, {"recipient": r, "amount": "2"}]),
            )

    def test_rejects_primary_recipient_split_with_ata_creation_when_fee_sponsored(self):
        signer = Keypair()
        mpp = self._mpp(fee_payer_signer=MemorySigner(signer))
        with pytest.raises(PaymentError, match="primary recipient"):
            mpp.charge_with_options(
                "1.00",
                ChargeOptions(splits=[{"recipient": TEST_RECIPIENT, "amount": "1000", "ataCreationRequired": True}]),
            )

    def test_allows_primary_recipient_split_without_ata_creation(self):
        signer = Keypair()
        mpp = self._mpp(fee_payer_signer=MemorySigner(signer))
        # Same recipient as primary, but no ataCreationRequired -> legitimate.
        challenge = mpp.charge_with_options(
            "1.00",
            ChargeOptions(splits=[{"recipient": TEST_RECIPIENT, "amount": "1000"}]),
        )
        assert challenge.id


class TestAuditFeeSponsoredComputeCap:
    """Audit #25: tight compute-unit-price cap when fee-sponsored."""

    def test_fee_sponsored_under_tight_cap_passes(self):
        from solana_pay_kit.protocols.mpp.server.charge import (
            MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED,
            _validate_compute_budget_instruction,
        )

        data = bytes([3]) + MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED.to_bytes(8, "little")
        _validate_compute_budget_instruction(data, 0, fee_sponsored=True)  # at cap, ok

    def test_fee_sponsored_above_tight_cap_rejected(self):
        from solana_pay_kit.protocols.mpp.server.charge import (
            MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED,
            _validate_compute_budget_instruction,
        )

        over = MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED + 1
        data = bytes([3]) + over.to_bytes(8, "little")
        with pytest.raises(PaymentError) as exc:
            _validate_compute_budget_instruction(data, 0, fee_sponsored=True)
        assert exc.value.code == "compute-budget-cap-exceeded"

    def test_client_paid_above_tight_cap_passes(self):
        # Regression: the tight cap MUST NOT apply when the client pays.
        from solana_pay_kit.protocols.mpp.server.charge import (
            MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED,
            _validate_compute_budget_instruction,
        )

        price = MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED + 1
        data = bytes([3]) + price.to_bytes(8, "little")
        _validate_compute_budget_instruction(data, 0, fee_sponsored=False)  # general cap applies


class CountingRPC(FakeRPC):
    """A FakeRPC that counts transaction lookups: a refused push credential
    must be rejected before the server asks the chain for its transaction."""

    def __init__(self):
        super().__init__(tx={"meta": {"err": None}, "version": 0, "transaction": {"message": {"instructions": []}}})
        self.get_transaction_calls = 0

    async def get_transaction(self, *args, **kwargs):
        self.get_transaction_calls += 1
        return await super().get_transaction(*args, **kwargs)
