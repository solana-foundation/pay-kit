"""Structural verification of the exact split suffix after guard removal."""

from __future__ import annotations

from typing import Any

from solders.instruction import CompiledInstruction

from solana_pay_kit._paycore.mints import derive_ata
from solana_pay_kit._paycore.solana import TOKEN_2022_PROGRAM, TOKEN_PROGRAM
from solana_pay_kit.errors import InvalidProofError
from solana_pay_kit.protocols.x402.exact.splits import PaymentLeg

ASSOCIATED_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
SYSTEM_PROGRAM = "11111111111111111111111111111111"
MEMO_PROGRAM = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"


def _invalid(code: str) -> InvalidProofError:
    return InvalidProofError(code, code=code)


def verify_ata(
    keys: list[str], instruction: CompiledInstruction, requirement: dict[str, Any], legs: list[PaymentLeg]
) -> str:
    code = "split_ata_creation_not_authorized"
    indexes = bytes(instruction.accounts)
    if bytes(instruction.data) != b"\x01" or len(indexes) != 6 or any(index >= len(keys) for index in indexes):
        raise _invalid(code)
    accounts = [keys[index] for index in indexes]
    owner = accounts[2]
    mint = requirement["asset"]
    program = accounts[5]
    hint = (requirement.get("extra") or {}).get("tokenProgram")
    if program not in (TOKEN_PROGRAM, TOKEN_2022_PROGRAM) or (hint is not None and hint != program):
        raise _invalid(code)
    expected = [keys[0], derive_ata(owner, mint, program), owner, mint, SYSTEM_PROGRAM, program]
    if accounts != expected or (requirement.get("extra") or {}).get("feePayer") != keys[0]:
        raise _invalid(code)
    if not any(leg.owner == owner and leg.ata_creation_required for leg in legs):
        raise _invalid(code)
    assert accounts[1] == expected[1]
    return owner


def verify_suffix(
    keys: list[str],
    instructions: list[CompiledInstruction],
    requirement: dict[str, Any],
    managed: list[str],
    legs: list[PaymentLeg],
) -> tuple[dict[str, Any], int, int]:
    # Imported lazily because the public verifier delegates this suffix here.
    from solana_pay_kit.protocols.x402.exact.verify import ExactVerifier

    verifier = ExactVerifier
    offset = 0
    created: set[str] = set()
    for instruction in instructions:
        if verifier._program_of(keys, instruction) != ASSOCIATED_PROGRAM:
            break
        owner = verify_ata(keys, instruction, requirement, legs)
        if owner in created:
            raise _invalid("split_ata_creation_not_authorized")
        created.add(owner)
        offset += 1
    creation_count = offset
    primary: dict[str, Any] | None = None
    authority = None
    for index, leg in enumerate(legs):
        if offset >= len(instructions):
            raise _invalid("split_leg_unmatched")
        instruction = instructions[offset]
        expected = {**requirement, "payTo": leg.owner, "amount": str(leg.amount)}
        try:
            transfer = verifier._verify_transfer(instruction, keys, expected, managed)
        except InvalidProofError as error:
            if "amount_mismatch" in str(error) or "fee_payer" in str(error):
                raise
            raise _invalid("split_leg_unmatched") from error
        if index > 0 and transfer["amount"] != leg.amount:
            raise _invalid("invalid_exact_svm_payload_amount_mismatch")
        if authority is not None and authority != transfer["authority"]:
            raise _invalid("invalid_exact_svm_payload_split_authority_mismatch")
        authority = transfer["authority"]
        if primary is None:
            primary = transfer
        offset += 1
    for instruction in instructions[offset:]:
        if verifier._program_of(keys, instruction) != MEMO_PROGRAM:
            raise _invalid("split_unexpected_transfer")
    assert primary is not None
    assert offset >= len(legs)
    return primary, offset, creation_count
