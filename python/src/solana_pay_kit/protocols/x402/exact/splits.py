"""Bounded, shared exact split validation, scheme_exact_svm.md section 5."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from solders.pubkey import Pubkey

# Protocol limits, not operator defaults.
MAX_SPLITS = 8
MAX_SPLIT_MEMO_BYTES = 566
MAX_AMOUNT = (1 << 64) - 1


@dataclass(frozen=True)
class PaymentLeg:
    owner: str
    amount: int
    ata_creation_required: bool


def uses_split_terms(requirement: dict[str, Any]) -> bool:
    extra = requirement.get("extra") or {}
    if not isinstance(extra, dict):
        return True
    return extra.get("splits") not in (None, []) or extra.get("ataCreationRequired", False) is not False


def _amount(value: object) -> int:
    if not isinstance(value, str) or not 1 <= len(value) <= 20:
        raise ValueError("invalid_exact_svm_splits_invalid")
    if value[0] == "0" or not value.isascii() or not value.isdecimal():
        raise ValueError("invalid_exact_svm_splits_invalid")
    amount = int(value)
    if amount > MAX_AMOUNT:
        raise ValueError("invalid_exact_svm_splits_invalid")
    return amount


def _owner(value: object) -> str:
    if not isinstance(value, str) or not 32 <= len(value) <= 44:
        raise ValueError("invalid_exact_svm_splits_invalid")
    try:
        return str(Pubkey.from_string(value))
    except ValueError as error:
        raise ValueError("invalid_exact_svm_splits_invalid") from error


def payment_legs(requirement: dict[str, Any]) -> list[PaymentLeg]:
    extra = requirement.get("extra") or {}
    if not isinstance(extra, dict):
        raise ValueError("invalid_exact_svm_splits_invalid")
    entries = extra.get("splits")
    if entries is None:
        entries = []
    if not isinstance(entries, list) or len(entries) > MAX_SPLITS:
        raise ValueError("invalid_exact_svm_splits_invalid")
    primary = _owner(requirement.get("payTo"))
    total = _amount(requirement.get("amount"))
    remaining = total
    seen = {primary}
    legs = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("invalid_exact_svm_splits_invalid")
        owner = _owner(entry.get("payTo"))
        if owner in seen or entry.get("asset", requirement.get("asset")) != requirement.get("asset"):
            raise ValueError("invalid_exact_svm_splits_invalid")
        seen.add(owner)
        amount = _amount(entry.get("amount"))
        if "memo" in entry and (
            not isinstance(entry["memo"], str) or len(entry["memo"].encode()) > MAX_SPLIT_MEMO_BYTES
        ):
            raise ValueError("invalid_exact_svm_splits_invalid")
        creation = entry.get("ataCreationRequired", False)
        if not isinstance(creation, bool):
            raise ValueError("invalid_exact_svm_splits_invalid")
        remaining -= amount
        if remaining <= 0:
            raise ValueError("split_remainder_not_positive")
        legs.append(PaymentLeg(owner, amount, creation))
    creation = extra.get("ataCreationRequired", False)
    if not isinstance(creation, bool):
        raise ValueError("invalid_exact_svm_splits_invalid")
    legs.insert(0, PaymentLeg(primary, remaining, creation))
    assert len(legs) <= MAX_SPLITS + 1
    assert sum(leg.amount for leg in legs) == total
    return legs


def validate_split_policy(
    requirement: dict[str, Any], max_splits: int, ata_creation_sponsored: bool
) -> list[PaymentLeg]:
    if isinstance(max_splits, bool) or not isinstance(max_splits, int) or not 0 <= max_splits <= MAX_SPLITS:
        raise ValueError("split_count_exceeded")
    legs = payment_legs(requirement)
    if len(legs) - 1 > max_splits:
        raise ValueError("split_count_exceeded")
    if any(leg.ata_creation_required for leg in legs) and not ata_creation_sponsored:
        raise ValueError("split_ata_creation_not_authorized")
    return legs
