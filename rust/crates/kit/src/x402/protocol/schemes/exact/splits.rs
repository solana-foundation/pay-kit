//! Validated payment legs shared by exact clients and sponsors, scheme §5.
use std::collections::BTreeSet;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use solana_message::compiled_instruction::CompiledInstruction;
use solana_pubkey::Pubkey;

use super::PaymentRequirements;
use crate::x402::error::Error;

/// The protocol bounds the number of additional recipients to eight.
pub const MAX_SPLITS: usize = 8;
/// Split labels use the same 566-byte limit as the MPP wire shape.
pub const MAX_SPLIT_MEMO_BYTES: usize = 566;

/// Sponsor commitments advertised through `/supported`, absent means disabled.
#[derive(Debug, Clone, Copy, Default)]
pub struct SplitPolicy {
    pub max_splits: u8,
    pub ata_creation_sponsored: bool,
}

impl SplitPolicy {
    /// Refuse an impossible advertised capability before handling payments.
    pub fn validate(self) -> Result<Self, Error> {
        if usize::from(self.max_splits) > MAX_SPLITS {
            return Err(failure("split_count_exceeded"));
        }
        Ok(self)
    }

    /// Wire representation for the matching `/supported` kind's extra object.
    pub fn supported_extra(self) -> Result<serde_json::Value, Error> {
        self.validate()?;
        Ok(
            serde_json::json!({"maxSplits": self.max_splits, "ataCreationSponsored": self.ata_creation_sponsored}),
        )
    }
}

/// Absolute carve-out from the quoted total; a label is never an onchain memo.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExactSplit {
    pub pay_to: String,
    pub amount: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(default)]
    pub ata_creation_required: bool,
}

/// Validated primary remainder or split, in transaction order.
#[derive(Debug, Clone)]
pub struct PaymentLeg {
    pub owner: Pubkey,
    pub amount: u64,
    pub ata_creation_required: bool,
}

pub(super) fn failure(reason: &str) -> Error {
    Error::Other(reason.to_string())
}

/// Whether the extended transfer and ATA layout applies.
pub fn uses_split_terms(requirements: &PaymentRequirements) -> bool {
    let Some(extra) = requirements.extra.as_ref() else {
        return false;
    };
    if !extra.is_object() && !extra.is_null() {
        return true;
    }
    let splits = extra.get("splits");
    splits.is_some_and(|value| {
        !value.is_null() && value.as_array().is_none_or(|entries| !entries.is_empty())
    }) || extra
        .get("ataCreationRequired")
        .is_some_and(|value| value != &serde_json::Value::Bool(false))
}

fn amount(value: &str) -> Result<u64, Error> {
    if value.len() > 20
        || value.is_empty()
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(failure("invalid_exact_svm_splits_invalid"));
    }
    value
        .parse()
        .map_err(|_| failure("invalid_exact_svm_splits_invalid"))
}

/// Validate terms before any network operation or signing. At most nine legs.
pub fn payment_legs(requirements: &PaymentRequirements) -> Result<Vec<PaymentLeg>, Error> {
    let invalid = || failure("invalid_exact_svm_splits_invalid");
    let primary = Pubkey::from_str(&requirements.recipient).map_err(|_| invalid())?;
    let total = amount(&requirements.amount)?;
    let extra = requirements.extra.as_ref();
    if extra.is_some_and(|extra| !extra.is_object() && !extra.is_null()) {
        return Err(invalid());
    }
    let raw = extra.and_then(|extra| extra.get("splits"));
    let entries = match raw {
        None | Some(serde_json::Value::Null) => &[][..],
        Some(value) => value.as_array().ok_or_else(invalid)?.as_slice(),
    };
    if entries.len() > MAX_SPLITS {
        return Err(invalid());
    }
    let mut legs = Vec::with_capacity(entries.len() + 1);
    let mut seen = BTreeSet::from([primary]);
    let mut remaining = total;
    for entry in entries {
        let leg = parse_leg(entry, &requirements.currency)?;
        if !seen.insert(leg.owner) {
            return Err(invalid());
        }
        remaining = remaining
            .checked_sub(leg.amount)
            .filter(|value| *value > 0)
            .ok_or_else(|| failure("split_remainder_not_positive"))?;
        legs.push(leg);
    }
    let creation = match extra.and_then(|extra| extra.get("ataCreationRequired")) {
        None => false,
        Some(value) => value.as_bool().ok_or_else(invalid)?,
    };
    legs.insert(
        0,
        PaymentLeg {
            owner: primary,
            amount: remaining,
            ata_creation_required: creation,
        },
    );
    assert!(legs.len() <= MAX_SPLITS + 1);
    assert_eq!(
        legs.iter().map(|leg| u128::from(leg.amount)).sum::<u128>(),
        u128::from(total)
    );
    Ok(legs)
}

fn parse_leg(entry: &serde_json::Value, asset: &str) -> Result<PaymentLeg, Error> {
    let invalid = || failure("invalid_exact_svm_splits_invalid");
    let fields = entry.as_object().ok_or_else(invalid)?;
    let owner = fields
        .get("payTo")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(invalid)?;
    if !(32..=44).contains(&owner.len()) {
        return Err(invalid());
    }
    let owner = Pubkey::from_str(owner).map_err(|_| invalid())?;
    if fields
        .get("asset")
        .is_some_and(|value| value.as_str() != Some(asset))
    {
        return Err(invalid());
    }
    if let Some(memo) = fields.get("memo") {
        let memo = memo.as_str().ok_or_else(invalid)?;
        if memo.len() > MAX_SPLIT_MEMO_BYTES {
            return Err(invalid());
        }
    }
    let amount = amount(
        fields
            .get("amount")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(invalid)?,
    )?;
    let ata_creation_required = match fields.get("ataCreationRequired") {
        None => false,
        Some(value) => value.as_bool().ok_or_else(invalid)?,
    };
    assert!(amount > 0);
    Ok(PaymentLeg {
        owner,
        amount,
        ata_creation_required,
    })
}

/// Apply sponsor commitments independently of payer-controlled terms.
pub fn validate_split_policy(
    requirements: &PaymentRequirements,
    policy: SplitPolicy,
) -> Result<Vec<PaymentLeg>, Error> {
    policy.validate()?;
    let legs = payment_legs(requirements)?;
    if legs.len() - 1 > usize::from(policy.max_splits) {
        return Err(failure("split_count_exceeded"));
    }
    if legs.iter().any(|leg| leg.ata_creation_required) && !policy.ata_creation_sponsored {
        return Err(failure("split_ata_creation_not_authorized"));
    }
    Ok(legs)
}

/// Check the ordered ATA/transfer/memo suffix after guards and budgets.
pub(super) fn verify_split_layout(
    keys: &[Pubkey],
    instructions: &[CompiledInstruction],
    requirements: &PaymentRequirements,
    managed: &[Pubkey],
    policy: SplitPolicy,
) -> Result<(), Error> {
    let legs = validate_split_policy(requirements, policy)?;
    let mut offset = 0;
    let mut created = BTreeSet::new();
    for instruction in instructions {
        let program = keys
            .get(usize::from(instruction.program_id_index))
            .ok_or_else(|| failure("split_ata_creation_not_authorized"))?;
        if program.to_string() != super::programs::ASSOCIATED_TOKEN_PROGRAM {
            break;
        }
        let owner = verify_ata(keys, instruction, requirements, &legs)?;
        if !created.insert(owner) {
            return Err(failure("split_ata_creation_not_authorized"));
        }
        offset += 1;
    }
    let mut authority = None;
    for (index, leg) in legs.iter().enumerate() {
        let instruction = instructions
            .get(offset)
            .ok_or_else(|| failure("split_leg_unmatched"))?;
        let transfer_authority =
            verify_leg(keys, instruction, requirements, managed, leg, index == 0)?;
        if authority.is_some_and(|previous| previous != transfer_authority) {
            return Err(failure(
                "invalid_exact_svm_payload_split_authority_mismatch",
            ));
        }
        authority = Some(transfer_authority);
        offset += 1;
    }
    for instruction in &instructions[offset..] {
        let program = keys
            .get(usize::from(instruction.program_id_index))
            .ok_or_else(|| failure("split_unexpected_transfer"))?;
        if program.to_string() != super::programs::MEMO_PROGRAM {
            return Err(failure("split_unexpected_transfer"));
        }
        super::verify::verify_fee_payer_isolation(
            std::slice::from_ref(instruction),
            keys,
            managed,
        )?;
    }
    assert!(offset >= legs.len());
    Ok(())
}

fn verify_leg(
    keys: &[Pubkey],
    instruction: &CompiledInstruction,
    requirements: &PaymentRequirements,
    managed: &[Pubkey],
    leg: &PaymentLeg,
    is_primary: bool,
) -> Result<u8, Error> {
    let mut expected = requirements.clone();
    expected.recipient = leg.owner.to_string();
    expected.amount = leg.amount.to_string();
    super::verify::verify_transfer_instruction(instruction, keys, &expected, managed).map_err(
        |error| {
            let reason = error.to_string();
            if reason.contains("amount_mismatch") || reason.contains("fee_payer") {
                error
            } else {
                failure("split_leg_unmatched")
            }
        },
    )?;
    if !is_primary {
        // The transfer verifier has already checked the ten-byte TransferChecked layout.
        let bytes: [u8; 8] = instruction.data[1..9]
            .try_into()
            .expect("validated transfer amount");
        if u64::from_le_bytes(bytes) != leg.amount {
            return Err(failure("invalid_exact_svm_payload_amount_mismatch"));
        }
    }
    super::verify::verify_fee_payer_isolation(std::slice::from_ref(instruction), keys, managed)?;
    assert_eq!(instruction.data.len(), 10);
    Ok(instruction.accounts[3])
}

fn verify_ata(
    keys: &[Pubkey],
    instruction: &CompiledInstruction,
    requirements: &PaymentRequirements,
    legs: &[PaymentLeg],
) -> Result<Pubkey, Error> {
    let invalid = || failure("split_ata_creation_not_authorized");
    if instruction.data != [1] || instruction.accounts.len() != 6 {
        return Err(invalid());
    }
    let accounts = instruction
        .accounts
        .iter()
        .map(|index| keys.get(usize::from(*index)).copied().ok_or_else(invalid))
        .collect::<Result<Vec<_>, _>>()?;
    let payer = keys.first().ok_or_else(invalid)?;
    let mint = Pubkey::from_str(
        super::resolve_stablecoin_mint(&requirements.currency, requirements.cluster.as_deref())
            .ok_or_else(invalid)?,
    )
    .map_err(|_| invalid())?;
    let program = accounts[5];
    let program_text = program.to_string();
    if program_text != super::programs::TOKEN_PROGRAM
        && program_text != super::programs::TOKEN_2022_PROGRAM
    {
        return Err(invalid());
    }
    if requirements
        .token_program
        .as_ref()
        .is_some_and(|hint| hint != &program_text)
    {
        return Err(invalid());
    }
    let associated_program =
        Pubkey::from_str(super::programs::ASSOCIATED_TOKEN_PROGRAM).expect("constant program key");
    let owner = accounts[2];
    let destination = Pubkey::find_program_address(
        &[owner.as_ref(), program.as_ref(), mint.as_ref()],
        &associated_program,
    )
    .0;
    if accounts != [*payer, destination, owner, mint, Pubkey::default(), program]
        || !legs
            .iter()
            .any(|leg| leg.owner == owner && leg.ata_creation_required)
        || requirements.fee_payer_key.as_deref() != Some(payer.to_string().as_str())
    {
        return Err(invalid());
    }
    assert_eq!(accounts[1], destination);
    Ok(owner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_2022_ata_uses_actual_program_and_enforces_explicit_hint() {
        let payer = Pubkey::new_from_array([11; 32]);
        let owner = Pubkey::new_from_array([12; 32]);
        let mint = Pubkey::from_str(super::super::mints::USDC_DEVNET).expect("constant mint");
        let program =
            Pubkey::from_str(super::super::programs::TOKEN_2022_PROGRAM).expect("constant");
        let associated =
            Pubkey::from_str(super::super::programs::ASSOCIATED_TOKEN_PROGRAM).expect("constant");
        let destination = Pubkey::find_program_address(
            &[owner.as_ref(), program.as_ref(), mint.as_ref()],
            &associated,
        )
        .0;
        let keys = [payer, destination, owner, mint, Pubkey::default(), program];
        let instruction = CompiledInstruction {
            program_id_index: 0,
            accounts: vec![0, 1, 2, 3, 4, 5],
            data: vec![1],
        };
        let mut route: PaymentRequirements = serde_json::from_value(serde_json::json!({
            "scheme":"exact", "network":"solana:devnet", "amount":"1000", "asset":mint.to_string(),
            "payTo":owner.to_string(), "extra":{"feePayer":payer.to_string(), "ataCreationRequired":true}
        })).expect("route");
        let legs = payment_legs(&route).expect("legs");
        assert_eq!(
            verify_ata(&keys, &instruction, &route, &legs).expect("optional hint"),
            owner
        );
        route.currency = "USDC".into();
        route.cluster = Some("devnet".into());
        assert_eq!(
            verify_ata(&keys, &instruction, &route, &legs).expect("mint alias"),
            owner
        );
        route.token_program = Some(super::super::programs::TOKEN_PROGRAM.to_string());
        assert!(verify_ata(&keys, &instruction, &route, &legs).is_err());
    }
}
