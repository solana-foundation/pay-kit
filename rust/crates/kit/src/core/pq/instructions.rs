//! Instruction builders for the payment-channels `pq` deployment, where
//! `settle` and `settleAndSeal` take a typed voucher and a signer's key is
//! registered once: `allocateSignerKey` (15) then `registerSigner` (16).

use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

use super::{TypedSigner, SYSTEM_PROGRAM_ID};

pub const SETTLE_DISCRIMINATOR: u8 = 2;
pub const SETTLE_AND_SEAL_DISCRIMINATOR: u8 = 4;
pub const ALLOCATE_SIGNER_KEY_DISCRIMINATOR: u8 = 15;
pub const REGISTER_SIGNER_DISCRIMINATOR: u8 = 16;
/// `settleAndSeal` tags: close without a voucher, or with a typed one.
pub const NO_VOUCHER: u8 = 0;
pub const TYPED_VOUCHER: u8 = 1;
/// PDA seed prefix of a signer's key account.
pub const SIGNER_KEY_SEED: &[u8] = b"signer-key";
/// An instruction can grow an account by at most 10 KiB.
pub const ALLOCATE_STEP_LEN: usize = 10 * 1024;
/// Compute units a registration needs (ML-DSA-44 key preparation ~1.09M CU).
pub const REGISTER_COMPUTE_UNITS: u32 = 1_400_000;
/// Compute units one typed voucher verification needs (ML-DSA-44 ~261k CU).
pub const SETTLE_COMPUTE_UNITS: u32 = 400_000;

/// The key account of `signer`.
pub fn signer_key_address(program_id: &Pubkey, signer: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[SIGNER_KEY_SEED, signer.as_ref()], program_id).0
}

/// The instructions that register `signer`'s key: as many
/// `allocateSignerKey` as its scheme's account needs, then
/// `registerSigner`. They share one version-1/2 transaction with a compute
/// limit of [`REGISTER_COMPUTE_UNITS`]; `rent_payer` signs.
pub fn register_signer_instructions(
    program_id: &Pubkey,
    rent_payer: &Pubkey,
    signer: &dyn TypedSigner,
) -> Vec<Instruction> {
    let scheme = signer.scheme();
    let key_account = signer_key_address(program_id, &signer.address());
    let calls = scheme.signer_key_account_len().div_ceil(ALLOCATE_STEP_LEN);
    let mut instructions: Vec<Instruction> = (0..calls)
        .map(|_| {
            let mut data = Vec::with_capacity(34);
            data.push(ALLOCATE_SIGNER_KEY_DISCRIMINATOR);
            data.extend_from_slice(signer.address().as_ref());
            data.push(scheme.byte());
            Instruction {
                program_id: *program_id,
                accounts: vec![
                    AccountMeta::new(*rent_payer, true),
                    AccountMeta::new(key_account, false),
                    AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
                ],
                data,
            }
        })
        .collect();
    let mut data = Vec::with_capacity(3 + scheme.public_key_len());
    data.push(REGISTER_SIGNER_DISCRIMINATOR);
    data.push(scheme.byte());
    data.push(signer.bump());
    data.extend_from_slice(signer.public_key());
    instructions.push(Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new_readonly(*rent_payer, true),
            AccountMeta::new(key_account, false),
        ],
        data,
    });
    instructions
}

/// `voucher (50) || typed_signature` where `typed_signature` is
/// `scheme || signature`, as [`super::sign_voucher`] makes it.
fn typed_voucher(voucher: &[u8; 50], typed_signature: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(50 + typed_signature.len());
    data.extend_from_slice(voucher);
    data.extend_from_slice(typed_signature);
    data
}

/// Permissionless `settle` of a typed voucher.
pub fn settle(
    program_id: &Pubkey,
    channel: &Pubkey,
    signer: &Pubkey,
    voucher: &[u8; 50],
    typed_signature: &[u8],
) -> Instruction {
    let mut data = vec![SETTLE_DISCRIMINATOR];
    data.extend(typed_voucher(voucher, typed_signature));
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*channel, false),
            AccountMeta::new_readonly(signer_key_address(program_id, signer), false),
        ],
        data,
    }
}

/// Payee-signed `settleAndSeal`, applying a final typed voucher when given.
pub fn settle_and_seal(
    program_id: &Pubkey,
    payee: &Pubkey,
    channel: &Pubkey,
    voucher: Option<(&Pubkey, &[u8; 50], &[u8])>,
) -> Instruction {
    let mut accounts = vec![
        AccountMeta::new_readonly(*payee, true),
        AccountMeta::new(*channel, false),
    ];
    let mut data = vec![SETTLE_AND_SEAL_DISCRIMINATOR];
    match voucher {
        None => data.push(NO_VOUCHER),
        Some((signer, voucher, typed_signature)) => {
            data.push(TYPED_VOUCHER);
            data.extend(typed_voucher(voucher, typed_signature));
            accounts.push(AccountMeta::new_readonly(
                signer_key_address(program_id, signer),
                false,
            ));
        }
    }
    Instruction {
        program_id: *program_id,
        accounts,
        data,
    }
}

/// An SBPFv3 build of SPL ATA 8.0.0 on edgenet, whose genesis has no ATA
/// program (and which takes only SBPFv3 deployments, so the mainnet binary
/// cannot be redeployed). The payment-channels `pq` build derives every token
/// account under it (`vars.associated_token_program` in its Solex.toml).
pub const EDGENET_ASSOCIATED_TOKEN_PROGRAM: Pubkey =
    Pubkey::from_str_const("BYNvZCX1rmtg63PMYX385VZfugAVEPFGdW7Rcr6YEAi5");

/// The associated token account of `owner` under `ata_program`.
pub fn associated_token_address(
    ata_program: &Pubkey,
    owner: &Pubkey,
    mint: &Pubkey,
    token_program: &Pubkey,
) -> Pubkey {
    Pubkey::find_program_address(
        &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
        ata_program,
    )
    .0
}

/// Re-derive the token accounts of an instruction built for the canonical
/// ATA program under `ata_program`: each `(index, owner)` names a token
/// account meta and its owner, and `program_index` the ATA program meta, if
/// the instruction carries one. Asserts each replaced meta was the canonical
/// address, so a layout change in the builder fails loudly.
pub fn rebase_on_ata_program(
    ix: &mut Instruction,
    ata_program: &Pubkey,
    mint: &Pubkey,
    token_program: &Pubkey,
    token_accounts: &[(usize, Pubkey)],
    program_index: Option<usize>,
) {
    let canonical = crate::core::payment_channels::associated_token_program_id();
    for (index, owner) in token_accounts {
        let meta = &mut ix.accounts[*index];
        assert_eq!(
            meta.pubkey,
            associated_token_address(&canonical, owner, mint, token_program)
        );
        meta.pubkey = associated_token_address(ata_program, owner, mint, token_program);
    }
    if let Some(index) = program_index {
        assert_eq!(ix.accounts[index].pubkey, canonical);
        ix.accounts[index].pubkey = *ata_program;
    }
}
