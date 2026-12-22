//! x402.wtf credit provider: SPL-backed credits spent through V2 payment-channel
//! hooks.
//!
//! The instruction ABI matches `solana-foundation/payment-channels`
//! `examples/credit-provider` at `67759f1`. The reviewed deployment is the
//! devnet program `FUHtErJXQgt9uX7txjkzy14PSaAy22cMy83HXaFuzXTW`, which trusts
//! the V2 channel program `CHNLxBtXw7VPqd5GMcbtVoEbn4ehyaSoiHj56Ao5sWkJ`.
//! Mainnet is unavailable until a reviewed mainnet deploy exists.
//!
//! A merchant only selects the name. Program ids, the entrypoint, the ledger
//! seed and the hook accounts are pinned. `[Approve, authorize]` is its own
//! transaction and is never folded into `OpenWithHooks`.

use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

use crate::core::payment_channel::{v1, v2};

/// Callback entrypoint the provider program checks (`b"credit!!"`).
pub const ENTRYPOINT: [u8; 8] = *b"credit!!";
/// Ledger PDA seed. The address is `[b"credit", owner, mint]`.
pub const LEDGER_SEED: &[u8] = b"credit";
/// Hooked channel instructions run this callback inside the channel
/// instruction, so opens and top-ups request an explicit compute limit.
pub const COMPUTE_UNIT_LIMIT: u32 = 400_000;
/// The provider custodies classic SPL Token mints only.
pub const TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

/// Reviewed x402.wtf provider program on Solana devnet.
pub const DEVNET_PROGRAM_ID: &str = "FUHtErJXQgt9uX7txjkzy14PSaAy22cMy83HXaFuzXTW";
/// Well-known discovery documents for the provider.
pub const DISCOVERY_X402_URL: &str = "https://x402.wtf/.well-known/x402";
pub const DISCOVERY_FACILITATOR_URL: &str = "https://x402.wtf/.well-known/x402-facilitator";

/// Provider `Ledger` account length (Borsh).
pub const LEDGER_LEN: usize = 331;
/// Byte offset of `authorization.nonce` inside that ledger.
pub const LEDGER_NONCE_OFFSET: usize = 251;

const INITIALIZE: u8 = 0;
const DEPOSIT: u8 = 1;
const AUTHORIZE: u8 = 2;
const CANCEL_UNFUNDED: u8 = 3;
const LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";

/// A pinned provider program and the channel program its callbacks trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deployment {
    pub cluster: &'static str,
    pub program_id: Pubkey,
    pub channel_program: Pubkey,
}

/// Devnet: provider `FUHtEr…` trusting the V2 channel deployment `CHNLxBt…`.
pub const DEVNET: Deployment = Deployment {
    cluster: "devnet",
    program_id: Pubkey::from_str_const(DEVNET_PROGRAM_ID),
    channel_program: Pubkey::from_str_const(v2::PAYMENT_CHANNELS_PROGRAM_ID),
};

/// Resolve the pinned deployment for a PayKit network name, `mainnet-beta`,
/// or a `solana:<cluster>` string. Only devnet is deployed.
pub fn deployment(network: &str) -> Option<Deployment> {
    let cluster = network.strip_prefix("solana:").unwrap_or(network);
    match cluster {
        "devnet" => Some(DEVNET),
        _ => None,
    }
}

impl Deployment {
    /// Same ABI at caller-chosen program ids. Used by local artifact tests.
    /// Does not register the provider on any cluster; [`deployment`] stays
    /// devnet-only and mainnet stays unavailable.
    pub fn explicit(program_id: Pubkey, channel_program: Pubkey) -> Self {
        Self {
            cluster: "local",
            program_id,
            channel_program,
        }
    }

    pub fn program(&self) -> Pubkey {
        self.program_id
    }

    pub fn channel_program(&self) -> Pubkey {
        self.channel_program
    }

    /// Ledger PDA `[b"credit", owner, mint]`.
    pub fn ledger_address(&self, owner: &Pubkey, mint: &Pubkey) -> Pubkey {
        Pubkey::find_program_address(
            &[LEDGER_SEED, owner.as_ref(), mint.as_ref()],
            &self.program(),
        )
        .0
    }

    /// `preFund` and `postDistribute` descriptors:
    /// `[ledger (w), ledger vault ATA (w), owner ATA (w), Token program]`.
    pub fn hooks(&self, owner: &Pubkey, mint: &Pubkey) -> v2::ChannelHooks {
        let token = token_program();
        let ledger = self.ledger_address(owner, mint);
        let account = |key: Pubkey, writable| v2::HookAccount {
            address: v1::pubkey_string(&key),
            writable,
        };
        let descriptor = v2::HookDescriptor {
            program_id: v1::pubkey_string(&self.program_id),
            entrypoint: ENTRYPOINT,
            accounts: vec![
                account(ledger, true),
                account(ata(&ledger, mint), true),
                account(ata(owner, mint), true),
                account(token, false),
            ],
            static_data: vec![],
        };
        v2::ChannelHooks {
            pre_fund: Some(descriptor.clone()),
            post_fund: None,
            pre_distribute: None,
            post_distribute: Some(descriptor),
        }
    }

    /// Callback authority PDA
    /// `["channel_hook", channel, config_hash, phase, target]`
    /// under this deployment's channel program. `phase` is 0 (`preFund`) or
    /// 3 (`postDistribute`).
    pub fn hook_authority(
        &self,
        channel: &Pubkey,
        owner: &Pubkey,
        mint: &Pubkey,
        phase: u8,
    ) -> crate::core::Result<Pubkey> {
        let hooks = self.hooks(owner, mint);
        let hash = hooks.config_hash()?;
        Ok(v2::find_callback_authority(
            channel,
            &hash,
            phase,
            &self.program(),
            &self.channel_program(),
        )?
        .0)
    }

    /// Exact match of this deployment's hook policy for `owner` / `mint`.
    pub fn is_credit_channel(
        &self,
        hooks: &v2::ChannelHooks,
        owner: &Pubkey,
        mint: &Pubkey,
    ) -> bool {
        *hooks == self.hooks(owner, mint)
    }

    /// Create the owner's ledger. `issuer` must be the program's upgrade authority.
    pub fn initialize_ledger_instruction(
        &self,
        owner: &Pubkey,
        mint: &Pubkey,
        issuer: &Pubkey,
    ) -> Instruction {
        let program = self.program();
        let loader = v1::parse_pubkey(LOADER).expect("loader id");
        let program_data = Pubkey::find_program_address(&[program.as_ref()], &loader).0;
        self.instruction(
            vec![
                w(owner, true),
                w(&self.ledger_address(owner, mint), false),
                r(mint, false),
                r(&program, false),
                r(&program_data, false),
                r(issuer, true),
                r(&v1::system_program_id(), false),
            ],
            vec![INITIALIZE],
        )
    }

    /// Owner deposits backing tokens. Credits are issued 1:1 in base units.
    pub fn deposit_instruction(&self, owner: &Pubkey, mint: &Pubkey, amount: u64) -> Instruction {
        let ledger = self.ledger_address(owner, mint);
        let mut data = vec![DEPOSIT];
        data.extend(amount.to_le_bytes());
        self.instruction(
            vec![
                r(owner, true),
                w(&ledger, false),
                w(&ata(&ledger, mint), false),
                w(&ata(owner, mint), false),
                r(&token_program(), false),
            ],
            data,
        )
    }

    /// Owner and issuer bind one channel. The channel program is the trailing
    /// account so the provider derives the channel under this deployment
    /// (`authorize_for` in the reference client).
    pub fn authorize_instruction(
        &self,
        owner: &Pubkey,
        mint: &Pubkey,
        issuer: &Pubkey,
        authorization: &Authorization,
    ) -> Instruction {
        let ledger = self.ledger_address(owner, mint);
        let mut data = vec![AUTHORIZE];
        data.extend(authorization.encode());
        self.instruction(
            vec![
                r(owner, true),
                r(issuer, true),
                w(&ledger, false),
                w(&ata(&ledger, mint), false),
                w(&ata(owner, mint), false),
                r(&token_program(), false),
                r(&self.channel_program(), false),
            ],
            data,
        )
    }

    pub fn cancel_unfunded_instruction(
        &self,
        owner: &Pubkey,
        mint: &Pubkey,
        issuer: &Pubkey,
    ) -> Instruction {
        self.instruction(
            vec![
                r(owner, true),
                r(issuer, true),
                w(&self.ledger_address(owner, mint), false),
            ],
            vec![CANCEL_UNFUNDED],
        )
    }

    /// Owner and issuer fields for a channel that is about to be opened.
    #[allow(clippy::too_many_arguments)]
    pub fn authorization_for_channel(
        &self,
        payee: &Pubkey,
        authorized_signer: &Pubkey,
        recipients: &[v1::Distribution],
        salt: u64,
        open_slot: u64,
        cap: u64,
        nonce: u64,
        expires_at_slot: u64,
    ) -> Authorization {
        Authorization {
            payee: payee.to_bytes(),
            authorized_signer: authorized_signer.to_bytes(),
            distribution_hash: v1::distribution_hash(recipients),
            salt,
            open_slot,
            cap,
            nonce,
            expires_at_slot,
        }
    }

    /// SPL Token `Approve` of exactly `cap` to the ledger PDA. `authorize`
    /// requires that delegate and that amount.
    pub fn approve_instruction(&self, owner: &Pubkey, mint: &Pubkey, cap: u64) -> Instruction {
        let mut data = vec![4u8];
        data.extend(cap.to_le_bytes());
        Instruction {
            program_id: v1::to_address(&token_program()),
            accounts: vec![
                w(&ata(owner, mint), false),
                r(&self.ledger_address(owner, mint), false),
                r(owner, true),
            ],
            data,
        }
    }

    /// The two instructions that must land in their own transaction, before
    /// `OpenWithHooks`: `[Approve(cap), authorize]`.
    pub fn authorization_instructions(
        &self,
        owner: &Pubkey,
        mint: &Pubkey,
        issuer: &Pubkey,
        authorization: &Authorization,
    ) -> Vec<Instruction> {
        vec![
            self.approve_instruction(owner, mint, authorization.cap),
            self.authorize_instruction(owner, mint, issuer, authorization),
        ]
    }

    /// Hooked `open` (`OpenWithHooks`) with the compute-unit request. Does not
    /// include `Approve` or `authorize`.
    pub fn open_channel_instructions(
        &self,
        params: &v1::OpenChannelParams,
    ) -> crate::core::Result<Vec<Instruction>> {
        self.check_channel(&params.program_id, &params.token_program)?;
        let hooks = self.hooks(&params.payer, &params.mint);
        Ok(vec![
            compute_budget_instruction(),
            v2::build_open_instruction(params, &hooks)?,
        ])
    }

    pub fn top_up_instructions(
        &self,
        owner: &Pubkey,
        channel: &Pubkey,
        mint: &Pubkey,
        amount: u64,
    ) -> crate::core::Result<Vec<Instruction>> {
        let hooks = self.hooks(owner, mint);
        Ok(vec![
            compute_budget_instruction(),
            v2::build_top_up_instruction(
                owner,
                channel,
                mint,
                amount,
                &token_program(),
                &self.channel_program(),
                &hooks,
            )?,
        ])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn distribute_instructions(
        &self,
        channel: &Pubkey,
        owner: &Pubkey,
        rent_payer: &Pubkey,
        payee: &Pubkey,
        treasury: &Pubkey,
        mint: &Pubkey,
        recipients: &[v1::Distribution],
    ) -> crate::core::Result<Vec<Instruction>> {
        let hooks = self.hooks(owner, mint);
        Ok(vec![
            compute_budget_instruction(),
            v2::build_distribute_instruction(
                channel,
                owner,
                rent_payer,
                payee,
                treasury,
                mint,
                recipients,
                &token_program(),
                &self.channel_program(),
                &hooks,
            )?,
        ])
    }

    fn check_channel(&self, program: &Pubkey, token: &Pubkey) -> crate::core::Result<()> {
        if *program != self.channel_program() || *token != token_program() {
            return Err(crate::core::Error::Other(format!(
                "x402wtf credits on {} require channel program {} and SPL Token",
                self.cluster,
                self.channel_program()
            )));
        }
        Ok(())
    }

    fn instruction(&self, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction {
            program_id: v1::to_address(&self.program()),
            accounts,
            data,
        }
    }
}

/// Whether `mint` is a classic SPL mint this provider can custody.
///
/// `"USDC"` must be the devnet USDC mint. Any other currency must be that
/// mint's address. Token-2022 is rejected. A missing token program means the
/// classic SPL Token program.
pub fn accepts_spl_mint(currency: &str, mint: &Pubkey, token_program_id: Option<&Pubkey>) -> bool {
    if token_program_id.is_some_and(|program| *program != token_program()) {
        return false;
    }
    if currency == "USDC" {
        return *mint == Pubkey::from_str_const(crate::core::mints::USDC_DEVNET);
    }
    v1::parse_pubkey(currency).ok().as_ref() == Some(mint) && *mint != token_program()
}

/// Mirrors the provider's Borsh `Authorization` (fixed 136 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Authorization {
    pub payee: [u8; 32],
    pub authorized_signer: [u8; 32],
    pub distribution_hash: [u8; 32],
    pub salt: u64,
    pub open_slot: u64,
    pub cap: u64,
    pub nonce: u64,
    pub expires_at_slot: u64,
}

/// Issuer-side terms a client proposes for one credit channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationTerms {
    /// The ledger's consumed nonce plus one ([`ledger_next_nonce`]).
    pub nonce: u64,
    /// Total the channel may fund, deposit plus later top-ups.
    pub cap: u64,
    /// Last slot at which the authorization may fund the channel.
    pub expires_at_slot: u64,
}

/// Next authorization nonce for a provider ledger, or `None` when `data` is
/// not a 331-byte ledger or the nonce cannot advance.
pub fn ledger_next_nonce(data: &[u8]) -> Option<u64> {
    if data.len() != LEDGER_LEN {
        return None;
    }
    let bytes: [u8; 8] = data[LEDGER_NONCE_OFFSET..LEDGER_NONCE_OFFSET + 8]
        .try_into()
        .ok()?;
    u64::from_le_bytes(bytes).checked_add(1)
}

impl Authorization {
    /// Decode provider `authorize` instruction data (tag + 136 bytes).
    pub fn decode_instruction_data(data: &[u8]) -> Option<Self> {
        let (&tag, rest) = data.split_first()?;
        if tag != AUTHORIZE || rest.len() != 136 {
            return None;
        }
        let key = |i: usize| -> [u8; 32] { rest[i..i + 32].try_into().unwrap() };
        let num = |i: usize| u64::from_le_bytes(rest[96 + i * 8..104 + i * 8].try_into().unwrap());
        Some(Self {
            payee: key(0),
            authorized_signer: key(32),
            distribution_hash: key(64),
            salt: num(0),
            open_slot: num(1),
            cap: num(2),
            nonce: num(3),
            expires_at_slot: num(4),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(136);
        out.extend(self.payee);
        out.extend(self.authorized_signer);
        out.extend(self.distribution_hash);
        for value in [
            self.salt,
            self.open_slot,
            self.cap,
            self.nonce,
            self.expires_at_slot,
        ] {
            out.extend(value.to_le_bytes());
        }
        debug_assert_eq!(out.len(), 136);
        out
    }
}

/// `SetComputeUnitLimit(COMPUTE_UNIT_LIMIT)`.
pub fn compute_budget_instruction() -> Instruction {
    let mut data = vec![2u8];
    data.extend(COMPUTE_UNIT_LIMIT.to_le_bytes());
    Instruction {
        program_id: v1::to_address(&v1::compute_budget_program_id()),
        accounts: vec![],
        data,
    }
}

pub fn token_program() -> Pubkey {
    v1::parse_pubkey(TOKEN_PROGRAM_ID).expect("token program id")
}

fn ata(owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    v1::find_associated_token_address(owner, mint, &token_program()).0
}

fn w(key: &Pubkey, signer: bool) -> AccountMeta {
    AccountMeta::new(v1::to_address(key), signer)
}

fn r(key: &Pubkey, signer: bool) -> AccountMeta {
    AccountMeta::new_readonly(v1::to_address(key), signer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> Pubkey {
        Pubkey::new_from_array([n; 32])
    }

    fn hex_bytes(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn auth() -> Authorization {
        Authorization {
            payee: [3; 32],
            authorized_signer: [4; 32],
            distribution_hash: [5; 32],
            salt: 7,
            open_slot: 9,
            cap: 5,
            nonce: 1,
            expires_at_slot: 11,
        }
    }

    #[test]
    fn parity_vector_is_stable() {
        let (owner, mint) = (key(1), key(2));
        let ledger = DEVNET.ledger_address(&owner, &mint);
        let authorization = auth();
        let ix = DEVNET.authorize_instruction(&owner, &mint, &key(6), &authorization);
        let hooks = DEVNET.hooks(&owner, &mint);
        let hash = hooks.config_hash().unwrap();
        let suffix = hooks.encode_open_suffix().unwrap();
        let authority = DEVNET.hook_authority(&key(8), &owner, &mint, 0).unwrap();
        assert_eq!(
            ledger.to_string(),
            "FLgHk3tjTg7rteJZKcUpUkQ3DcqWnDo7XqGwNXHoV92k"
        );
        assert_eq!(
            hex_bytes(&hash),
            "fcbccba7c7e2f024336febb702f7f295f8cccdba5a098c277e6be011011507cf"
        );
        assert_eq!(
            hex_bytes(&DEVNET.approve_instruction(&owner, &mint, 5).data),
            "040500000000000000"
        );
        assert_eq!(ix.data.len(), 137);
        assert_eq!(ix.data[0], AUTHORIZE);
        assert_eq!(&ix.data[1..33], &[3; 32]);
        assert_eq!(&ix.data[33..65], &[4; 32]);
        assert_eq!(&ix.data[65..97], &[5; 32]);
        assert_eq!(u64::from_le_bytes(ix.data[97..105].try_into().unwrap()), 7);
        assert_eq!(
            u64::from_le_bytes(ix.data[129..137].try_into().unwrap()),
            11
        );
        assert_eq!(
            hex_bytes(&suffix),
            "01d70163934b1e9a1f47551bcc6caf64cf1bdc2cdd2ba0ad361695044e6448626163726564697421210400d50e137fe1543aee20b6ebb8a86e2941312f9f8eb2fbe406ad0c27196044dcc501eccdc00a066e99533e2aa091a46f2c9674ada5d69ccf2a0422cad938f67fdc9301b0637fe98337d49a714c7f159ae0a3abb5525a699707f7cb7444b952e0f6853c0106ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a900000001d70163934b1e9a1f47551bcc6caf64cf1bdc2cdd2ba0ad361695044e6448626163726564697421210400d50e137fe1543aee20b6ebb8a86e2941312f9f8eb2fbe406ad0c27196044dcc501eccdc00a066e99533e2aa091a46f2c9674ada5d69ccf2a0422cad938f67fdc9301b0637fe98337d49a714c7f159ae0a3abb5525a699707f7cb7444b952e0f6853c0106ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a900"
        );
        assert_eq!(
            authority.to_string(),
            "BRbxfrqz4yJF3vyUmNQai38oPEswiL6GtEv3qqNWeJm1"
        );
    }

    #[test]
    fn only_devnet_is_deployed() {
        assert_eq!(deployment("devnet"), Some(DEVNET));
        assert_eq!(deployment("solana:devnet"), Some(DEVNET));
        assert_eq!(DEVNET.program_id, Pubkey::from_str_const(DEVNET_PROGRAM_ID));
        assert_eq!(
            DEVNET.channel_program,
            Pubkey::from_str_const(v2::PAYMENT_CHANNELS_PROGRAM_ID)
        );
        for network in [
            "mainnet",
            "mainnet-beta",
            "solana:mainnet",
            "solana:mainnet-beta",
            "localnet",
            "testnet",
            "",
            "Devnet",
        ] {
            assert_eq!(deployment(network), None, "{network}");
        }
    }

    #[test]
    fn hooks_use_prefund_and_postdistribute_with_pinned_accounts() {
        let (owner, mint) = (key(1), key(2));
        let hooks = DEVNET.hooks(&owner, &mint);
        hooks.validate().unwrap();
        assert!(hooks.post_fund.is_none() && hooks.pre_distribute.is_none());
        let descriptor = hooks.pre_fund.as_ref().unwrap();
        assert_eq!(Some(descriptor), hooks.post_distribute.as_ref());
        assert_eq!(descriptor.program_id, DEVNET_PROGRAM_ID);
        assert_eq!(descriptor.entrypoint, *b"credit!!");
        assert!(descriptor.static_data.is_empty());
        let ledger = DEVNET.ledger_address(&owner, &mint);
        let want = [
            (ledger, true),
            (ata(&ledger, &mint), true),
            (ata(&owner, &mint), true),
            (token_program(), false),
        ];
        assert_eq!(descriptor.accounts.len(), v2::MAX_HOOK_ACCOUNTS);
        for (got, (address, writable)) in descriptor.accounts.iter().zip(want) {
            assert_eq!(
                (got.address.as_str(), got.writable),
                (v1::pubkey_string(&address).as_str(), writable)
            );
        }
        let (again, _) = Pubkey::find_program_address(
            &[b"credit", owner.as_ref(), mint.as_ref()],
            &DEVNET.program(),
        );
        assert_eq!(ledger, again);
    }

    #[test]
    fn hook_commitment_and_authority_follow_the_v2_abi() {
        let (owner, mint) = (key(1), key(2));
        let hooks = DEVNET.hooks(&owner, &mint);
        let hash = hooks.config_hash().unwrap();
        let suffix = hooks.encode_open_suffix().unwrap();
        assert_eq!(suffix[0], 1, "preFund enabled");
        assert_eq!(&suffix[1..33], DEVNET.program().as_ref());
        assert_eq!(&suffix[33..41], b"credit!!");
        assert_eq!(suffix[41], 4, "account count");
        assert_eq!(suffix[42], 0, "no static data");
        // postFund and preDistribute are the single disabled byte.
        let post_fund_at = 43 + 4 * 33;
        assert_eq!(suffix[post_fund_at], 0, "postFund disabled");
        assert_eq!(suffix[post_fund_at + 1], 0, "preDistribute disabled");
        assert_eq!(suffix[post_fund_at + 2], 1, "postDistribute enabled");
        assert_eq!(*suffix.last().unwrap(), 0, "token program is readonly");
        assert_eq!(hash, hooks.config_hash().unwrap());

        let channel = key(8);
        let authority = DEVNET.hook_authority(&channel, &owner, &mint, 0).unwrap();
        let (expected, _) = v2::find_callback_authority(
            &channel,
            &hash,
            0,
            &DEVNET.program(),
            &DEVNET.channel_program(),
        )
        .unwrap();
        assert_eq!(authority, expected);
        let distribute = DEVNET.hook_authority(&channel, &owner, &mint, 3).unwrap();
        assert_ne!(authority, distribute);
        assert!(DEVNET.hook_authority(&channel, &owner, &mint, 4).is_err());
    }

    #[test]
    fn detection_is_exact() {
        let (owner, mint) = (key(1), key(2));
        let hooks = DEVNET.hooks(&owner, &mint);
        assert!(DEVNET.is_credit_channel(&hooks, &owner, &mint));
        assert!(!DEVNET.is_credit_channel(&hooks, &key(3), &mint));
        let mut wrong = hooks.clone();
        wrong.pre_fund.as_mut().unwrap().entrypoint = *b"musebook";
        assert!(!DEVNET.is_credit_channel(&wrong, &owner, &mint));
        let mut wrong = hooks.clone();
        wrong.post_distribute = None;
        assert!(!DEVNET.is_credit_channel(&wrong, &owner, &mint));
        let mut wrong = hooks;
        wrong.pre_fund.as_mut().unwrap().accounts[3].writable = true;
        assert!(!DEVNET.is_credit_channel(&wrong, &owner, &mint));
    }

    #[test]
    fn instructions_match_the_reference_layout() {
        let (owner, mint, issuer) = (key(1), key(2), key(6));
        let init = DEVNET.initialize_ledger_instruction(&owner, &mint, &issuer);
        assert_eq!(init.data, vec![0]);
        assert_eq!(init.accounts.len(), 7, "no config account");
        assert!(init.accounts[0].is_signer && init.accounts[0].is_writable);
        assert!(init.accounts[5].is_signer && !init.accounts[5].is_writable);
        assert_eq!(
            init.accounts[6].pubkey,
            v1::to_address(&v1::system_program_id())
        );

        let deposit = DEVNET.deposit_instruction(&owner, &mint, 7);
        assert_eq!(deposit.accounts.len(), 5);
        assert_eq!(
            deposit.data,
            [vec![1], 7u64.to_le_bytes().to_vec()].concat()
        );

        let authorization = auth();
        let ix = DEVNET.authorize_instruction(&owner, &mint, &issuer, &authorization);
        assert_eq!(
            ix.accounts.len(),
            7,
            "channel program is the trailing account"
        );
        assert_eq!(
            ix.accounts[6].pubkey,
            v1::to_address(&DEVNET.channel_program())
        );
        assert!(!ix.accounts[6].is_signer && !ix.accounts[6].is_writable);
        assert_eq!(ix.data.len(), 1 + 136);
        assert_eq!(ix.data[0], AUTHORIZE);
        assert_eq!(
            Authorization::decode_instruction_data(&ix.data),
            Some(authorization)
        );
        assert!(ix.accounts[0].is_signer && ix.accounts[1].is_signer);
        assert!(ix.accounts.iter().skip(2).all(|account| !account.is_signer));

        let cancel = DEVNET.cancel_unfunded_instruction(&owner, &mint, &issuer);
        assert_eq!(
            (cancel.data.as_slice(), cancel.accounts.len()),
            ([3].as_slice(), 3)
        );
    }

    #[test]
    fn approve_and_authorize_are_a_separate_transaction_from_open() {
        let (owner, mint, payee, issuer) = (key(1), key(2), key(4), key(6));
        let authorization = auth();
        let pair = DEVNET.authorization_instructions(&owner, &mint, &issuer, &authorization);
        assert_eq!(pair.len(), 2);
        assert_eq!(pair[0].data[0], 4, "SPL Approve");
        assert_eq!(&pair[0].data[1..], &authorization.cap.to_le_bytes());
        assert_eq!(pair[0].program_id, v1::to_address(&token_program()));
        assert_eq!(pair[1].data[0], AUTHORIZE);
        assert_eq!(pair[1].program_id, v1::to_address(&DEVNET.program()));
        assert!(pair
            .iter()
            .all(|ix| ix.program_id != v1::to_address(&DEVNET.channel_program())));

        let params = v1::OpenChannelParams {
            payer: owner,
            rent_payer: owner,
            payee,
            mint,
            authorized_signer: owner,
            salt: authorization.salt,
            open_slot: authorization.open_slot,
            deposit: authorization.cap,
            grace_period: 60,
            recipients: v1::sole_recipient(&payee),
            token_program: token_program(),
            program_id: DEVNET.channel_program(),
        };
        let open = DEVNET.open_channel_instructions(&params).unwrap();
        assert_eq!(open.len(), 2);
        assert_eq!(
            open[0].data,
            [vec![2], COMPUTE_UNIT_LIMIT.to_le_bytes().to_vec()].concat()
        );
        assert_eq!(open[1].data[0], v2::OPEN_WITH_HOOKS_DISCRIMINATOR);
        assert_eq!(
            open[1].program_id,
            v1::to_address(&DEVNET.channel_program())
        );
        assert!(
            open.iter()
                .all(|ix| ix.program_id != v1::to_address(&DEVNET.program())),
            "OpenWithHooks must not include the provider authorize instruction"
        );
        // base accounts plus (callback program, authority, 4 extras) for preFund.
        assert!(open[1].accounts.len() > pair[1].accounts.len());

        let channel = v1::derive_channel_addresses(&params).channel;
        let top = DEVNET
            .top_up_instructions(&owner, &channel, &mint, 1)
            .unwrap();
        assert_eq!(top[1].data[0], v2::TOP_UP_WITH_HOOKS_DISCRIMINATOR);
        let mut bad = params.clone();
        bad.program_id = v1::default_program_id();
        assert!(DEVNET.open_channel_instructions(&bad).is_err());
    }

    #[test]
    fn ledger_nonce_advances_only_for_a_331_byte_ledger() {
        let mut data = vec![0u8; LEDGER_LEN];
        data[LEDGER_NONCE_OFFSET..LEDGER_NONCE_OFFSET + 8].copy_from_slice(&4u64.to_le_bytes());
        assert_eq!(ledger_next_nonce(&data), Some(5));
        assert_eq!(ledger_next_nonce(&data[..330]), None);
        data[LEDGER_NONCE_OFFSET..LEDGER_NONCE_OFFSET + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(ledger_next_nonce(&data), None);
    }

    #[test]
    fn explicit_deployment_does_not_become_the_pinned_one() {
        let custom = key(9);
        let channel = v1::default_program_id();
        let local = Deployment::explicit(custom, channel);
        assert_ne!(local, DEVNET);
        assert_eq!(local.program(), custom);
        assert_eq!(local.channel_program(), channel);
        assert!(deployment("localnet").is_none());
        let (owner, mint) = (key(1), key(2));
        assert_ne!(
            local.ledger_address(&owner, &mint),
            DEVNET.ledger_address(&owner, &mint)
        );
        let ix = local.authorize_instruction(&owner, &mint, &key(6), &auth());
        assert_eq!(ix.accounts.last().unwrap().pubkey, v1::to_address(&channel));
    }
}
