//! Post-quantum MPP sessions on edgenet (feature `pq`), with no Ed25519 key
//! anywhere: payer, merchant and mint are all ML-DSA-44 typed signers
//! (SIMD-0759), every transaction is version 2, and every voucher is an
//! ML-DSA signature verified by the payment-channels `pq` program.
//!
//! Setup: the mint (merchant and mint key sign), token accounts, tokens to
//! the payer, and `allocateSignerKey` + `registerSigner` for the payer's voucher key.
//!
//! Channel A, cooperative close (the MPP session happy path):
//! 1. `open`: the payer signs, the merchant (fee and rent payer) verifies the
//!    payer's signature, co-signs and broadcasts (MPP pull mode);
//! 2. `topUp`: the payer adds to the deposit mid-session;
//! 3. vouchers, verified by the merchant before serving each request;
//! 4. `settle` mid-session, `settleAndSeal` at close, `distribute`.
//!
//! Channel B, the payer leaves without the merchant:
//! 1. `open`: the payer alone, as fee and rent payer;
//! 2. a voucher, which the merchant settles with `settle`;
//! 3. `requestClose` (payer), `seal` after the grace period (merchant),
//!    `withdrawPayer` (payer), `distribute` (merchant).
//!
//! Needs the live cluster, so it runs only with `PQ_EDGENET=1`:
//!
//! ```sh
//! PQ_EDGENET=1 cargo test -p paykit-integration-tests --features pq \
//!   --test pq_session_edgenet -- --nocapture
//! ```
//!
//! `PQ_EDGENET_RPC` overrides the RPC, `PQ_PROGRAM_ID` the program, and
//! `PQ_PAYER_SEED` (64 hex characters) the payer's seed; the default seeds
//! are fresh, so every run uses new keys.

use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solana_instruction::{AccountMeta, Instruction};
use solana_message::v1::{self, TransactionConfig};
use solana_pay_kit::core::payment_channels as v1pc;
use solana_pay_kit::core::pq::instructions as pq_ix;
use solana_pay_kit::core::pq::typed_tx::TypedTransaction;
use solana_pay_kit::core::pq::{self, MlDsa44Keypair, TypedSigner};
use solana_pubkey::Pubkey;

const DEFAULT_RPC: &str = "https://edgenet.solana.com";
/// The payment-channels `pq` channel on edgenet (Solex.toml `[channels.pq]`).
const DEFAULT_PROGRAM: &str = "7v9FqAs6c9qeobG8tPzUo8RnqbYHFmN1DoZ8TM8rZrhD";
/// Treasury owner the `pq` build was compiled with (Solex.toml vars). Only
/// owns a token account here; it never signs.
const TREASURY_OWNER: &str = "62vpbKiqYzHyig4f1nB4ToLFNg1RwP1t4fVF9kTpVDnP";
const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";
/// `withdrawPayer` discriminator (payment-channels instruction 8).
const WITHDRAW_PAYER_DISCRIMINATOR: u8 = 8;

const DECIMALS: u8 = 6;
const MINTED: u64 = 1_000_000;

/// Channel A: deposit, top-up, and cumulative voucher amounts.
const A_DEPOSIT: u64 = 300_000;
const A_TOP_UP: u64 = 200_000;
const A_VOUCHERS: [u64; 3] = [100_000, 250_000, 400_000];
/// Long enough that the cooperative close never races the grace period.
const A_GRACE_SECONDS: u32 = 60;

/// Channel B: deposit, the one voucher the merchant settles, and a short
/// grace so the test can wait it out.
const B_DEPOSIT: u64 = 200_000;
const B_VOUCHER: u64 = 50_000;
const B_GRACE_SECONDS: u32 = 2;

/// Edgenet's faucet caps a request at 1000 SOL; 5 SOL covers the key
/// account rent (~0.15 SOL), two channels, token accounts and fees.
const AIRDROP_LAMPORTS: u64 = 5_000_000_000;
/// Enough for the program (~384 KB), the token programs and the key account.
const LOADED_ACCOUNTS_BYTES: u32 = 4 * 1024 * 1024;
/// Confirmation polling: 60 polls of 1 s, well past edgenet's ~0.4 s slots.
const CONFIRM_POLLS_MAX: u32 = 60;

struct Edgenet {
    http: reqwest::Client,
    rpc: String,
}

impl Edgenet {
    async fn call(&self, method: &str, params: Value) -> Value {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let response: Value = self
            .http
            .post(&self.rpc)
            .json(&body)
            .send()
            .await
            .expect("edgenet RPC reachable")
            .json()
            .await
            .expect("edgenet RPC returns JSON");
        if let Some(error) = response.get("error") {
            panic!("{method} failed: {error}");
        }
        response["result"].clone()
    }

    async fn blockhash(&self) -> solana_hash::Hash {
        let result = self
            .call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))
            .await;
        solana_hash::Hash::from_str(result["value"]["blockhash"].as_str().unwrap()).unwrap()
    }

    async fn slot(&self) -> u64 {
        self.call("getSlot", json!([{"commitment": "confirmed"}]))
            .await
            .as_u64()
            .unwrap()
    }

    async fn confirm(&self, id: &str) {
        for _ in 0..CONFIRM_POLLS_MAX {
            let result = self
                .call(
                    "getSignatureStatuses",
                    json!([[id], {"searchTransactionHistory": true}]),
                )
                .await;
            let status = &result["value"][0];
            if !status.is_null() {
                assert!(
                    status["err"].is_null(),
                    "transaction {id} failed: {}",
                    status["err"]
                );
                if status["confirmationStatus"] != "processed" {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("transaction {id} not confirmed after {CONFIRM_POLLS_MAX} s");
    }

    /// Broadcast a fully signed transaction and wait for it. Asserts it has
    /// no Ed25519 signature: every signer in this test is ML-DSA-44.
    async fn send(&self, label: &str, tx: &TypedTransaction) -> String {
        tx.verify(&[]).expect("fully signed before broadcast");
        assert!(
            tx.signatures
                .iter()
                .all(|s| s.scheme() == Some(pq::SignatureScheme::MlDsa44)),
            "{label}: every signature is ML-DSA-44"
        );
        let bytes = tx.serialize().unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let id = self
            .call(
                "sendTransaction",
                json!([encoded, {"encoding": "base64", "preflightCommitment": "confirmed"}]),
            )
            .await
            .as_str()
            .unwrap()
            .to_string();
        self.confirm(&id).await;
        println!(
            "{label:<22} {:>5} B  {} x ML-DSA-44  {}",
            bytes.len(),
            tx.signatures.len(),
            explorer(&id)
        );
        id
    }

    async fn airdrop(&self, to: &Pubkey, lamports: u64) {
        let id = self
            .call("requestAirdrop", json!([to.to_string(), lamports]))
            .await;
        self.confirm(id.as_str().unwrap()).await;
    }

    async fn token_balance(&self, account: &Pubkey) -> u64 {
        let result = self
            .call(
                "getTokenAccountBalance",
                json!([account.to_string(), {"commitment": "confirmed"}]),
            )
            .await;
        result["value"]["amount"].as_str().unwrap().parse().unwrap()
    }

    /// Build, sign with `signers` (the first is the fee payer) and send.
    async fn run(
        &self,
        label: &str,
        signers: &[&MlDsa44Keypair],
        ixs: &[Instruction],
        compute_units: u32,
    ) -> String {
        let fee_payer = signers[0].address();
        let mut tx = TypedTransaction::new_unsigned(message(
            &fee_payer,
            ixs,
            self.blockhash().await,
            compute_units,
        ));
        for signer in signers {
            tx.sign_typed(*signer).unwrap();
        }
        self.send(label, &tx).await
    }
}

fn explorer(id: &str) -> String {
    format!("https://explorer.solana.com/tx/{id}?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com")
}

fn pubkey(s: &str) -> Pubkey {
    Pubkey::from_str(s).unwrap()
}

/// A fresh 32-byte secret: SHA-256 of the clock and a label. Good enough for
/// throwaway test keys on a test cluster; never for real funds.
fn fresh_seed(label: &str) -> [u8; 32] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(label.as_bytes());
    hasher.finalize().into()
}

fn payer_seed() -> [u8; 32] {
    match std::env::var("PQ_PAYER_SEED") {
        Ok(hex) => {
            assert_eq!(hex.len(), 64, "PQ_PAYER_SEED is 32 bytes in hex");
            let mut seed = [0u8; 32];
            for (i, byte) in seed.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex seed");
            }
            seed
        }
        Err(_) => fresh_seed("payer"),
    }
}

fn message(
    fee_payer: &Pubkey,
    ixs: &[Instruction],
    blockhash: solana_hash::Hash,
    compute_units: u32,
) -> v1::Message {
    let config = TransactionConfig {
        compute_unit_limit: Some(compute_units),
        loaded_accounts_data_size_limit: Some(LOADED_ACCOUNTS_BYTES),
        ..TransactionConfig::empty()
    };
    v1::Message::try_compile_with_config(fee_payer, ixs, blockhash, config).unwrap()
}

/// Token accounts live under edgenet's own ATA program (it has no canonical one).
fn ata(owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    pq_ix::associated_token_address(
        &pq_ix::EDGENET_ASSOCIATED_TOKEN_PROGRAM,
        owner,
        mint,
        &pubkey(TOKEN_PROGRAM),
    )
}

fn create_mint_ixs(merchant: &Pubkey, mint: &Pubkey, rent: u64) -> Vec<Instruction> {
    let token = pubkey(TOKEN_PROGRAM);
    let mut create = 0u32.to_le_bytes().to_vec();
    create.extend(rent.to_le_bytes());
    create.extend(82u64.to_le_bytes());
    create.extend(token.to_bytes());
    let mut init = vec![20u8, DECIMALS];
    init.extend(merchant.to_bytes());
    init.push(0);
    vec![
        Instruction {
            program_id: pubkey(SYSTEM_PROGRAM),
            accounts: vec![
                AccountMeta::new(*merchant, true),
                AccountMeta::new(*mint, true),
            ],
            data: create,
        },
        Instruction {
            program_id: token,
            accounts: vec![AccountMeta::new(*mint, false)],
            data: init,
        },
    ]
}

fn token_accounts_ixs(
    merchant: &Pubkey,
    mint: &Pubkey,
    owners: &[Pubkey],
    payer: &Pubkey,
) -> Vec<Instruction> {
    let token = pubkey(TOKEN_PROGRAM);
    let mut ixs: Vec<Instruction> = owners
        .iter()
        .map(|owner| Instruction {
            program_id: pq_ix::EDGENET_ASSOCIATED_TOKEN_PROGRAM,
            accounts: vec![
                AccountMeta::new(*merchant, true),
                AccountMeta::new(ata(owner, mint), false),
                AccountMeta::new_readonly(*owner, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new_readonly(pubkey(SYSTEM_PROGRAM), false),
                AccountMeta::new_readonly(token, false),
            ],
            data: vec![1],
        })
        .collect();
    let mut mint_to = vec![7u8];
    mint_to.extend(MINTED.to_le_bytes());
    ixs.push(Instruction {
        program_id: token,
        accounts: vec![
            AccountMeta::new(*mint, false),
            AccountMeta::new(ata(payer, mint), false),
            AccountMeta::new_readonly(*merchant, true),
        ],
        data: mint_to,
    });
    ixs
}

struct Session<'a> {
    edgenet: &'a Edgenet,
    program: Pubkey,
    mint: Pubkey,
    treasury: Pubkey,
    payer: &'a MlDsa44Keypair,
    merchant: &'a MlDsa44Keypair,
}

impl Session<'_> {
    fn token_program(&self) -> Pubkey {
        pubkey(TOKEN_PROGRAM)
    }

    async fn open_params(
        &self,
        rent_payer: Pubkey,
        deposit: u64,
        grace: u32,
    ) -> v1pc::OpenChannelParams {
        v1pc::OpenChannelParams {
            payer: self.payer.address(),
            rent_payer,
            payee: self.merchant.address(),
            mint: self.mint,
            authorized_signer: self.payer.address(),
            salt: u64::from_le_bytes(fresh_seed("salt")[..8].try_into().unwrap()),
            open_slot: self.edgenet.slot().await,
            deposit,
            grace_period: grace,
            recipients: vec![],
            token_program: self.token_program(),
            program_id: self.program,
        }
    }

    fn open_ix(&self, params: &v1pc::OpenChannelParams, channel: &Pubkey) -> Instruction {
        let mut open = v1pc::build_open_instruction(params);
        // Open's accounts: payer token account (6), escrow (7), ATA program (11).
        pq_ix::rebase_on_ata_program(
            &mut open,
            &pq_ix::EDGENET_ASSOCIATED_TOKEN_PROGRAM,
            &self.mint,
            &self.token_program(),
            &[(6, self.payer.address()), (7, *channel)],
            Some(11),
        );
        open
    }

    /// The payer signs a voucher (`scheme || signature`); the merchant
    /// serves the request only once it verifies.
    fn voucher(&self, channel: &Pubkey, cumulative: u64) -> ([u8; 50], Vec<u8>) {
        let voucher: [u8; 50] = v1pc::voucher_message_bytes(channel, cumulative, 0)
            .unwrap()
            .try_into()
            .unwrap();
        let typed = pq::sign_voucher(self.payer, &self.program, &voucher).unwrap();
        pq::verify_voucher(
            &self.program,
            &self.payer.address(),
            self.payer.public_key(),
            self.payer.bump(),
            &voucher,
            &typed,
        )
        .expect("merchant accepts the voucher");
        (voucher, typed)
    }

    fn settle_ix(&self, channel: &Pubkey, voucher: &([u8; 50], Vec<u8>)) -> Instruction {
        pq_ix::settle(
            &self.program,
            channel,
            &self.payer.address(),
            &voucher.0,
            &voucher.1,
        )
    }

    fn distribute_ix(&self, channel: &Pubkey, rent_payer: &Pubkey) -> Instruction {
        let mut distribute = v1pc::build_distribute_instruction(
            channel,
            &self.payer.address(),
            rent_payer,
            &self.merchant.address(),
            &self.treasury,
            &self.mint,
            &[],
            &self.token_program(),
            &self.program,
        );
        // Distribute's token accounts: escrow (3), payer (4), payee (5), treasury (6).
        pq_ix::rebase_on_ata_program(
            &mut distribute,
            &pq_ix::EDGENET_ASSOCIATED_TOKEN_PROGRAM,
            &self.mint,
            &self.token_program(),
            &[
                (3, *channel),
                (4, self.payer.address()),
                (5, self.merchant.address()),
                (6, self.treasury),
            ],
            None,
        );
        distribute
    }

    fn withdraw_payer_ix(&self, channel: &Pubkey) -> Instruction {
        Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new_readonly(self.payer.address(), true),
                AccountMeta::new(*channel, false),
                AccountMeta::new(ata(channel, &self.mint), false),
                AccountMeta::new(ata(&self.payer.address(), &self.mint), false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new_readonly(self.token_program(), false),
            ],
            data: vec![WITHDRAW_PAYER_DISCRIMINATOR],
        }
    }

    /// Channel A: cooperative close. Returns what the merchant was paid.
    async fn cooperative(&self) -> u64 {
        let (payer, merchant) = (self.payer, self.merchant);
        println!("-- channel A: cooperative close");
        let params = self
            .open_params(merchant.address(), A_DEPOSIT, A_GRACE_SECONDS)
            .await;
        let channel = v1pc::derive_channel_addresses(&params).channel;
        let open = self.open_ix(&params, &channel);

        // MPP pull mode: the client signs, the merchant verifies the client's
        // signature with its own slot still empty, then co-signs.
        let mut tx = TypedTransaction::new_unsigned(message(
            &merchant.address(),
            &[open],
            self.edgenet.blockhash().await,
            200_000,
        ));
        tx.sign_typed(payer).unwrap();
        let credential = tx.serialize().unwrap();
        let mut received = TypedTransaction::deserialize(&credential).unwrap();
        received
            .verify(&[merchant.address()])
            .expect("payer's ML-DSA signature verifies");
        received.sign_typed(merchant).unwrap();
        self.edgenet.send("open", &received).await;
        println!("channel                {channel}");

        let top_up = v1pc::build_top_up_instruction(
            &payer.address(),
            &channel,
            &self.mint,
            A_TOP_UP,
            &self.token_program(),
            &self.program,
        );
        let mut top_up = top_up;
        // topUp's token accounts: payer (2), escrow (3).
        pq_ix::rebase_on_ata_program(
            &mut top_up,
            &pq_ix::EDGENET_ASSOCIATED_TOKEN_PROGRAM,
            &self.mint,
            &self.token_program(),
            &[(2, payer.address()), (3, channel)],
            None,
        );
        self.edgenet
            .run("topUp", &[payer], &[top_up], 100_000)
            .await;

        let vouchers: Vec<_> = A_VOUCHERS
            .iter()
            .map(|c| self.voucher(&channel, *c))
            .collect();
        println!(
            "vouchers               {} accepted off-chain",
            vouchers.len()
        );

        self.edgenet
            .run(
                "settle",
                &[merchant],
                &[self.settle_ix(&channel, &vouchers[1])],
                pq_ix::SETTLE_COMPUTE_UNITS,
            )
            .await;
        let last = vouchers.last().unwrap();
        let seal = pq_ix::settle_and_seal(
            &self.program,
            &merchant.address(),
            &channel,
            Some((&payer.address(), &last.0, &last.1)),
        );
        self.edgenet
            .run(
                "settleAndSeal",
                &[merchant],
                &[seal],
                pq_ix::SETTLE_COMPUTE_UNITS,
            )
            .await;
        self.edgenet
            .run(
                "distribute",
                &[merchant],
                &[self.distribute_ix(&channel, &merchant.address())],
                200_000,
            )
            .await;
        *A_VOUCHERS.last().unwrap()
    }

    /// Channel B: the payer opens and closes on its own. Returns what the
    /// merchant was paid.
    async fn unilateral(&self) -> u64 {
        let (payer, merchant) = (self.payer, self.merchant);
        println!("-- channel B: payer-initiated close");
        let params = self
            .open_params(payer.address(), B_DEPOSIT, B_GRACE_SECONDS)
            .await;
        let channel = v1pc::derive_channel_addresses(&params).channel;
        let open = self.open_ix(&params, &channel);
        self.edgenet
            .run("open (payer pays)", &[payer], &[open], 200_000)
            .await;
        println!("channel                {channel}");

        let voucher = self.voucher(&channel, B_VOUCHER);
        self.edgenet
            .run(
                "settle",
                &[merchant],
                &[self.settle_ix(&channel, &voucher)],
                pq_ix::SETTLE_COMPUTE_UNITS,
            )
            .await;

        let request_close =
            v1pc::build_request_close_instruction(&payer.address(), &channel, &self.program);
        self.edgenet
            .run("requestClose", &[payer], &[request_close], 50_000)
            .await;
        // The program seals once `closure_started_at + grace` has passed.
        tokio::time::sleep(Duration::from_secs(u64::from(B_GRACE_SECONDS) + 2)).await;
        let seal = v1pc::build_seal_instruction(&channel, &self.program);
        self.edgenet.run("seal", &[merchant], &[seal], 50_000).await;
        self.edgenet
            .run(
                "withdrawPayer",
                &[payer],
                &[self.withdraw_payer_ix(&channel)],
                100_000,
            )
            .await;
        self.edgenet
            .run(
                "distribute",
                &[merchant],
                &[self.distribute_ix(&channel, &payer.address())],
                200_000,
            )
            .await;
        B_VOUCHER
    }
}

#[tokio::test]
async fn ml_dsa_only_mpp_sessions_on_edgenet() {
    if std::env::var("PQ_EDGENET").as_deref() != Ok("1") {
        eprintln!("skipped: set PQ_EDGENET=1 to run against edgenet");
        return;
    }
    let edgenet = Edgenet {
        http: reqwest::Client::new(),
        rpc: std::env::var("PQ_EDGENET_RPC").unwrap_or_else(|_| DEFAULT_RPC.into()),
    };
    let program =
        pubkey(&std::env::var("PQ_PROGRAM_ID").unwrap_or_else(|_| DEFAULT_PROGRAM.into()));
    let treasury = pubkey(TREASURY_OWNER);

    let payer = MlDsa44Keypair::from_seed(&payer_seed());
    let merchant = MlDsa44Keypair::from_seed(&fresh_seed("merchant"));
    let mint_key = MlDsa44Keypair::from_seed(&fresh_seed("mint"));
    let mint = mint_key.address();
    println!("payer    (ML-DSA-44)   {}", payer.address());
    println!("merchant (ML-DSA-44)   {}", merchant.address());
    println!("mint     (ML-DSA-44)   {mint}");
    for key in [&payer, &merchant, &mint_key] {
        assert!(!key.address().is_on_curve(), "typed signers are off-curve");
    }

    edgenet.airdrop(&merchant.address(), AIRDROP_LAMPORTS).await;
    edgenet.airdrop(&payer.address(), AIRDROP_LAMPORTS).await;

    println!("-- setup");
    let mint_rent = edgenet
        .call("getMinimumBalanceForRentExemption", json!([82]))
        .await
        .as_u64()
        .unwrap();
    edgenet
        .run(
            "createMint",
            &[&merchant, &mint_key],
            &create_mint_ixs(&merchant.address(), &mint, mint_rent),
            50_000,
        )
        .await;
    let owners = [payer.address(), merchant.address(), treasury];
    edgenet
        .run(
            "tokenAccounts",
            &[&merchant],
            &token_accounts_ixs(&merchant.address(), &mint, &owners, &payer.address()),
            200_000,
        )
        .await;
    let register = pq_ix::register_signer_instructions(&program, &payer.address(), &payer);
    edgenet
        .run(
            "registerSigner",
            &[&payer],
            &register,
            pq_ix::REGISTER_COMPUTE_UNITS,
        )
        .await;

    let session = Session {
        edgenet: &edgenet,
        program,
        mint,
        treasury,
        payer: &payer,
        merchant: &merchant,
    };
    let paid = session.cooperative().await + session.unilateral().await;

    assert_eq!(
        edgenet
            .token_balance(&ata(&merchant.address(), &mint))
            .await,
        paid
    );
    assert_eq!(
        edgenet.token_balance(&ata(&payer.address(), &mint)).await,
        MINTED - paid
    );
    println!(
        "-- paid {paid} to the merchant, {} back to the payer",
        MINTED - paid
    );
}
