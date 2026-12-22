use std::str::FromStr;

use solana_instruction::{AccountMeta, Instruction};
use solana_keychain::TransactionSigner;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_system_interface::instruction as system_instruction;

use crate::x402::{
    error::Error,
    protocol::schemes::exact::{
        caip2_network_for_cluster, cluster_for_caip2_network, default_token_program_for_currency,
        programs, resolve_stablecoin_mint, try_resolve_stablecoin_mint, PaymentExtensions,
        PaymentPayload, PaymentProof, PaymentRequiredEnvelope, PaymentRequirements,
        PaymentSignatureEnvelope, EXACT_SCHEME, MAX_MEMO_BYTES, SOLANA_MAINNET,
    },
    PAYMENT_REQUIRED_HEADER, SOLANA_NETWORK, X402_V1_PAYMENT_REQUIRED_HEADER, X402_VERSION_V1,
    X402_VERSION_V2,
};

/// Loaded-account-data budget an x402 `exact` client sets on a version-1
/// payment, matching the TypeScript, Go and Python reference clients.
pub const X402_LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u32 = 4 * 1024 * 1024;

// A basic transfer needs 20k CU; each additional transfer and idempotent ATA
// receives the canonical client's 15k and 40k allowance. Nine legs cap at 400k.
const BASE_COMPUTE_UNITS: u32 = 20_000;
const SPLIT_COMPUTE_UNITS: u32 = 15_000;
const ATA_COMPUTE_UNITS: u32 = 40_000;
const MAX_COMPUTE_UNITS: u32 = 400_000;

/// Build a payment transaction from x402 payment requirements.
///
/// Returns a `PaymentPayload` ready to be wrapped in `PAYMENT-SIGNATURE`.
pub async fn build_payment(
    signer: &dyn TransactionSigner,
    rpc: &RpcClient,
    requirements: &PaymentRequirements,
    max_tx_version: Option<crate::core::tx::TxVersion>,
) -> Result<PaymentPayload, Error> {
    let mut tx =
        prepare_unsigned_payment(&signer.pubkey(), rpc, requirements, max_tx_version).await?;
    crate::core::signing::sign_versioned_transaction_slot(signer, &mut tx).await?;
    let encoded = crate::core::tx::encode(&tx)?;
    Ok(PaymentPayload {
        network: requirements.network.clone(),
        proof: PaymentProof::Transaction {
            transaction: encoded,
        },
    })
}

/// Prepare an exact payment using only the buyer's public key.
///
/// Reuses the same validation, instruction construction and transaction-version
/// negotiation as [`build_payment`]. Every required signature slot is left zero;
/// this function neither signs nor submits a transaction.
///
/// Uses asynchronous RPC just as [`build_payment`] does: a supplied blockhash
/// is checked against the configured RPC, a missing blockhash is fetched, and
/// missing mint decimals are resolved on-chain.
/// The caller must validate the returned transaction against its authorization
/// before signing, persist any evidence it needs, and own submission/recovery.
pub async fn prepare_unsigned_payment(
    payer: &Pubkey,
    rpc: &RpcClient,
    requirements: &PaymentRequirements,
    max_tx_version: Option<crate::core::tx::TxVersion>,
) -> Result<solana_transaction::versioned::VersionedTransaction, Error> {
    // Only the nonblocking client is reachable here: a blocking call panics
    // on a current-thread runtime.
    let rpc = rpc.get_inner_client().as_ref();
    if !requirements.is_exact_scheme() {
        return Err(Error::InvalidPayloadType(
            "refusing to sign a non-exact offer as an exact payment".into(),
        ));
    }
    let split_legs = if crate::x402::exact::uses_split_terms(requirements) {
        Some(crate::x402::exact::payment_legs(requirements)?)
    } else {
        None
    };
    let amount: u64 = requirements
        .amount
        .parse()
        .map_err(|_| Error::Other(format!("Invalid amount: {}", requirements.amount)))?;

    let signer_pubkey = *payer;

    let recipient = Pubkey::from_str(&requirements.recipient)
        .map_err(|e| Error::Other(format!("Invalid recipient: {e}")))?;

    // scheme_exact_svm.md §1: the scheme "requires the following inside the
    // `extra` field" and lists `feePayer` (RULINGS S1). An offer without a
    // sponsor names nobody to co-sign and broadcast, so a self-paid
    // transaction would only reach a server that cannot settle it.
    let fee_payer_key = requirements.fee_payer_key.as_deref().ok_or_else(|| {
        Error::Other(
            "invalid challenge: x402 exact offer is missing the required extra.feePayer".into(),
        )
    })?;
    let fee_payer_pubkey = Pubkey::from_str(fee_payer_key)
        .map_err(|e| Error::Other(format!("Invalid fee payer: {e}")))?;

    if fee_payer_pubkey == signer_pubkey
        && split_legs
            .as_ref()
            .is_some_and(|legs| legs.iter().any(|leg| leg.ata_creation_required))
    {
        return Err(Error::Other(
            "invalid_exact_svm_splits_invalid: payer-funded ATA creation is not authorized".into(),
        ));
    }

    let mut instructions = Vec::new();

    // Compute budget. Canonical SVM exact validates these by index; on version
    // 0 they are the first two instructions, on version 1 the header config.
    // Version 1 also carries a loaded-account-data budget (§1.5: it MUST be
    // set); the reference x402 clients request 4 MiB, which covers the mainnet
    // Token-2022 program data (about 1.4 MiB) and the rest of a payment.
    let mut budget = crate::core::tx::ComputeBudget {
        loaded_accounts_data_size_limit: X402_LOADED_ACCOUNTS_DATA_SIZE_LIMIT,
        ..crate::core::tx::ComputeBudget::new(BASE_COMPUTE_UNITS, 1)
    };

    let cluster = signing_cluster(requirements)?;
    let mint = try_resolve_mint(&requirements.currency, Some(cluster))?;

    if let Some(mint_str) = mint {
        let (decimals, token_program) = payment_mint_metadata_async(rpc, requirements).await?;
        let mut resolved = requirements.clone();
        resolved.decimals = Some(decimals);
        resolved.token_program = Some(token_program);
        let requirements = &resolved;
        if let Some(legs) = split_legs.as_ref() {
            let mint_key =
                Pubkey::from_str(mint_str).map_err(|error| Error::Other(error.to_string()))?;
            let program = Pubkey::from_str(
                requirements
                    .token_program
                    .as_deref()
                    .unwrap_or(programs::TOKEN_PROGRAM),
            )
            .map_err(|error| Error::Other(error.to_string()))?;
            let creations = append_split_creations(
                rpc,
                &mut instructions,
                legs,
                &fee_payer_pubkey,
                &mint_key,
                &program,
            )
            .await;
            let extra_transfers = u32::try_from(legs.len() - 1).expect("at most eight splits");
            budget.unit_limit = (BASE_COMPUTE_UNITS
                + extra_transfers * SPLIT_COMPUTE_UNITS
                + creations * ATA_COMPUTE_UNITS)
                .min(MAX_COMPUTE_UNITS);
            for leg in legs {
                build_spl_instructions(
                    &mut instructions,
                    &signer_pubkey,
                    &leg.owner,
                    mint_str,
                    requirements,
                    leg.amount,
                    decimals,
                )?;
            }
        } else {
            build_spl_instructions(
                &mut instructions,
                &signer_pubkey,
                &recipient,
                mint_str,
                requirements,
                amount,
                decimals,
            )?;
        }
    } else {
        if split_legs.is_some() {
            return Err(Error::Other(
                "invalid_exact_svm_splits_invalid: SPL assets required".into(),
            ));
        }
        build_sol_instructions(&mut instructions, &signer_pubkey, &recipient, amount)?;
    }

    instructions.push(memo_instruction(requirements)?);

    // Resolve the blockhash without acquiring a signing capability.
    let blockhash = crate::core::blockhash::resolve_challenge_blockhash(
        rpc,
        requirements.recent_blockhash.as_deref(),
    )
    .await
    .map_err(|e| match e {
        crate::core::blockhash::ChallengeBlockhashError::Invalid(message) => Error::Other(message),
        crate::core::blockhash::ChallengeBlockhashError::Rpc(message) => Error::Rpc(message),
    })?;

    let version =
        crate::core::tx::negotiate(requirements.transaction_versions.as_deref(), max_tx_version)?;
    let tx = crate::core::tx::build_unsigned(
        version,
        &fee_payer_pubkey,
        &instructions,
        blockhash,
        Some(&budget),
    )?;

    Ok(tx)
}

/// Build a payment and return the base64-encoded `PAYMENT-SIGNATURE` header value,
/// ready to use directly with the x402 protocol.
///
/// This encodes the canonical v2 wire format expected by x402 facilitators:
/// `base64({ x402Version: X402_VERSION_V2, accepted, payload, resource?, extensions? })`
///
/// Pass `extensions` to echo the inbound `PAYMENT-REQUIRED` envelope's
/// `extensions` object back to the server with any required client info
/// appended (e.g. `payment-identifier.info.id`). See
/// [`PaymentExtensions::echoing`] and
/// [`PaymentExtensions::with_payment_identifier_id`]. Pass `None` when
/// the server didn't advertise any extensions.
pub async fn build_payment_header(
    signer: &dyn TransactionSigner,
    rpc: &RpcClient,
    requirements: &PaymentRequirements,
    extensions: Option<PaymentExtensions>,
    max_tx_version: Option<crate::core::tx::TxVersion>,
) -> Result<String, Error> {
    let payload = build_payment(signer, rpc, requirements, max_tx_version).await?;
    let envelope = PaymentSignatureEnvelope {
        scheme: None,
        network: None,
        x402_version: X402_VERSION_V2,
        accepted: Some(requirements.to_accepted_value()),
        resource: requirements.resource_info(),
        payload: payload.proof,
        extensions,
    };

    encode_payment_envelope(&envelope)
}

/// Build a legacy v1 `X-PAYMENT` header value for older integrations.
pub async fn build_payment_header_v1(
    signer: &dyn TransactionSigner,
    rpc: &RpcClient,
    requirements: &PaymentRequirements,
    max_tx_version: Option<crate::core::tx::TxVersion>,
) -> Result<String, Error> {
    let payload = build_payment(signer, rpc, requirements, max_tx_version).await?;
    let envelope = PaymentSignatureEnvelope {
        scheme: Some(EXACT_SCHEME.to_string()),
        network: Some(v1_network_for_requirements(requirements).to_string()),
        x402_version: X402_VERSION_V1,
        accepted: None,
        resource: None,
        payload: payload.proof,
        extensions: None,
    };

    encode_payment_envelope(&envelope)
}

fn encode_payment_envelope(envelope: &PaymentSignatureEnvelope) -> Result<String, Error> {
    let json = serde_json::to_string(&envelope)
        .map_err(|e| Error::Other(format!("JSON serialization failed: {e}")))?;
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        json.as_bytes(),
    ))
}

/// Client-side preferences used when picking one offer from a server's
/// `accepts` list. Mirrors the MPP TS `SelectSolanaChargeChallengeOptions`.
#[derive(Debug, Clone, Default)]
pub struct ChallengeSelection<'a> {
    /// Solana network the client is configured for (cluster slug or CAIP-2).
    /// When set, only offers on that network are selected: a client never
    /// pays on a network it was not configured for. `None` pins nothing; it
    /// prefers mainnet and otherwise takes the cheapest Solana offer.
    pub network: Option<&'a str>,
    /// Priority-ordered list of currencies the client is willing to pay in.
    /// Entries can be stablecoin symbols (`"USDC"`) or mint addresses; both
    /// resolve through `resolve_stablecoin_mint` so symbol/address are
    /// interchangeable. The first server offer matching the highest-priority
    /// currency wins. `None` falls back to "cheapest amount on the preferred
    /// network".
    pub currencies: Option<&'a [&'a str]>,
}

/// Parse an x402 challenge from response headers and/or body.
///
/// Checks for:
/// 1. `PAYMENT-REQUIRED` header containing base64-encoded JSON
/// 2. Response body with `{ "accepts": [...] }` (x402-express format)
///
/// Returns `None` if no Solana x402 challenge is found.
pub fn parse_x402_challenge(
    headers: &[(String, String)],
    body: Option<&str>,
) -> Option<PaymentRequirements> {
    parse_x402_challenge_with_selection(headers, body, &ChallengeSelection::default())
}

/// Parse an x402 challenge, preferring a specific SVM network.
pub fn parse_x402_challenge_for_network(
    headers: &[(String, String)],
    body: Option<&str>,
    preferred_network: Option<&str>,
) -> Option<PaymentRequirements> {
    parse_x402_challenge_with_selection(
        headers,
        body,
        &ChallengeSelection {
            network: preferred_network,
            currencies: None,
        },
    )
}

/// Parse an x402 challenge with full client-side selection preferences.
///
/// When `selection.currencies` is set, the first offer matching the
/// highest-priority currency is returned. When `None`, falls back to
/// cheapest-by-amount on the preferred network.
pub fn parse_x402_challenge_with_selection(
    headers: &[(String, String)],
    body: Option<&str>,
    selection: &ChallengeSelection<'_>,
) -> Option<PaymentRequirements> {
    let envelope = payment_required_envelope(headers, body)?;
    select_requirement(envelope.accepts, selection)
}

/// Parse *every* advertised x402 payment requirement, without applying client
/// selection.
///
/// [`parse_x402_challenge_with_selection`] returns a single best-fit offer; this
/// returns the whole `accepts` list so a caller can rank offers itself — for
/// example a cross-protocol token-preference selector that weighs x402 accepts
/// against MPP charge challenges. Offers are returned in server order.
pub fn parse_x402_accepts(
    headers: &[(String, String)],
    body: Option<&str>,
) -> Vec<PaymentRequirements> {
    payment_required_envelope(headers, body)
        .map(|envelope| envelope.accepts)
        .unwrap_or_default()
}

/// Extract the `PaymentRequired` envelope from a 402 response.
///
/// Checks, in order: the base64-encoded `PAYMENT-REQUIRED` header, the legacy
/// single-requirement `X402_V1_PAYMENT_REQUIRED_HEADER` (wrapped as a
/// one-element envelope so callers see a uniform shape), then the response
/// body. Shared by [`parse_x402_challenge_with_selection`] and
/// [`parse_x402_accepts`] so the header-scanning logic lives in one place.
fn payment_required_envelope(
    headers: &[(String, String)],
    body: Option<&str>,
) -> Option<PaymentRequiredEnvelope> {
    if let Some(header) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(PAYMENT_REQUIRED_HEADER))
    {
        if let Ok(decoded) =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &header.1)
        {
            if let Ok(envelope) = serde_json::from_slice::<PaymentRequiredEnvelope>(&decoded) {
                return Some(envelope.with_resource_on_accepts());
            }
        }
    }

    if let Some(header) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(X402_V1_PAYMENT_REQUIRED_HEADER))
    {
        if let Ok(requirement) = serde_json::from_str::<PaymentRequirements>(&header.1) {
            return Some(PaymentRequiredEnvelope {
                x402_version: X402_VERSION_V1,
                resource: None,
                accepts: vec![requirement],
                error: None,
                extensions: None,
            });
        }
    }

    if let Some(body) = body {
        if let Ok(envelope) = serde_json::from_str::<PaymentRequiredEnvelope>(body) {
            return Some(envelope.with_resource_on_accepts());
        }
    }

    None
}

fn select_requirement(
    accepts: Vec<PaymentRequirements>,
    selection: &ChallengeSelection<'_>,
) -> Option<PaymentRequirements> {
    let preferred_network = selection
        .network
        .map(caip2_network_for_cluster)
        .unwrap_or(SOLANA_MAINNET);

    fn amount(requirement: &PaymentRequirements) -> u64 {
        requirement.amount.parse::<u64>().unwrap_or(u64::MAX)
    }

    fn network_matches(requirement: &PaymentRequirements, preferred: &str) -> bool {
        requirement.network == preferred
            || (preferred == SOLANA_MAINNET && requirement.network == SOLANA_NETWORK)
            || requirement
                .cluster
                .as_deref()
                .map(caip2_network_for_cluster)
                .is_some_and(|network| network == preferred)
    }

    let solana_accepts: Vec<_> = accepts
        .into_iter()
        .filter(|requirement| cluster_for_caip2_network(&requirement.network).is_some())
        .collect();

    let on_preferred_network: Vec<&PaymentRequirements> = solana_accepts
        .iter()
        .filter(|requirement| network_matches(requirement, preferred_network))
        .collect();

    // Currency-preference path: iterate the client's accepted currencies in
    // priority order, returning the first server offer that matches.
    // Symbols and mint addresses are interchangeable — both resolve through
    // `resolve_stablecoin_mint`.
    if let Some(currencies) = selection.currencies {
        for accepted_currency in currencies {
            if let Some(matched) = on_preferred_network.iter().find(|requirement| {
                currencies_match(
                    &requirement.currency,
                    accepted_currency,
                    requirement.cluster.as_deref(),
                )
            }) {
                return Some((*matched).clone());
            }
        }
        // No accepted-currency match on the preferred network. Don't fall
        // back to cheapest — the client explicitly listed currencies it's
        // willing to pay; offering them anything else would be wrong.
        return None;
    }

    // No currency preference: pick cheapest on the preferred network. Only a
    // client that pinned no network falls back to the overall cheapest; a
    // configured network is a requirement, never a preference.
    let cheapest = on_preferred_network
        .into_iter()
        .min_by_key(|requirement| amount(requirement))
        .cloned();
    if selection.network.is_some() {
        return cheapest;
    }
    cheapest.or_else(|| solana_accepts.into_iter().min_by_key(amount))
}

/// Currency equivalence: `accepted` (client's preference, symbol or mint)
/// resolves to the same on-chain mint as `offered` (server's offer).
fn currencies_match(offered: &str, accepted: &str, cluster: Option<&str>) -> bool {
    let offered_mint = resolve_stablecoin_mint(offered, cluster).unwrap_or(offered);
    let accepted_mint = resolve_stablecoin_mint(accepted, cluster).unwrap_or(accepted);
    offered_mint == accepted_mint
}

fn memo_instruction(requirements: &PaymentRequirements) -> Result<Instruction, Error> {
    let data = if let Some(memo) = requirements
        .extra
        .as_ref()
        .and_then(|extra| extra.get("memo"))
        .and_then(|memo| memo.as_str())
    {
        let bytes = memo.as_bytes().to_vec();
        if bytes.len() > MAX_MEMO_BYTES {
            return Err(Error::Other(format!(
                "extra.memo exceeds maximum {MAX_MEMO_BYTES} bytes"
            )));
        }
        bytes
    } else {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|e| Error::Other(format!("Failed to generate nonce: {e}")))?;
        nonce
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .into_bytes()
    };

    Ok(Instruction {
        program_id: Pubkey::from_str(programs::MEMO_PROGRAM)
            .map_err(|e| Error::Other(e.to_string()))?,
        accounts: vec![],
        data,
    })
}

/// Token decimals an SPL exact payment is signed at: the challenge's
/// `decimals`, or the mint's on-chain decimals when the challenge omits them.
/// Never assumed. Callers that value the payment before signing (e.g. a
/// spending policy) must use this, not a fixed scale.
pub fn payment_decimals(rpc: &RpcClient, requirements: &PaymentRequirements) -> Result<u8, Error> {
    if let Some(decimals) = requirements.decimals {
        return Ok(decimals);
    }
    let mint = decimals_mint(requirements)?;
    let account = rpc
        .get_account(&mint)
        .map_err(|e| Error::Rpc(format!("failed to read mint {mint}: {e}")))?;
    mint_decimals(&mint, &account.owner, &account.data)
}

/// [`payment_decimals`] without blocking the async runtime on the mint read.
async fn payment_mint_metadata_async(
    rpc: &solana_rpc_client::nonblocking::rpc_client::RpcClient,
    requirements: &PaymentRequirements,
) -> Result<(u8, String), Error> {
    if let (Some(decimals), Some(program)) =
        (requirements.decimals, requirements.token_program.as_ref())
    {
        if program != programs::TOKEN_PROGRAM && program != programs::TOKEN_2022_PROGRAM {
            return Err(Error::Other(
                "invalid challenge: unsupported token program".into(),
            ));
        }
        return Ok((decimals, program.clone()));
    }
    let mint = decimals_mint(requirements)?;
    let account = rpc
        .get_account(&mint)
        .await
        .map_err(|error| Error::Rpc(format!("failed to read mint {mint}: {error}")))?;
    let decimals = mint_decimals(&mint, &account.owner, &account.data)?;
    if requirements.decimals.is_some_and(|hint| hint != decimals)
        || requirements
            .token_program
            .as_ref()
            .is_some_and(|hint| hint != &account.owner.to_string())
    {
        return Err(Error::Other(
            "invalid challenge: mint metadata hints disagree with the mint".into(),
        ));
    }
    Ok((decimals, account.owner.to_string()))
}

fn decimals_mint(requirements: &PaymentRequirements) -> Result<Pubkey, Error> {
    let cluster = signing_cluster(requirements)?;
    let mint = try_resolve_mint(&requirements.currency, Some(cluster))?
        .ok_or_else(|| Error::Other("native SOL has no token decimals".into()))?;
    Pubkey::from_str(mint).map_err(|e| Error::Other(format!("Invalid mint: {e}")))
}

fn mint_decimals(mint: &Pubkey, owner: &Pubkey, data: &[u8]) -> Result<u8, Error> {
    let owner = owner.to_string();
    if owner != programs::TOKEN_PROGRAM && owner != programs::TOKEN_2022_PROGRAM {
        return Err(Error::Other(format!("{mint} is not an SPL token mint")));
    }
    // SPL Token and Token-2022 mints store decimals at byte 44.
    data.get(MINT_DECIMALS_OFFSET)
        .copied()
        .ok_or_else(|| Error::Other(format!("{mint} is not an SPL token mint")))
}

const MINT_DECIMALS_OFFSET: usize = 44;

/// The cluster the payment is signed for. The network must be a recognized
/// Solana network, and an explicit cluster must agree with it.
fn signing_cluster(requirements: &PaymentRequirements) -> Result<&'static str, Error> {
    let network = cluster_for_caip2_network(&requirements.network).ok_or_else(|| {
        Error::Other(format!(
            "Unsupported x402 network: {}",
            requirements.network
        ))
    })?;
    if let Some(cluster) = requirements.cluster.as_deref() {
        if cluster_for_caip2_network(cluster) != Some(network) {
            return Err(Error::Other(format!(
                "x402 cluster `{cluster}` does not match network {}",
                requirements.network
            )));
        }
    }
    Ok(network)
}

fn v1_network_for_requirements(requirements: &PaymentRequirements) -> &'static str {
    match requirements
        .cluster
        .as_deref()
        .unwrap_or(requirements.network.as_str())
    {
        "devnet" | "solana-devnet" | crate::x402::protocol::schemes::exact::SOLANA_DEVNET => {
            "solana-devnet"
        }
        _ => SOLANA_NETWORK,
    }
}

// ── Private helpers ──

fn build_sol_instructions(
    instructions: &mut Vec<Instruction>,
    signer_pubkey: &Pubkey,
    recipient: &Pubkey,
    amount: u64,
) -> Result<(), Error> {
    instructions.push(system_instruction::transfer(
        signer_pubkey,
        recipient,
        amount,
    ));
    Ok(())
}

fn build_spl_instructions(
    instructions: &mut Vec<Instruction>,
    signer_pubkey: &Pubkey,
    recipient: &Pubkey,
    spl: &str,
    requirements: &PaymentRequirements,
    amount: u64,
    decimals: u8,
) -> Result<(), Error> {
    let mint = Pubkey::from_str(spl).map_err(|e| Error::Other(format!("Invalid mint: {e}")))?;
    let token_program =
        Pubkey::from_str(requirements.token_program.as_deref().unwrap_or_else(|| {
            default_token_program_for_currency(
                &requirements.currency,
                requirements.cluster.as_deref(),
            )
        }))
        .map_err(|e| Error::Other(format!("Invalid token program: {e}")))?;
    let source_ata = get_associated_token_address(signer_pubkey, &mint, &token_program);
    let dest_ata = get_associated_token_address(recipient, &mint, &token_program);

    instructions.push(transfer_checked_ix(
        &token_program,
        &source_ata,
        &mint,
        &dest_ata,
        signer_pubkey,
        amount,
        decimals,
    ));

    Ok(())
}

async fn append_split_creations(
    rpc: &solana_rpc_client::nonblocking::rpc_client::RpcClient,
    instructions: &mut Vec<Instruction>,
    legs: &[crate::x402::exact::PaymentLeg],
    payer: &Pubkey,
    mint: &Pubkey,
    program: &Pubkey,
) -> u32 {
    let marked: Vec<_> = legs
        .iter()
        .filter(|leg| leg.ata_creation_required)
        .collect();
    if marked.is_empty() {
        return 0;
    }
    assert!(marked.len() <= crate::x402::exact::MAX_SPLITS + 1);
    let addresses: Vec<_> = marked
        .iter()
        .map(|leg| get_associated_token_address(&leg.owner, mint, program))
        .collect();
    // One bounded batch avoids an RPC round trip per recipient. If state cannot
    // be confirmed, §5.4 requires idempotent creation rather than assuming it exists.
    let exists: Vec<bool> = match rpc.get_multiple_accounts(&addresses).await {
        Ok(accounts) if accounts.len() == marked.len() => {
            use crate::core::payment_channel::token_account::{
                decode_token_account, TOKEN_ACCOUNT_FROZEN, TOKEN_ACCOUNT_INITIALIZED,
                TOKEN_ACCOUNT_LEN,
            };
            accounts
                .iter()
                .zip(&marked)
                .map(|(account, leg)| {
                    account.as_ref().is_some_and(|account| {
                        if account.owner != *program {
                            return false;
                        }
                        account
                            .data
                            .get(..TOKEN_ACCOUNT_LEN)
                            .and_then(decode_token_account)
                            .is_some_and(|state| {
                                state.mint == *mint
                                    && state.owner == leg.owner
                                    && matches!(
                                        state.state,
                                        TOKEN_ACCOUNT_INITIALIZED | TOKEN_ACCOUNT_FROZEN
                                    )
                            })
                    })
                })
                .collect()
        }
        Ok(_) | Err(_) => vec![false; marked.len()],
    };
    assert_eq!(exists.len(), marked.len());
    let mut count = 0;
    for (leg, exists) in marked.into_iter().zip(exists) {
        if !exists {
            instructions.push(create_split_ata(payer, &leg.owner, mint, program));
            count += 1;
        }
    }
    count
}

fn create_split_ata(
    payer: &Pubkey,
    owner: &Pubkey,
    mint: &Pubkey,
    program: &Pubkey,
) -> Instruction {
    Instruction {
        program_id: Pubkey::from_str(programs::ASSOCIATED_TOKEN_PROGRAM)
            .expect("constant program key"),
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(get_associated_token_address(owner, mint, program), false),
            AccountMeta::new_readonly(*owner, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(Pubkey::default(), false),
            AccountMeta::new_readonly(*program, false),
        ],
        data: vec![1],
    }
}

/// Derive the Associated Token Account address (PDA).
fn get_associated_token_address(owner: &Pubkey, mint: &Pubkey, token_program: &Pubkey) -> Pubkey {
    let ata_program = Pubkey::from_str(programs::ASSOCIATED_TOKEN_PROGRAM).unwrap();
    let seeds = &[owner.as_ref(), token_program.as_ref(), mint.as_ref()];
    Pubkey::find_program_address(seeds, &ata_program).0
}

/// Build a TransferChecked instruction.
fn transfer_checked_ix(
    token_program: &Pubkey,
    source: &Pubkey,
    mint: &Pubkey,
    destination: &Pubkey,
    authority: &Pubkey,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = vec![12u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);

    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

/// Resolve a currency to an optional mint address.
///
/// Returns `None` for native SOL, or `Some(mint_address)` for SPL tokens.
#[cfg(test)]
fn resolve_mint<'a>(currency: &'a str, cluster: Option<&str>) -> Option<&'a str> {
    resolve_stablecoin_mint(currency, cluster)
}

fn try_resolve_mint<'a>(
    currency: &'a str,
    cluster: Option<&str>,
) -> Result<Option<&'a str>, Error> {
    try_resolve_stablecoin_mint(currency, cluster)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x402::{
        protocol::schemes::exact::{mints, SOLANA_DEVNET},
        X402_VERSION_FIELD,
    };
    use async_trait::async_trait;
    use solana_hash::Hash;
    use solana_keychain::{SignerError, SolanaSigner};
    use solana_message::VersionedMessage;
    use solana_signature::Signature;
    use solana_transaction::versioned::VersionedTransaction;

    struct MockSigner {
        pubkey: Pubkey,
        fail_sign: bool,
    }

    #[async_trait]
    impl SolanaSigner for MockSigner {
        fn pubkey(&self) -> solana_pubkey::Pubkey {
            self.pubkey
        }

        async fn sign_message(
            &self,
            _message: &[u8],
        ) -> Result<solana_signature::Signature, SignerError> {
            if self.fail_sign {
                Err(SignerError::SigningFailed("boom".to_string()))
            } else {
                Ok(Signature::from([7u8; 64]))
            }
        }

        async fn is_available(&self) -> bool {
            true
        }
    }

    #[async_trait]
    impl solana_keychain::TransactionSigner for MockSigner {
        async fn sign_transaction(
            &self,
            tx: &mut solana_transaction::versioned::VersionedTransaction,
        ) -> Result<solana_keychain::SignTransactionResult, SignerError> {
            if self.fail_sign {
                return Err(SignerError::SigningFailed("boom".to_string()));
            }
            let signature = Signature::from([7u8; 64]);
            solana_keychain::transaction_util::TransactionUtil::add_signature_to_transaction(
                tx,
                &self.pubkey,
                signature,
            )?;
            let signed = (
                solana_keychain::transaction_util::TransactionUtil::serialize_transaction(tx)?,
                signature,
            );
            Ok(
                solana_keychain::transaction_util::TransactionUtil::classify_signed_transaction(
                    tx, signed,
                ),
            )
        }
    }

    /// The sponsor every test offer names in `extra.feePayer`.
    const TEST_SPONSOR: &str = "EwWqGE4ZFKLofuestmU4LDdK7XM1N4ALgdZccwYugwGd";

    fn test_requirements(currency: &str) -> PaymentRequirements {
        PaymentRequirements {
            network: SOLANA_DEVNET.to_string(),
            cluster: Some("devnet".to_string()),
            recipient: Pubkey::new_unique().to_string(),
            amount: "1000".to_string(),
            currency: currency.to_string(),
            decimals: if crate::x402::protocol::schemes::exact::is_native_sol(currency) {
                None
            } else {
                Some(6)
            },
            token_program: Some(programs::TOKEN_PROGRAM.to_string()),
            resource: "/resource".to_string(),
            description: Some("test".to_string()),
            max_age: Some(60),
            recent_blockhash: Some(Hash::new_from_array([5u8; 32]).to_string()),
            // scheme_exact_svm.md §1 requires `extra.feePayer` (RULINGS S1).
            fee_payer: Some(true),
            fee_payer_key: Some(TEST_SPONSOR.to_string()),
            extra: None,
            accepted: None,
            resource_info: None,
            transaction_versions: None,
        }
    }

    fn decode_tx(encoded: &str) -> VersionedTransaction {
        crate::core::tx::decode(encoded).unwrap()
    }

    fn memo_instruction_from_tx(
        tx: &VersionedTransaction,
    ) -> &solana_message::compiled_instruction::CompiledInstruction {
        let memo_program = Pubkey::from_str(programs::MEMO_PROGRAM).unwrap();
        tx.message
            .instructions()
            .iter()
            .find(|instruction| {
                tx.message
                    .static_account_keys()
                    .get(instruction.program_id_index as usize)
                    == Some(&memo_program)
            })
            .expect("memo instruction")
    }

    #[test]
    fn parse_x402_express_body() {
        let body = serde_json::json!({
            X402_VERSION_FIELD: X402_VERSION_V1,
            "error": "PAYMENT-SIGNATURE header is required",
            "accepts": [{
                "scheme": EXACT_SCHEME,
                "network": "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
                "maxAmountRequired": "1000",
                "resource": "http://localhost:3402/x402/joke",
                "description": "A random joke",
                "payTo": "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY",
                "maxTimeoutSeconds": 60,
                "asset": "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
                "extra": { "feePayer": "6AfzJJo1KfhNWKe56wa5EWszTNQ7B1W5Kfh5SY2JkRGQ" }
            }]
        })
        .to_string();

        let req =
            parse_x402_challenge_with_selection(&[], Some(&body), &ChallengeSelection::default())
                .unwrap();
        assert_eq!(req.amount, "1000");
        assert_eq!(
            req.recipient,
            "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY"
        );
        assert_eq!(
            req.cluster.as_deref(),
            Some(crate::x402::protocol::schemes::exact::SOLANA_DEVNET)
        );
        assert_eq!(req.fee_payer, Some(true));
        assert_eq!(
            req.fee_payer_key.as_deref(),
            Some("6AfzJJo1KfhNWKe56wa5EWszTNQ7B1W5Kfh5SY2JkRGQ")
        );
        assert_eq!(req.currency, "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU");
    }

    #[test]
    fn parse_x402_express_body_no_solana() {
        let body = r#"{ "accepts": [{ "network": "foo:bar" }] }"#;
        assert!(parse_x402_challenge_with_selection(
            &[],
            Some(body),
            &ChallengeSelection::default()
        )
        .is_none());
    }

    // ── Client-side selection ──────────────────────────────────────────────

    fn multi_currency_body() -> String {
        // Server offers USDC and PYUSD on devnet, plus a SOL fallback.
        serde_json::json!({
            X402_VERSION_FIELD: X402_VERSION_V2,
            "accepts": [
                {
                    "scheme": EXACT_SCHEME,
                    "network": SOLANA_DEVNET,
                    "amount": "1000000",
                    "asset": mints::USDC_DEVNET,
                    "payTo": "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY",
                    "maxTimeoutSeconds": 60,
                    "extra": { "decimals": 6 }
                },
                {
                    "scheme": EXACT_SCHEME,
                    "network": SOLANA_DEVNET,
                    "amount": "1000000",
                    "asset": mints::PYUSD_DEVNET,
                    "payTo": "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY",
                    "maxTimeoutSeconds": 60,
                    "extra": { "decimals": 6 }
                },
                {
                    "scheme": EXACT_SCHEME,
                    "network": SOLANA_DEVNET,
                    "amount": "5000",
                    "asset": "SOL",
                    "payTo": "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY",
                    "maxTimeoutSeconds": 60
                }
            ]
        })
        .to_string()
    }

    #[test]
    fn select_picks_first_in_preferred_currency_order() {
        // Client's first choice is PYUSD; the offer list contains both USDC
        // and PYUSD. The client must get PYUSD even though USDC is listed
        // first by the server.
        let body = multi_currency_body();
        let selection = ChallengeSelection {
            network: Some("devnet"),
            currencies: Some(&["PYUSD", "USDC"]),
        };
        let req = parse_x402_challenge_with_selection(&[], Some(&body), &selection).unwrap();
        assert_eq!(req.currency, mints::PYUSD_DEVNET);
    }

    #[test]
    fn select_falls_back_to_second_choice_when_first_unavailable() {
        // Client wants USDT first, then USDC. Server doesn't offer USDT.
        let body = multi_currency_body();
        let selection = ChallengeSelection {
            network: Some("devnet"),
            currencies: Some(&["USDT", "USDC"]),
        };
        let req = parse_x402_challenge_with_selection(&[], Some(&body), &selection).unwrap();
        assert_eq!(req.currency, mints::USDC_DEVNET);
    }

    #[test]
    fn select_returns_none_when_no_currency_matches_client_list() {
        // Client only accepts USDT; server offers USDC, PYUSD, SOL. No
        // match → return None (don't fall back to something the client
        // didn't list).
        let body = multi_currency_body();
        let selection = ChallengeSelection {
            network: Some("devnet"),
            currencies: Some(&["USDT"]),
        };
        assert!(parse_x402_challenge_with_selection(&[], Some(&body), &selection).is_none());
    }

    #[test]
    fn select_accepts_mint_addresses_as_currency_keys() {
        // Client passes the on-chain mint address instead of the symbol.
        // `currencies_match` should resolve both sides and accept the offer.
        let body = multi_currency_body();
        let selection = ChallengeSelection {
            network: Some("devnet"),
            currencies: Some(&[mints::USDC_DEVNET]),
        };
        let req = parse_x402_challenge_with_selection(&[], Some(&body), &selection).unwrap();
        assert_eq!(req.currency, mints::USDC_DEVNET);
    }

    /// A client configured for a network never pays an offer on another
    /// one, even when nothing else is offered; an unpinned client still
    /// takes the cheapest Solana offer.
    #[test]
    fn select_never_leaves_the_configured_network() {
        let body = multi_currency_body();
        let mainnet = ChallengeSelection {
            network: Some("mainnet"),
            currencies: None,
        };
        assert!(parse_x402_challenge_with_selection(&[], Some(&body), &mainnet).is_none());
        let devnet = ChallengeSelection {
            network: Some("devnet"),
            currencies: None,
        };
        assert!(parse_x402_challenge_with_selection(&[], Some(&body), &devnet).is_some());
        assert!(parse_x402_challenge_with_selection(
            &[],
            Some(&body),
            &ChallengeSelection::default()
        )
        .is_some());
    }

    #[test]
    fn select_no_preference_picks_cheapest() {
        // Backward-compat: when no currency preference is given, pick the
        // cheapest by amount on the preferred network. SOL costs 5000 base
        // units in the fixture, the stablecoins cost 1_000_000 — SOL wins.
        let body = multi_currency_body();
        let selection = ChallengeSelection {
            network: Some("devnet"),
            currencies: None,
        };
        let req = parse_x402_challenge_with_selection(&[], Some(&body), &selection).unwrap();
        assert_eq!(req.currency, "SOL");
    }

    #[test]
    fn parse_x402_header_format() {
        let json = serde_json::json!({
            X402_VERSION_FIELD: X402_VERSION_V1,
            "accepts": [{
                "scheme": EXACT_SCHEME,
                "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
                "payTo": "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY",
                "amount": "10000",
                "asset": "USDC",
                "resource": "/api/v1/data",
                "extra": { "decimals": 6 }
            }]
        });

        let headers = vec![(
            PAYMENT_REQUIRED_HEADER.to_string(),
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                json.to_string().as_bytes(),
            ),
        )];

        let req = parse_x402_challenge(&headers, None).unwrap();
        assert_eq!(req.amount, "10000");
        assert_eq!(req.currency, "USDC");
    }

    #[test]
    fn parse_x402_v2_auth_only_header_returns_none() {
        let json = serde_json::json!({
            X402_VERSION_FIELD: X402_VERSION_V2,
            "accepts": [],
            "extensions": {
                crate::x402::SIGN_IN_WITH_X: {
                    "domain": "api.example.com",
                    "uri": "https://api.example.com",
                    "version": "1",
                    "nonce": "nonce-123",
                    "issuedAt": "2026-04-27T00:00:00Z",
                    "supportedChains": [{
                        "chainId": SOLANA_MAINNET,
                        "type": "ed25519",
                        "signatureScheme": "siws"
                    }]
                }
            }
        });
        let headers = vec![(
            PAYMENT_REQUIRED_HEADER.to_string(),
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                json.to_string().as_bytes(),
            ),
        )];

        assert!(parse_x402_challenge(&headers, None).is_none());
    }

    #[test]
    fn parse_x402_v2_header_preserves_selected_accepted_and_resource() {
        let selected = serde_json::json!({
            "scheme": EXACT_SCHEME,
            "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            "amount": "1000",
            "asset": mints::USDT_MAINNET,
            "payTo": "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY",
            "maxTimeoutSeconds": 300,
            "extra": {
                "feePayer": "6AfzJJo1KfhNWKe56wa5EWszTNQ7B1W5Kfh5SY2JkRGQ",
                "recentBlockhash": Hash::new_from_array([9u8; 32]).to_string(),
                "tokenProgram": programs::TOKEN_PROGRAM,
                "decimals": 6
            }
        });
        let json = serde_json::json!({
            X402_VERSION_FIELD: X402_VERSION_V2,
            "resource": { "url": "https://api.example.test/data", "description": "Data" },
            "accepts": [
                {
                    "scheme": EXACT_SCHEME,
                    "network": "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
                    "amount": "1",
                    "asset": "devnet-token",
                    "payTo": "devnet-recipient",
                    "maxTimeoutSeconds": 300,
                    "extra": {}
                },
                selected.clone()
            ]
        });
        let headers = vec![(
            PAYMENT_REQUIRED_HEADER.to_string(),
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                json.to_string().as_bytes(),
            ),
        )];

        let req = parse_x402_challenge(&headers, None).unwrap();
        assert_eq!(req.amount, "1000");
        assert_eq!(req.currency, mints::USDT_MAINNET);
        assert_eq!(req.accepted.as_ref(), Some(&selected));
        assert_eq!(
            req.resource_info
                .as_ref()
                .map(|resource| resource.url.as_str()),
            Some("https://api.example.test/data")
        );
    }

    #[test]
    fn parse_x402_challenge_from_body() {
        let body = serde_json::json!({
            X402_VERSION_FIELD: X402_VERSION_V1,
            "accepts": [{
                "scheme": EXACT_SCHEME,
                "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
                "maxAmountRequired": "5000",
                "payTo": "abc123",
                "asset": "SOL",
                "resource": "/test"
            }]
        })
        .to_string();

        let headers: Vec<(String, String)> = vec![];
        let req = parse_x402_challenge(&headers, Some(&body)).unwrap();
        assert_eq!(req.amount, "5000");
        assert_eq!(req.recipient, "abc123");
        assert_eq!(
            req.cluster.as_deref(),
            Some(crate::x402::protocol::schemes::exact::SOLANA_MAINNET)
        );
    }

    #[test]
    fn parse_x402_challenge_prefers_header() {
        let header_json = serde_json::json!({
            X402_VERSION_FIELD: X402_VERSION_V1,
            "accepts": [{
                "scheme": EXACT_SCHEME,
                "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
                "payTo": "from-header",
                "amount": "100",
                "asset": "SOL",
                "resource": "/test"
            }]
        });
        let headers = vec![(
            PAYMENT_REQUIRED_HEADER.to_string(),
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                header_json.to_string().as_bytes(),
            ),
        )];
        let body = r#"{ "accepts": [{ "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "payTo": "from-body", "maxAmountRequired": "999", "asset": "SOL", "resource": "/test" }] }"#;

        let req = parse_x402_challenge(&headers, Some(body)).unwrap();
        assert_eq!(req.recipient, "from-header");
        assert_eq!(req.amount, "100");
    }

    #[test]
    fn parse_invalid_returns_none() {
        assert!(parse_x402_challenge_with_selection(
            &[],
            Some("not json"),
            &ChallengeSelection::default()
        )
        .is_none());
        assert!(parse_x402_challenge(&[], None).is_none());
        assert!(parse_x402_challenge(&[], Some("garbage")).is_none());
    }

    #[test]
    fn resolve_mint_known_symbols() {
        assert_eq!(resolve_mint("SOL", None), None);
        assert_eq!(resolve_mint("sol", None), None);
        assert_eq!(
            resolve_mint("USDC", None),
            Some("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
        );
        assert_eq!(
            resolve_mint("USDC", Some("devnet")),
            Some("4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU")
        );
        assert_eq!(resolve_mint("USDT", None), Some(mints::USDT_MAINNET));
        assert_eq!(resolve_mint("USDG", None), Some(mints::USDG_MAINNET));
        assert_eq!(
            resolve_mint("USDG", Some("devnet")),
            Some(mints::USDG_DEVNET)
        );
        assert_eq!(resolve_mint("PYUSD", None), Some(mints::PYUSD_MAINNET));
        assert_eq!(
            resolve_mint("PYUSD", Some("devnet")),
            Some(mints::PYUSD_DEVNET)
        );
        assert_eq!(resolve_mint("CASH", None), Some(mints::CASH_MAINNET));
    }

    #[test]
    fn resolve_mint_passthrough() {
        let addr = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        assert_eq!(resolve_mint(addr, None), Some(addr));
    }

    #[tokio::test]
    async fn build_payment_refuses_a_challenged_blockhash_its_cluster_does_not_know() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let requirements = test_requirements("SOL");
        assert!(requirements.recent_blockhash.is_some());

        let error = build_payment(
            &signer,
            &crate::core::blockhash::mock_blockhash_rpc(false),
            &requirements,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("not a live blockhash"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn build_payment_for_sol_uses_recipient_and_memo() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let requirements = test_requirements("SOL");

        let payload = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap();
        assert_eq!(payload.network, SOLANA_DEVNET);
        let PaymentProof::Transaction { transaction } = payload.proof else {
            panic!("expected transaction payload");
        };
        let tx = decode_tx(&transaction);
        assert!(tx.message.static_account_keys().contains(&signer.pubkey));
        assert_eq!(tx.message.instructions().len(), 4);
        let memo_ix = memo_instruction_from_tx(&tx);
        assert!(memo_ix.accounts.is_empty());
        assert_eq!(memo_ix.data.len(), 32);
        assert!(std::str::from_utf8(&memo_ix.data)
            .unwrap()
            .chars()
            .all(|ch| ch.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn sponsored_payment_signs_only_the_payer_slot() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let sponsor = Pubkey::new_unique();
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut requirements = test_requirements("SOL");
        requirements.fee_payer = Some(true);
        requirements.fee_payer_key = Some(sponsor.to_string());

        let payload = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap();
        let PaymentProof::Transaction { transaction } = payload.proof else {
            panic!("expected transaction payload");
        };
        let tx = decode_tx(&transaction);
        assert!(matches!(&tx.message, VersionedMessage::V0(_)));
        assert_eq!(tx.message.static_account_keys()[0], sponsor);

        let signer_index = tx
            .message
            .static_account_keys()
            .iter()
            .position(|key| key == &signer.pubkey)
            .unwrap();
        assert_ne!(signer_index, 0);
        assert_eq!(tx.signatures[0], Signature::default());
        assert_eq!(tx.signatures[signer_index], Signature::from([7u8; 64]));
    }

    #[tokio::test]
    async fn build_payment_for_spl_adds_token_instructions() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let requirements = test_requirements("USDC");

        let payload = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap();
        let PaymentProof::Transaction { transaction } = payload.proof else {
            panic!("expected transaction payload");
        };
        let tx = decode_tx(&transaction);
        assert_eq!(tx.message.instructions().len(), 4);
        assert_eq!(tx.message.instructions()[0].data[0], 2);
        assert_eq!(tx.message.instructions()[1].data[0], 3);
        assert!(memo_instruction_from_tx(&tx).accounts.is_empty());
    }

    #[tokio::test]
    async fn build_payment_uses_server_requested_memo() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut requirements = test_requirements("USDC");
        requirements.extra = Some(serde_json::json!({ "memo": "order_12345" }));

        let payload = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap();
        let PaymentProof::Transaction { transaction } = payload.proof else {
            panic!("expected transaction payload");
        };
        let tx = decode_tx(&transaction);
        let memo_ix = memo_instruction_from_tx(&tx);

        assert!(memo_ix.accounts.is_empty());
        assert_eq!(memo_ix.data, b"order_12345");
    }

    #[tokio::test]
    async fn build_payment_without_server_memo_generates_unique_nonce_memos() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let requirements = test_requirements("USDC");

        let first = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap();
        let second = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap();
        let PaymentProof::Transaction { transaction: first } = first.proof else {
            panic!("expected transaction payload");
        };
        let PaymentProof::Transaction {
            transaction: second,
        } = second.proof
        else {
            panic!("expected transaction payload");
        };
        let first_tx = decode_tx(&first);
        let second_tx = decode_tx(&second);
        let first_memo = std::str::from_utf8(&memo_instruction_from_tx(&first_tx).data).unwrap();
        let second_memo = std::str::from_utf8(&memo_instruction_from_tx(&second_tx).data).unwrap();

        assert_ne!(first, second);
        assert_ne!(first_memo, second_memo);
        assert_eq!(first_memo.len(), 32);
        assert_eq!(second_memo.len(), 32);
        assert!(first_memo.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert!(second_memo.chars().all(|ch| ch.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn build_payment_header_wraps_exact_envelope() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let requirements = test_requirements("SOL");

        let header = build_payment_header(&signer, &rpc, &requirements, None, None)
            .await
            .unwrap();
        let decoded =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, header).unwrap();
        let envelope: PaymentSignatureEnvelope = serde_json::from_slice(&decoded).unwrap();
        assert!(envelope.scheme.is_none());
        assert!(envelope.network.is_none());
        assert_eq!(envelope.x402_version, X402_VERSION_V2);
        assert!(envelope.accepted.is_some());
        assert!(envelope.extensions.is_none());
    }

    #[tokio::test]
    async fn marked_ata_creation_requires_confirmed_initialized_token_state() {
        use solana_rpc_client_api::request::RpcRequest;
        for program in [programs::TOKEN_PROGRAM, programs::TOKEN_2022_PROGRAM] {
            for state in [None, Some(0u8), Some(1u8)] {
                let signer = MockSigner {
                    pubkey: Pubkey::new_unique(),
                    fail_sign: false,
                };
                let mut route = test_requirements("USDC");
                let mint = Pubkey::from_str(mints::USDC_DEVNET).unwrap();
                let recipient = Pubkey::from_str(&route.recipient).unwrap();
                route.fee_payer = Some(true);
                route.fee_payer_key = Some(Pubkey::new_unique().to_string());
                route.token_program = Some(program.into());
                route.extra = Some(serde_json::json!({"ataCreationRequired":true}));
                let mut data = vec![0u8; 165];
                data[..32].copy_from_slice(mint.as_ref());
                data[32..64].copy_from_slice(recipient.as_ref());
                data[108] = state.unwrap_or(0);
                let owner = if state.is_none() {
                    data.clear();
                    programs::SYSTEM_PROGRAM
                } else {
                    program
                };
                let rpc = RpcClient::new_mock_with_mocks("succeeds".to_string(),[
                    (RpcRequest::GetMultipleAccounts, serde_json::json!({"context":{"slot":1},"value":[{
                        "owner":owner,"lamports":1000,"executable":false,"rentEpoch":0,
                        "data":[base64::Engine::encode(&base64::engine::general_purpose::STANDARD,&data),"base64"]}]})),
                    (RpcRequest::IsBlockhashValid, serde_json::json!({"context":{"slot":1},"value":true}))
                ].into_iter().collect());
                let payload = build_payment(&signer, &rpc, &route, None).await.unwrap();
                let PaymentProof::Transaction { transaction } = payload.proof else {
                    panic!("transaction proof");
                };
                let transaction = decode_tx(&transaction);
                let count = transaction
                    .message
                    .instructions()
                    .iter()
                    .filter(|instruction| {
                        transaction.message.static_account_keys()
                            [usize::from(instruction.program_id_index)]
                        .to_string()
                            == programs::ASSOCIATED_TOKEN_PROGRAM
                    })
                    .count();
                assert_eq!(count, usize::from(state != Some(1)));
            }
        }
    }

    #[tokio::test]
    async fn sponsored_ata_creation_never_uses_the_payment_wallet_as_sponsor() {
        let wallet = Pubkey::new_unique();
        for primary in [true, false] {
            for self_funded in [true, false] {
                let signer = MockSigner {
                    pubkey: wallet,
                    fail_sign: true,
                };
                let mut route = test_requirements("USDC");
                route.fee_payer = Some(true);
                route.fee_payer_key = Some(
                    if self_funded {
                        wallet
                    } else {
                        Pubkey::new_unique()
                    }
                    .to_string(),
                );
                route.extra = Some(serde_json::json!({"ataCreationRequired":primary,
                    "splits":[{"payTo":Pubkey::new_unique().to_string(),"amount":"250","ataCreationRequired":!primary}]}));
                let error = build_payment(
                    &signer,
                    &crate::core::blockhash::mock_blockhash_rpc(true),
                    &route,
                    None,
                )
                .await
                .unwrap_err();
                let reason = if self_funded {
                    "payer-funded ATA creation"
                } else {
                    "transaction signing failed"
                };
                assert!(error.to_string().contains(reason));
            }
        }
    }

    #[tokio::test]
    async fn build_payment_rejects_invalid_amount() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut requirements = test_requirements("SOL");
        requirements.amount = "abc".to_string();

        assert!(build_payment(&signer, &rpc, &requirements, None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn build_payment_rejects_invalid_recipient() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut requirements = test_requirements("SOL");
        requirements.recipient = "not-a-pubkey".to_string();

        assert!(build_payment(&signer, &rpc, &requirements, None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn build_payment_rejects_invalid_fee_payer() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut requirements = test_requirements("SOL");
        requirements.fee_payer = Some(true);
        requirements.fee_payer_key = Some("not-a-pubkey".to_string());

        assert!(build_payment(&signer, &rpc, &requirements, None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn build_payment_refuses_an_offer_without_a_sponsor() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut requirements = test_requirements("SOL");
        requirements.fee_payer = None;
        requirements.fee_payer_key = None;

        let err = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Other(message) if message.contains("extra.feePayer")),
            "{err:?}"
        );

        // Positive control: the same offer naming a sponsor is built with
        // the sponsor as the transaction fee payer.
        requirements.fee_payer = Some(true);
        requirements.fee_payer_key = Some(TEST_SPONSOR.to_string());
        let payload = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap();
        let PaymentProof::Transaction { transaction } = payload.proof else {
            panic!("an exact payment carries a transaction");
        };
        let tx = decode_tx(&transaction);
        assert_eq!(
            tx.message.static_account_keys()[0].to_string(),
            TEST_SPONSOR
        );
    }

    #[tokio::test]
    async fn build_payment_rejects_invalid_blockhash() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut requirements = test_requirements("SOL");
        requirements.recent_blockhash = Some("bad-blockhash".to_string());

        assert!(build_payment(&signer, &rpc, &requirements, None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn build_payment_rejects_oversized_seller_memo() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut requirements = test_requirements("USDC");
        requirements.extra = Some(serde_json::json!({
            "memo": "x".repeat(MAX_MEMO_BYTES + 1)
        }));

        let err = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Other(message) if message.contains("extra.memo exceeds")));
    }

    #[tokio::test]
    async fn build_payment_propagates_signing_failure() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: true,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let requirements = test_requirements("SOL");

        assert!(build_payment(&signer, &rpc, &requirements, None)
            .await
            .is_err());
    }

    #[test]
    fn private_helpers_build_expected_instructions() {
        let payer = Pubkey::new_unique();
        let recipient = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let token_program = Pubkey::from_str(programs::TOKEN_PROGRAM).unwrap();

        let price_ix = crate::core::tx::unit_price_instruction(123);
        let limit_ix = crate::core::tx::unit_limit_instruction(456);
        assert_eq!(price_ix.data[0], 3);
        assert_eq!(limit_ix.data[0], 2);

        let ata = get_associated_token_address(&recipient, &mint, &token_program);

        let transfer_ix = transfer_checked_ix(&token_program, &ata, &mint, &ata, &payer, 999, 6);
        assert_eq!(transfer_ix.data[0], 12);
    }

    #[test]
    fn private_helpers_validate_sol_and_spl_builders() {
        let signer = Pubkey::new_unique();
        let recipient = Pubkey::new_unique();
        let mut instructions = Vec::new();
        build_sol_instructions(&mut instructions, &signer, &recipient, 100).unwrap();
        assert_eq!(instructions.len(), 1);

        let mut instructions = Vec::new();
        let requirements = test_requirements("USDC");
        build_spl_instructions(
            &mut instructions,
            &signer,
            &recipient,
            resolve_mint("USDC", Some("devnet")).unwrap(),
            &requirements,
            100,
            6,
        )
        .unwrap();
        assert_eq!(instructions.len(), 1);
    }

    #[tokio::test]
    async fn build_payment_refuses_a_non_exact_offer() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        for scheme in ["upto", "batch-settlement", "EXACT", ""] {
            let mut requirements = test_requirements("USDC");
            requirements.accepted = Some(serde_json::json!({ "scheme": scheme }));
            let err = build_payment(&signer, &rpc, &requirements, None)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::InvalidPayloadType(_)),
                "{scheme}: {err}"
            );
            assert!(
                build_payment_header(&signer, &rpc, &requirements, None, None)
                    .await
                    .is_err(),
                "{scheme}"
            );
        }

        let mut requirements = test_requirements("USDC");
        requirements.accepted = Some(serde_json::json!({ "scheme": EXACT_SCHEME }));
        assert!(build_payment(&signer, &rpc, &requirements, None)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn build_payment_refuses_an_unknown_or_conflicting_network() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        for (network, cluster) in [
            ("solana:custom-cluster-id", None),
            ("solana:custom-cluster-id", Some("mainnet-beta")),
            (SOLANA_MAINNET, Some("devnet")),
            (SOLANA_DEVNET, Some("bogus")),
        ] {
            let mut requirements = test_requirements("USDC");
            requirements.network = network.to_string();
            requirements.cluster = cluster.map(str::to_string);
            let err = build_payment(&signer, &rpc, &requirements, None)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("network"), "{network}: {err}");
        }

        let mut requirements = test_requirements("USDC");
        requirements.network = SOLANA_DEVNET.to_string();
        requirements.cluster = Some(SOLANA_DEVNET.to_string());
        assert!(build_payment(&signer, &rpc, &requirements, None)
            .await
            .is_ok());
    }

    fn envelope_payment_identifier(header: &str) -> Option<String> {
        let decoded =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, header).unwrap();
        let envelope: PaymentSignatureEnvelope = serde_json::from_slice(&decoded).unwrap();
        envelope
            .extensions
            .and_then(|extensions| extensions.payment_identifier)
            .and_then(|identifier| identifier.info.id)
    }

    #[tokio::test]
    async fn retries_carry_the_caller_owned_payment_identifier() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let requirements = test_requirements("USDC");
        let inbound = serde_json::json!({
            "payment-identifier": { "info": { "required": true } }
        });
        let echoed = PaymentExtensions::echoing(Some(&inbound)).unwrap().unwrap();
        assert!(echoed.requires_payment_identifier());

        // The kit never mints or rotates the id; the caller's logical request
        // owns it, so every retry of that request carries the same id.
        let unset = build_payment_header(&signer, &rpc, &requirements, Some(echoed.clone()), None)
            .await
            .unwrap();
        assert_eq!(envelope_payment_identifier(&unset), None);

        let id = crate::x402::protocol::schemes::exact::generate_payment_identifier_id();
        let attempt = echoed.with_payment_identifier_id(id.clone());
        let first = build_payment_header(&signer, &rpc, &requirements, Some(attempt.clone()), None)
            .await
            .unwrap();
        let retry = build_payment_header(&signer, &rpc, &requirements, Some(attempt), None)
            .await
            .unwrap();
        assert_ne!(first, retry, "each build signs a fresh transaction");
        assert_eq!(
            envelope_payment_identifier(&first).as_deref(),
            Some(id.as_str())
        );
        assert_eq!(
            envelope_payment_identifier(&retry).as_deref(),
            Some(id.as_str())
        );
    }

    /// A mock RPC whose `getAccountInfo` returns a mint owned by `owner`
    /// with the given decimals.
    fn mint_rpc(owner: &str, decimals: u8) -> RpcClient {
        let mut data = vec![0u8; 82];
        data[MINT_DECIMALS_OFFSET] = decimals;
        data[45] = 1; // is_initialized
        let account = serde_json::json!({
            "context": { "slot": 1 },
            "value": {
                "data": [base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &data), "base64"],
                "executable": false,
                "lamports": 1_461_600,
                "owner": owner,
                "rentEpoch": 0,
                "space": 82
            }
        });
        RpcClient::new_mock_with_mocks(
            "succeeds".to_string(),
            [
                (
                    solana_rpc_client_api::request::RpcRequest::GetAccountInfo,
                    account,
                ),
                (
                    solana_rpc_client_api::request::RpcRequest::IsBlockhashValid,
                    serde_json::json!({ "context": { "slot": 1 }, "value": true }),
                ),
            ]
            .into_iter()
            .collect(),
        )
    }

    fn transfer_decimals(payload: PaymentPayload) -> u8 {
        let PaymentProof::Transaction { transaction } = payload.proof else {
            panic!("expected transaction payload");
        };
        let tx = decode_tx(&transaction);
        let token_program = Pubkey::from_str(programs::TOKEN_PROGRAM).unwrap();
        let transfer = tx
            .message
            .instructions()
            .iter()
            .find(|ix| {
                tx.message.static_account_keys()[ix.program_id_index as usize] == token_program
            })
            .expect("transferChecked");
        transfer.data[9]
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn spl_payment_decimals_are_never_assumed() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let mut requirements = test_requirements("USDC");

        // Declared decimals are signed as-is, without an RPC read.
        requirements.decimals = Some(2);
        let unreachable = RpcClient::new("http://127.0.0.1:1".to_string());
        assert_eq!(payment_decimals(&unreachable, &requirements).unwrap(), 2);
        let blockhash_only = crate::core::blockhash::mock_blockhash_rpc(true);
        let payload = build_payment(&signer, &blockhash_only, &requirements, None)
            .await
            .unwrap();
        assert_eq!(transfer_decimals(payload), 2);

        // Omitted decimals come from the mint, not a six-decimal default.
        requirements.decimals = None;
        let rpc = mint_rpc(programs::TOKEN_PROGRAM, 9);
        assert_eq!(payment_decimals(&rpc, &requirements).unwrap(), 9);
        let payload = build_payment(
            &signer,
            &mint_rpc(programs::TOKEN_PROGRAM, 9),
            &requirements,
            None,
        )
        .await
        .unwrap();
        assert_eq!(transfer_decimals(payload), 9);

        // Unknowable decimals fail closed.
        assert!(payment_decimals(&unreachable, &requirements).is_err());
        assert!(build_payment(&signer, &unreachable, &requirements, None)
            .await
            .is_err());
        let not_a_mint = mint_rpc(programs::SYSTEM_PROGRAM, 6);
        assert!(payment_decimals(&not_a_mint, &requirements).is_err());
    }

    // A single-threaded runtime cannot host a blocking RPC call at all.
    #[tokio::test(flavor = "current_thread")]
    async fn mint_decimals_lookup_does_not_block_the_runtime() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let mut requirements = test_requirements("USDC");
        requirements.decimals = None;
        let payload = build_payment(
            &signer,
            &mint_rpc(programs::TOKEN_PROGRAM, 9),
            &requirements,
            None,
        )
        .await
        .unwrap();
        assert_eq!(transfer_decimals(payload), 9);
        assert!(build_payment(
            &signer,
            &mint_rpc(programs::SYSTEM_PROGRAM, 6),
            &requirements,
            None
        )
        .await
        .is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blockhash_fallback_does_not_block_the_runtime() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let mut requirements = test_requirements("USDC");
        requirements.recent_blockhash = None;
        let payload = build_payment(
            &signer,
            &mint_rpc(programs::TOKEN_PROGRAM, 6),
            &requirements,
            None,
        )
        .await
        .unwrap();
        assert_eq!(transfer_decimals(payload), 6);
    }
    fn prepared_requirements() -> PaymentRequirements {
        let mut requirements = test_requirements("USDC");
        requirements.extra = Some(serde_json::json!({ "memo": "unsigned-prepare-test" }));
        requirements
    }

    // A fixed blockhash and seller memo make both public entry points deterministic.
    // The mock confirms blockhash validity without contacting an RPC service.
    #[tokio::test]
    async fn unsigned_prepare_matches_existing_builder_message_and_wire() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let requirements = prepared_requirements();
        let unsigned = prepare_unsigned_payment(&signer.pubkey, &rpc, &requirements, None)
            .await
            .unwrap();
        assert!(unsigned
            .signatures
            .iter()
            .all(|s| *s == Signature::default()));
        let encoded = crate::core::tx::encode(&unsigned).unwrap();
        let decoded = decode_tx(&encoded);
        assert_eq!(decoded.message, unsigned.message);
        assert_eq!(decoded.signatures, unsigned.signatures);
        let payload = build_payment(&signer, &rpc, &requirements, None)
            .await
            .unwrap();
        let PaymentProof::Transaction { transaction } = payload.proof else {
            panic!("expected transaction")
        };
        let mut signed = decode_tx(&transaction);
        assert_eq!(signed.message, unsigned.message);
        assert_ne!(signed.signatures, unsigned.signatures);
        signed.signatures.fill(Signature::default());
        assert_eq!(crate::core::tx::encode(&signed).unwrap(), encoded);
    }

    #[tokio::test]
    async fn unsigned_prepare_preserves_spl_terms_sponsor_memo_and_blockhash() {
        let payer = Pubkey::new_unique();
        let sponsor = Pubkey::new_unique();
        let recipient = Pubkey::new_unique();
        let mint = Pubkey::from_str("4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU").unwrap();
        let mut requirements = prepared_requirements();
        requirements.currency = mint.to_string();
        requirements.recipient = recipient.to_string();
        requirements.amount = "1234567".to_string();
        requirements.fee_payer = Some(true);
        requirements.fee_payer_key = Some(sponsor.to_string());
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let tx = prepare_unsigned_payment(&payer, &rpc, &requirements, None)
            .await
            .unwrap();
        assert_eq!(tx.message.static_account_keys()[0], sponsor);
        assert_eq!(
            *tx.message.recent_blockhash(),
            Hash::new_from_array([5u8; 32])
        );
        assert_eq!(tx.signatures.len(), 2);
        assert!(tx.signatures.iter().all(|s| *s == Signature::default()));
        let keys = tx.message.static_account_keys();
        let token_program = Pubkey::from_str(programs::TOKEN_PROGRAM).unwrap();
        let transfer = tx
            .message
            .instructions()
            .iter()
            .find(|ix| keys[ix.program_id_index as usize] == token_program)
            .unwrap();
        let mut expected = vec![12]; // TransferChecked discriminator.
        expected.extend_from_slice(&1234567u64.to_le_bytes());
        expected.push(6);
        assert_eq!(transfer.data, expected);
        assert_eq!(keys[transfer.accounts[1] as usize], mint);
        assert_eq!(keys[transfer.accounts[3] as usize], payer);
        let source = get_associated_token_address(&payer, &mint, &token_program);
        let destination = get_associated_token_address(&recipient, &mint, &token_program);
        assert_eq!(keys[transfer.accounts[0] as usize], source);
        assert_eq!(keys[transfer.accounts[2] as usize], destination);
        assert_eq!(memo_instruction_from_tx(&tx).data, b"unsigned-prepare-test");
        assert_eq!(tx.message.instructions()[0].data[0], 2);
        assert_eq!(tx.message.instructions()[1].data[0], 3);
    }

    #[tokio::test]
    async fn unsigned_prepare_then_sign_changes_only_buyer_signature() {
        let signer = MockSigner {
            pubkey: Pubkey::new_unique(),
            fail_sign: false,
        };
        let mut requirements = prepared_requirements();
        requirements.fee_payer = Some(true);
        requirements.fee_payer_key = Some(Pubkey::new_unique().to_string());
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut tx = prepare_unsigned_payment(&signer.pubkey, &rpc, &requirements, None)
            .await
            .unwrap();
        let message = tx.message.clone();
        crate::core::signing::sign_versioned_transaction_slot(&signer, &mut tx)
            .await
            .unwrap();
        assert_eq!(tx.message, message);
        let buyer_slot = message
            .static_account_keys()
            .iter()
            .position(|key| *key == signer.pubkey)
            .unwrap();
        assert_ne!(buyer_slot, 0);
        assert_eq!(tx.signatures[0], Signature::default());
        assert_eq!(tx.signatures[buyer_slot], Signature::from([7u8; 64]));
        assert_eq!(
            tx.signatures
                .iter()
                .filter(|s| **s != Signature::default())
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn unsigned_prepare_preserves_transaction_version_negotiation() {
        use crate::core::tx::TxVersion;
        let payer = Pubkey::new_unique();
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let mut requirements = prepared_requirements();
        requirements.transaction_versions = Some(vec![TxVersion::V0, TxVersion::V1]);
        for version in [TxVersion::V0, TxVersion::V1] {
            let signer = MockSigner {
                pubkey: payer,
                fail_sign: false,
            };
            let unsigned = prepare_unsigned_payment(&payer, &rpc, &requirements, Some(version))
                .await
                .unwrap();
            assert_eq!(TxVersion::of(&unsigned.message).unwrap(), version);
            let payload = build_payment(&signer, &rpc, &requirements, Some(version))
                .await
                .unwrap();
            let PaymentProof::Transaction { transaction } = payload.proof else {
                panic!("expected transaction")
            };
            assert_eq!(decode_tx(&transaction).message, unsigned.message);
            assert!(unsigned
                .signatures
                .iter()
                .all(|s| *s == Signature::default()));
        }
    }

    #[tokio::test]
    async fn unsigned_prepare_rejects_invalid_terms_without_signer_or_network() {
        let payer = Pubkey::new_unique();
        let rpc = crate::core::blockhash::mock_blockhash_rpc(true);
        let base = prepared_requirements();
        let mut bad = base.clone();
        bad.amount = "-1".to_string();
        assert!(prepare_unsigned_payment(&payer, &rpc, &bad, None)
            .await
            .is_err());
        let mut bad = base.clone();
        bad.recipient = "invalid".to_string();
        assert!(prepare_unsigned_payment(&payer, &rpc, &bad, None)
            .await
            .is_err());
        let mut bad = base.clone();
        bad.recent_blockhash = Some("invalid".to_string());
        assert!(prepare_unsigned_payment(&payer, &rpc, &bad, None)
            .await
            .is_err());
        let mut bad = base;
        bad.extra = Some(serde_json::json!({ "memo": "x".repeat(MAX_MEMO_BYTES + 1) }));
        assert!(prepare_unsigned_payment(&payer, &rpc, &bad, None)
            .await
            .is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unsigned_prepare_resolves_missing_rpc_facts_asynchronously() {
        let payer = Pubkey::new_unique();
        let mut requirements = prepared_requirements();
        requirements.decimals = None;
        requirements.recent_blockhash = None;
        let tx = prepare_unsigned_payment(
            &payer,
            &mint_rpc(programs::TOKEN_PROGRAM, 9),
            &requirements,
            None,
        )
        .await
        .unwrap();
        assert!(tx
            .signatures
            .iter()
            .all(|signature| *signature == Signature::default()));
        let transfer = tx
            .message
            .instructions()
            .iter()
            .find(|instruction| {
                tx.message.static_account_keys()[instruction.program_id_index as usize]
                    == Pubkey::from_str(programs::TOKEN_PROGRAM).unwrap()
            })
            .unwrap();
        assert_eq!(transfer.data[9], 9);
        assert!(prepare_unsigned_payment(
            &payer,
            &mint_rpc(programs::SYSTEM_PROGRAM, 6),
            &requirements,
            None,
        )
        .await
        .is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unsigned_prepare_rejects_a_blockhash_not_live_on_the_configured_cluster() {
        let payer = Pubkey::new_unique();
        let requirements = prepared_requirements();
        let error = prepare_unsigned_payment(
            &payer,
            &crate::core::blockhash::mock_blockhash_rpc(false),
            &requirements,
            None,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("not a live blockhash"));
    }

    #[tokio::test]
    async fn unsigned_prepare_keeps_exact_scheme_and_network_validation() {
        let payer = Pubkey::new_unique();
        let rpc = RpcClient::new("http://127.0.0.1:0");
        let mut requirements = prepared_requirements();
        requirements.accepted = Some(serde_json::json!({ "scheme": "upto" }));
        assert!(prepare_unsigned_payment(&payer, &rpc, &requirements, None)
            .await
            .is_err());
        let mut requirements = prepared_requirements();
        requirements.network = "eip155:1".into();
        requirements.cluster = None;
        assert!(prepare_unsigned_payment(&payer, &rpc, &requirements, None)
            .await
            .is_err());
    }
}
