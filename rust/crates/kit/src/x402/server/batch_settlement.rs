//! Resource-server handler for the SVM `batch-settlement` scheme.
//!
//! The client deposits once into an escrow payment channel, then signs a
//! cumulative Ed25519 voucher per request. This server verifies each voucher
//! offchain, serves immediately, and redeems the accumulated vouchers onchain
//! later, in batches — so no request ever waits on a Solana transaction.
//!
//! # Roles
//!
//! This server self-facilitates: it holds the `feePayer` signer and talks to
//! the chain directly, the same shape as [`crate::x402::server::upto`]. That
//! one key is the transaction fee payer, the channel `rent_payer`, and the
//! zero-share channel `payee` — a lifecycle authority that can always seal and
//! reclaim an abandoned channel, but can never advance the settled watermark,
//! because only the client-controlled `payerAuthorizer` signs vouchers.
//!
//! # Request lifecycle (the `authorization` flow)
//!
//! 1. [`X402BatchSettlement::verify_payment`] runs before the resource handler
//!    and is read-only: it checks the voucher and reserves the channel.
//! 2. [`X402BatchSettlement::settle_payment`] durably commits the watermark and
//!    broadcasts any deposit transaction.
//! 3. The route handler runs only after that commitment succeeds. This prevents
//!    a successful handler execution from being replayed with the same voucher.
//!
//! Redemption is out of band: [`X402BatchSettlement::claim`] advances the
//! onchain watermark from stored vouchers and [`X402BatchSettlement::settle`]
//! pays the claimed delta to `payTo`.
//!
//! See `specs/schemes/batch-settlement/scheme_batch_settlement_svm.md`.

use dashmap::DashSet;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use solana_instruction::Instruction;
use solana_keychain::TransactionSigner;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_transaction::versioned::VersionedTransaction;

use crate::core::payment_channel::payer_refund::DistributeClearance;
use crate::core::payment_channel::token_account::{
    decode_token_account, TOKEN_ACCOUNT_FROZEN, TOKEN_ACCOUNT_INITIALIZED,
};
#[cfg(test)]
use crate::core::payment_channel::token_account::{
    EXTENSION_IMMUTABLE_OWNER, TOKEN_ACCOUNT_LEN, TOKEN_ACCOUNT_TYPE,
};
use crate::core::payment_channels as pc;
use crate::core::payment_channels::generated::accounts::Channel;
use crate::core::settlement::packing::{pack, ChannelInstructionGroup};
use crate::core::store::{
    AuthorizationRequest, BatchReservation, ChannelBinding, ChannelState, ChannelStore,
    MemoryChannelStore, ObservationOutcome, ObservedLifecycle, OnchainObservation, PendingSetup,
    ReservationToken, CHANNEL_STATE_SCHEMA_VERSION, CHARGE_RESERVATION_LEASE,
};
use crate::core::tx::{TxV1Mode, TxVersion};
use crate::core::tx_pipeline::{TxPipeline, TxPipelineConfig};

use crate::x402::error::Error;
use crate::x402::protocol::schemes::batch_settlement::{
    check_channel_config, check_client_signed_payload, check_no_client_close_authorization,
    check_no_refund_amount, check_token_program, check_voucher, check_voucher_batched,
    check_withdraw_delay, derive_channel_id, errors as codes, setup_form_from_transaction,
    BatchChannelConfig, BatchError, BatchExtra, BatchPayload, BatchPaymentPayload, BatchRefund,
    BatchRequiredEnvelope, BatchRequirements, BatchSettlementExtra, BatchSettlementResponse,
    ChannelStateSnapshot, SetupForm, TransactionExpectations, VoucherState,
    BATCH_SETTLEMENT_SCHEME, MAX_CLAIMS_PER_BATCH, MIN_WITHDRAW_DELAY_SECONDS,
    V1_MAX_CLAIM_CHANNELS, V1_MAX_SETTLE_CHANNELS, VOUCHER_EXPIRES_AT,
};
use crate::x402::protocol::schemes::exact::{
    caip2_network_for_cluster, default_rpc_url, default_token_program_for_currency, ResourceInfo,
};
use crate::x402::server::upto::cosign_operator_fee_payer;
use crate::x402::{PAYMENT_REQUIRED_HEADER, PAYMENT_RESPONSE_HEADER, X402_VERSION_V2};

/// `ChannelStatus::Open` discriminant in the generated client.
const CHANNEL_STATUS_OPEN: u8 = 0;

/// `ChannelStatus::Sealed` discriminant.
const CHANNEL_STATUS_SEALED: u8 = 1;

/// `ChannelStatus::Closing` discriminant.
const CHANNEL_STATUS_CLOSING: u8 = 2;

/// `ChannelStatus::Distributed` discriminant.
const CHANNEL_STATUS_DISTRIBUTED: u8 = 3;

/// `AccountDiscriminator::Channel` in the payment-channels IDL: the first byte
/// of a live channel account. `ClosedChannel` (2) marks an account the program
/// has closed, which no voucher can ever be redeemed against.
const CHANNEL_ACCOUNT_DISCRIMINATOR: u8 = 1;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn batch_err(code: &'static str, detail: impl Into<String>) -> Error {
    BatchError::new(code, detail).into()
}

fn closing_error(channel_id: &str) -> Error {
    batch_err(
        codes::INVALID_CHANNEL_CLOSING,
        format!("channel {channel_id} is closing; no new charge may be reserved"),
    )
}

/// Bound on in-flight `send_and_confirm_transaction` calls inside
/// [`X402BatchSettlement::submit_groups`]. Concurrency can never exceed the
/// number of groups in a single call, so this only matters for large
/// `finalize_close`/`reclaim` sweeps — the frequent, small-batch
/// `settle`/`claim` calls a live gateway makes on the same path are
/// unaffected in practice. Sized so a sweep is bottlenecked on the RPC
/// endpoint's real throughput ceiling, not on an arbitrary in-flight cap.
const SUBMIT_GROUPS_CONCURRENCY: usize = 48;

/// Solana JSON-RPC caps `getMultipleAccounts` at 100 addresses.
const MAX_CHANNELS_PER_RPC_READ: usize = 100;

/// Poll long enough for a submitted deposit signature to become visible across
/// lagging/load-balanced RPC backends before treating a rejection as final.
const DEPOSIT_CONFIRMATION_ATTEMPTS: usize = 60;
const DEPOSIT_CONFIRMATION_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(200);

#[derive(Debug, PartialEq, Eq)]
enum DepositSignatureStatus {
    Confirmed,
    Failed(String),
    Pending,
}

fn interpret_deposit_signature_status(
    status: Result<Option<Result<(), String>>, String>,
) -> DepositSignatureStatus {
    match status {
        Ok(Some(Ok(()))) => DepositSignatureStatus::Confirmed,
        Ok(Some(Err(error))) => DepositSignatureStatus::Failed(error),
        Ok(None) | Err(_) => DepositSignatureStatus::Pending,
    }
}

fn deposit_signature_status(
    rpc: &RpcClient,
    signature: &solana_signature::Signature,
) -> DepositSignatureStatus {
    interpret_deposit_signature_status(
        rpc.get_signature_status(signature)
            .map(|status| status.map(|result| result.map_err(|error| error.to_string())))
            .map_err(|error| error.to_string()),
    )
}

fn await_ambiguous_deposit_confirmation(
    rpc: &RpcClient,
    signature: &solana_signature::Signature,
) -> Result<bool, Error> {
    for attempt in 0..DEPOSIT_CONFIRMATION_ATTEMPTS {
        match deposit_signature_status(rpc, signature) {
            DepositSignatureStatus::Confirmed => return Ok(true),
            DepositSignatureStatus::Failed(error) => {
                return Err(batch_err(
                    codes::INVALID_SETTLEMENT_SIMULATION,
                    format!("deposit transaction landed but failed: {error}"),
                ));
            }
            DepositSignatureStatus::Pending => {
                if attempt + 1 < DEPOSIT_CONFIRMATION_ATTEMPTS {
                    std::thread::sleep(DEPOSIT_CONFIRMATION_POLL_INTERVAL);
                }
            }
        }
    }
    Ok(false)
}

fn has_active_pending_open(state: &ChannelState, now: u64) -> bool {
    state.pending_setup.as_ref().is_some_and(|setup| {
        setup.opens_channel && setup.expires_at >= i64::try_from(now).unwrap_or(i64::MAX)
    })
}

/// Pop and spawn the next pending transaction onto `in_flight`, if any.
/// Broadcasting and confirmation use the shared asynchronous transaction
/// pipeline, which globally paces submissions and coalesces signature-status
/// polling across concurrent lifecycle chunks.
/// How long a reservation is held for a request: the route's completion
/// window, with the charge lease as the floor.
fn reservation_lease(max_timeout_seconds: u64) -> std::time::Duration {
    CHARGE_RESERVATION_LEASE.max(std::time::Duration::from_secs(max_timeout_seconds))
}

/// A record left behind by a released opening deposit: no escrow, no accepted
/// voucher and no work in flight. It authorizes nothing.
/// Apply a confirmed setup transaction to its channel's record. Idempotent.
fn record_confirmed_deposit(
    state: &mut ChannelState,
    channel: &Channel,
    rent_payer: String,
    deposit_signature: Option<String>,
    now: i64,
) {
    // A top-up only ever raises the ceiling; never let a stale read lower a
    // deposit the chain has confirmed.
    state.deposit = state.deposit.max(channel.deposit);
    state.settled_on_chain = state.settled_on_chain.max(channel.settlement.settled);
    state.distributed_on_chain = state
        .distributed_on_chain
        .max(channel.settlement.payout_watermark);
    state.open_slot = Some(channel.open_slot);
    state.set_grace_period(channel.grace_period);
    state.rent_payer = rent_payer;
    // `check_channel_bindings` held it open.
    state.record_onchain_observation(
        OnchainObservation {
            slot: None,
            lifecycle: ObservedLifecycle::Open,
        },
        now.max(0) as u64,
    );
    state.pending_setup = None;
    // Marks this escrow as applied, so a retry re-uses the confirmed deposit
    // rather than adding it again.
    if let Some(signature) = deposit_signature {
        if !state.processed_topup_signatures.contains(&signature) {
            state.processed_topup_signatures.push(signature);
        }
    }
}

fn is_empty_tombstone(state: &ChannelState) -> bool {
    state.deposit == 0
        && state.cumulative == 0
        && state.pending_setup.is_none()
        && state.pending_deliveries.is_empty()
        && state.committed_deliveries.is_empty()
}

fn spawn_next_submission(
    version: TxVersion,
    in_flight: &mut tokio::task::JoinSet<Result<String, FailedSubmission>>,
    pending: &mut std::collections::VecDeque<Vec<Vec<Instruction>>>,
    pipeline: &TxPipeline,
    signer: &Arc<dyn TransactionSigner>,
    fee_payer: &Pubkey,
) {
    let Some(groups) = pending.pop_front() else {
        return;
    };
    let pipeline = pipeline.clone();
    let signer = Arc::clone(signer);
    let fee_payer = *fee_payer;
    in_flight.spawn(async move {
        let failed =
            |error: Error, on_chain: bool, groups: Vec<Vec<Instruction>>| FailedSubmission {
                error,
                on_chain,
                groups,
            };
        let instructions: Vec<Instruction> = groups.iter().flatten().cloned().collect();
        let blockhash = match pipeline.latest_blockhash().await {
            Ok(blockhash) => blockhash,
            Err(e) => {
                let error = Error::Rpc(format!("blockhash fetch failed: {e}"));
                return Err(failed(error, false, groups));
            }
        };
        let mut tx = match crate::core::tx::build_unsigned(
            version,
            &fee_payer,
            &instructions,
            blockhash,
            None,
        ) {
            Ok(tx) => tx,
            Err(error) => return Err(failed(error.into(), false, groups)),
        };
        if let Err(e) =
            crate::core::signing::sign_versioned_transaction_slot(signer.as_ref(), &mut tx).await
        {
            let error = Error::Other(format!("fee payer signing failed: {e}"));
            return Err(failed(error, false, groups));
        }
        match pipeline.submit_verified(&tx).await {
            Ok(confirmed) => Ok(confirmed.signature.to_string()),
            Err(e) => {
                let on_chain = matches!(
                    e,
                    crate::core::tx_pipeline::TxPipelineError::TransactionFailed { .. }
                );
                let error = Error::Rpc(format!("settlement submission failed: {e}"));
                Err(failed(error, on_chain, groups))
            }
        }
    });
}

/// A settlement transaction that did not land, with the channel groups it
/// carried.
struct FailedSubmission {
    error: Error,
    /// It landed and failed, so none of its instructions applied.
    on_chain: bool,
    groups: Vec<Vec<Instruction>>,
}

/// Fetch and decode a channel account with the blocking RPC client. Factored out
/// of [`X402BatchSettlement::lookup_channel`] so the reconcile path can run it on
/// a blocking thread (via `spawn_blocking`) instead of stalling an async worker:
/// the sync `RpcClient` call otherwise blocks a Tokio runtime thread for a full
/// RPC round-trip on every stale-snapshot refresh, which under load serializes
/// unrelated paid requests and collapses gateway throughput.
/// Tries one verification read gets. A payer is waiting, and each try may last
/// as long as the RPC client's 30 s timeout, so only one more.
const READ_ATTEMPTS: u32 = 2;

/// Pause before a read is tried again: long enough for a dropped connection
/// or a rate limit to clear, short next to the round trip itself.
const READ_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

/// Run an idempotent chain read, once more if it fails. A read that failed
/// says nothing about the payment, which must not be refused over a blip.
/// Blocking, like the reads.
fn read_with_retry<T, E: std::fmt::Display>(
    what: &str,
    read: impl Fn() -> Result<T, E>,
) -> Result<T, E> {
    for attempt in 1..READ_ATTEMPTS {
        match read() {
            Ok(value) => return Ok(value),
            Err(error) => tracing::debug!(what, attempt, %error, "chain read failed; retrying"),
        }
        std::thread::sleep(READ_RETRY_DELAY);
    }
    read()
}

fn rpc_lookup_channel(
    rpc: &RpcClient,
    channel_id: &Pubkey,
    program_id: &Pubkey,
) -> Result<Option<Channel>, Error> {
    let account = read_with_retry("channel", || {
        rpc.get_account_with_commitment(channel_id, rpc.commitment())
    })
    .map_err(|e| Error::Rpc(format!("channel account fetch failed: {e}")))?
    .value;
    account
        .map(|account| {
            decode_channel_account(
                channel_id,
                &pc::from_address(&account.owner),
                &account.data,
                program_id,
            )
        })
        .transpose()
}

/// The lifecycle a confirmed channel read shows, as the store fences it.
fn observed_lifecycle(channel: &Channel, now: u64) -> ObservedLifecycle {
    let started_at = (channel.closure_started_at != 0 || channel.status != CHANNEL_STATUS_OPEN)
        .then(|| {
            u64::try_from(channel.closure_started_at)
                .unwrap_or(now)
                .max(1)
        });
    if channel.status != CHANNEL_STATUS_OPEN && channel.status != CHANNEL_STATUS_CLOSING {
        ObservedLifecycle::Terminal { started_at }
    } else if let Some(started_at) = started_at {
        ObservedLifecycle::Closing { started_at }
    } else {
        ObservedLifecycle::Open
    }
}

/// A channel account read together with the slot of the bank that served it.
struct ChannelObservation {
    channel: Option<Channel>,
    slot: u64,
}

/// [`rpc_lookup_channel`] fenced on chain progress: the node must serve the
/// read from a bank at or after `min_context_slot`, so a lagging node cannot
/// answer with a channel state older than one this record already accepted.
fn rpc_observe_channel(
    rpc: &RpcClient,
    channel_id: &Pubkey,
    program_id: &Pubkey,
    min_context_slot: u64,
) -> Result<ChannelObservation, Error> {
    let mut config = serde_json::json!({
        "commitment": rpc.commitment().commitment.to_string(),
        "encoding": "base64",
    });
    if min_context_slot > 0 {
        config["minContextSlot"] = min_context_slot.into();
    }
    let response: solana_rpc_client_api::response::Response<
        Option<solana_account_decoder_client_types::UiAccount>,
    > = rpc
        .send(
            solana_rpc_client_api::request::RpcRequest::GetAccountInfo,
            serde_json::json!([pc::pubkey_string(channel_id), config]),
        )
        .map_err(|e| Error::Rpc(format!("channel account fetch failed: {e}")))?;
    if response.context.slot < min_context_slot {
        return Err(Error::Rpc(format!(
            "channel account read at slot {} is behind the recorded slot {min_context_slot}",
            response.context.slot
        )));
    }
    let channel = response
        .value
        .map(|account| {
            let account = account
                .to_account()
                .ok_or_else(|| Error::Other("channel account data could not be decoded".into()))?;
            decode_channel_account(
                channel_id,
                &pc::from_address(&account.owner),
                &account.data,
                program_id,
            )
        })
        .transpose()?;
    Ok(ChannelObservation {
        channel,
        slot: response.context.slot,
    })
}

/// Decode a channel account owned by `program_id`. An account at the channel
/// address owned by another program is an error, never an absence: it is not
/// this deployment's channel, and its record must not be dropped for it.
fn decode_channel_account(
    channel_id: &Pubkey,
    owner: &Pubkey,
    data: &[u8],
    program_id: &Pubkey,
) -> Result<Channel, Error> {
    if owner != program_id {
        return Err(Error::Other(format!(
            "channel account {} is owned by {}, not the configured program {}",
            pc::pubkey_string(channel_id),
            pc::pubkey_string(owner),
            pc::pubkey_string(program_id)
        )));
    }
    // The account layout is decoded positionally, so a `ClosedChannel` (or any
    // other account kind) at the channel address would otherwise read as a
    // channel. It is not one: refuse it before any field is trusted.
    match data.first() {
        Some(&CHANNEL_ACCOUNT_DISCRIMINATOR) => {}
        Some(&other) => {
            return Err(batch_err(
                codes::INVALID_CHANNEL_STATE,
                format!(
                    "account {} carries discriminator {other}, not an open payment channel",
                    pc::pubkey_string(channel_id)
                ),
            ))
        }
        None => {
            return Err(Error::Other(
                "channel decode failed: empty account data".into(),
            ))
        }
    }
    Channel::from_bytes(data).map_err(|e| Error::Other(format!("channel decode failed: {e}")))
}

/// Simulate, broadcast, and confirm a co-signed deposit/top-up with the
/// blocking RPC client. Factored out of
/// [`X402BatchSettlement::broadcast_client_transaction`] so it can run on a
/// blocking thread (via `spawn_blocking`): `simulate_transaction` and
/// `send_and_confirm_transaction` otherwise block a Tokio runtime thread for
/// the full round trip — for `send_and_confirm_transaction`, the entire
/// confirm-poll loop — which under concurrent channel opens starves the
/// runtime, collapsing provisioning throughput and, via client-side timeouts
/// and retries, amplifying `sendTransaction`/`getSignatureStatuses` volume.
fn broadcast_and_confirm_deposit(
    rpc: &RpcClient,
    tx: &VersionedTransaction,
) -> Result<String, Error> {
    let signature = *tx
        .signatures
        .first()
        .ok_or_else(|| Error::Other("transaction has no signature slot".into()))?;
    // Simulate the exact bytes before they reach the network. The static
    // policy has already bounded what the sponsor is authorizing; this
    // catches the rest — an unfunded payer, a frozen or wrong-owner token
    // account, a settlement path that would not be usable later — while
    // rejecting is still free. The status read shares its round trip and is
    // judged first: a landed transaction fails its own simulation.
    let (status, simulation) = std::thread::scope(|scope| {
        let simulation = scope.spawn(|| crate::core::rpc::simulate_transaction(rpc, tx));
        let status = deposit_signature_status(rpc, &signature);
        (
            status,
            simulation.join().expect("an RPC call does not panic"),
        )
    });
    match status {
        DepositSignatureStatus::Confirmed => return Ok(signature.to_string()),
        DepositSignatureStatus::Failed(error) => {
            return Err(batch_err(
                codes::INVALID_SETTLEMENT_SIMULATION,
                format!("deposit transaction landed but failed: {error}"),
            ));
        }
        DepositSignatureStatus::Pending => {}
    }
    let simulation =
        simulation.map_err(|e| batch_err(codes::INVALID_SETTLEMENT_SIMULATION, e.to_string()))?;
    if let Some(err) = simulation.value.err {
        let logs = simulation.value.logs.unwrap_or_default().join(" | ");
        if await_ambiguous_deposit_confirmation(rpc, &signature)? {
            return Ok(signature.to_string());
        }
        return Err(batch_err(
            codes::INVALID_SETTLEMENT_SIMULATION,
            format!("simulation failed: {err:?}; program logs: {logs}"),
        ));
    }
    match crate::core::rpc::send_and_confirm_transaction(rpc, tx) {
        Ok(confirmed) => Ok(confirmed.to_string()),
        Err(error) => {
            if await_ambiguous_deposit_confirmation(rpc, &signature)? {
                Ok(signature.to_string())
            } else {
                Err(Error::Rpc(format!("broadcast failed: {error}")))
            }
        }
    }
}

fn may_drop_absent_record(state: &ChannelState, binding: &ChannelBinding) -> bool {
    !state.has_in_flight_authorization() && state.check_binding(binding).is_ok()
}

/// Server configuration for the SVM `batch-settlement` scheme.
#[derive(Clone)]
pub struct BatchConfig {
    /// Base58 final payment receiver — the sole distribution recipient, at
    /// 10,000 bps. Normally a cold wallet, distinct from the fee payer.
    pub pay_to: String,
    /// Currency symbol (`"USDC"`) or mint address.
    pub currency: String,
    /// Token decimals.
    pub decimals: u8,
    /// Token program override; derived from `currency` when absent.
    pub token_program: Option<String>,
    /// Solana cluster: `mainnet-beta`, `devnet`, or `localnet`.
    pub cluster: String,
    /// RPC URL override (defaults per cluster).
    pub rpc_url: Option<String>,
    /// Resource identifier for the 402 challenge.
    pub resource: String,
    /// Human-readable description.
    pub description: Option<String>,
    /// HTTP completion window in seconds.
    pub max_timeout_seconds: u64,
    /// Forced-close grace period in seconds. Must be within
    /// `900..=2592000` and at least `max_timeout_seconds`.
    pub withdraw_delay: u32,
    /// Seller-defined payment reference pinned into the setup transaction's
    /// Memo. When absent the client supplies a random hex nonce instead.
    pub memo: Option<String>,
    /// Base58 server key advertised as `extra.receiverAuthorizer`, the key
    /// every channel binds at open with its receiver-binding Memo (spec §3).
    /// Defaults to the fee payer's key, which this self-facilitating server
    /// controls.
    ///
    /// This server is itself the channel `payee`, so it closes a channel bound
    /// to this key directly (a cooperative refund, or
    /// [`X402BatchSettlement::finalize_close`]) without signing a
    /// `CloseAuthorization` for a separate facilitator. Clients echo the key on
    /// their `channelConfig`, and an open bound to any other key is refused.
    pub receiver_authorizer: Option<String>,
    /// Signer that co-signs client setup transactions as fee payer, holds the
    /// channel `rent_payer` and zero-share `payee` seats, and signs redemption
    /// transactions.
    pub fee_payer_signer: Arc<dyn TransactionSigner>,
    /// Channel program id override (defaults to the canonical deployment).
    pub program_id: Option<String>,
    /// How long a confirmed onchain channel snapshot is trusted before this
    /// server re-fetches it, in seconds.
    ///
    /// The scheme requires the channel to be confirmed `Open` before a voucher
    /// is accepted, and allows a fresh snapshot to stand in for a per-request
    /// fetch. `0` re-fetches on every request. A payer may have started a
    /// forced close right after the snapshot, so the window plus the request's
    /// reservation lease must fit inside the grace period; construction
    /// refuses a configuration where it does not. When a refresh is due and
    /// the RPC fails, new vouchers are refused.
    pub channel_snapshot_max_age_seconds: u64,
}

impl BatchConfig {
    /// Minimal configuration with USDC defaults and the minimum conformant
    /// forced-close grace period.
    pub fn new(
        pay_to: impl Into<String>,
        cluster: impl Into<String>,
        fee_payer_signer: Arc<dyn TransactionSigner>,
    ) -> Self {
        Self {
            pay_to: pay_to.into(),
            currency: "USDC".to_string(),
            decimals: 6,
            token_program: None,
            cluster: cluster.into(),
            rpc_url: None,
            resource: String::new(),
            description: None,
            max_timeout_seconds: 300,
            withdraw_delay: MIN_WITHDRAW_DELAY_SECONDS,
            memo: None,
            receiver_authorizer: None,
            fee_payer_signer,
            program_id: None,
            channel_snapshot_max_age_seconds: 30,
        }
    }
}

/// Per-channel, process-local serialization guard.
///
/// The spec requires the server to serialize all paid-request and close
/// processing per channel. The guard is held from `verify_payment` through
/// `settle_payment`, so a second request on the same channel cannot read the
/// watermark, serve, and commit in between.
///
/// A multi-replica deployment must route a channel to one replica until its
/// verified outcome settles; a future store reservation can remove that
/// deployment constraint.
#[derive(Clone, Default)]
struct InFlight(Arc<DashSet<String>>);

impl InFlight {
    fn acquire(&self, channel_id: &str) -> Result<ChannelGuard, Error> {
        // Sharded set, not a global Mutex<HashSet>: this guard is acquired and
        // released on every paid request, so a single mutex here serializes all
        // gateway traffic and caps throughput at ~1/critical-section regardless
        // of concurrency. DashSet shards the contention away.
        if !self.0.insert(channel_id.to_string()) {
            return Err(batch_err(
                codes::DUPLICATE_SETTLEMENT,
                format!("channel {channel_id} already has a request in flight"),
            ));
        }
        Ok(ChannelGuard {
            in_flight: self.clone(),
            channel_id: channel_id.to_string(),
        })
    }
}

/// Releases its channel's in-flight slot when dropped — including on the error
/// and panic paths, so a failed handler never wedges a channel.
#[derive(Debug)]
struct ChannelGuard {
    in_flight: InFlight,
    channel_id: String,
}

impl std::fmt::Debug for InFlight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InFlight")
    }
}

impl Drop for ChannelGuard {
    fn drop(&mut self) {
        self.in_flight.0.remove(&self.channel_id);
    }
}

/// The durable identity of one payment authorization.
///
/// `id` is the scheme's `("access", channelId, maxClaimableAmount)` cache key,
/// so a retry resolves to the same authorization whichever payload variant
/// carries the voucher. `fingerprint` binds that id to this exact request.
#[derive(Clone, Debug)]
struct Authorization {
    id: String,
    fingerprint: String,
}

/// What the caller must do with a verified `batch-settlement` request.
///
/// Returned by [`X402BatchSettlement::verify_and_reserve_payment`], which
/// reserves the authorization durably *before* the resource handler runs.
#[derive(Debug)]
pub enum BatchAccess {
    /// Reserved for this request: run the handler exactly once, then
    /// [`X402BatchSettlement::release_authorization`] on failure, or
    /// [`X402BatchSettlement::mark_handler_succeeded`] followed by
    /// [`X402BatchSettlement::finish_commit`] on success.
    Serve(BatchOutcome),
    /// An earlier attempt's handler already succeeded but its commitment did
    /// not finish. Call [`X402BatchSettlement::finish_commit`] and return its
    /// response; the handler MUST NOT run again.
    Resume(BatchOutcome),
    /// Already committed: return this stored settlement response, and do
    /// not run the handler. The resource body is never replayed (the voucher
    /// that reaches this arm is public once a claim or a corrective 402
    /// discloses it), so the second element is always `None`; it is kept for
    /// compatibility.
    Replay(
        BatchSettlementResponse,
        Option<crate::core::store::CachedUpstreamResponse>,
    ),
    /// Another in-flight request owns this authorization. Answer `409` with
    /// [`codes::DUPLICATE_SETTLEMENT`]; the client may retry shortly.
    InProgress,
    /// A payment-control operation (a `refund`): bypass the handler and call
    /// [`X402BatchSettlement::settle_payment`].
    Control(BatchOutcome),
}

/// A verified payment, carried from [`X402BatchSettlement::verify_payment`] to
/// [`X402BatchSettlement::settle_payment`].
///
/// Not `Clone`: it owns its channel's in-flight guard, released on drop.
#[derive(Debug)]
pub struct BatchOutcome {
    /// Whether the gate should run the protected handler.
    ///
    /// `false` for a `refund`: a channel close is a payment-control operation,
    /// not a paid request, so the application handler must be bypassed.
    pub serve: bool,
    /// Whether this is an idempotent retry of an already-accepted voucher.
    ///
    /// The caller MUST return its cached response for
    /// `("access", channelId, maxClaimableAmount)` and MUST NOT run the
    /// resource handler again — the request was already paid for and served.
    pub replay: bool,
    /// The derived channel PDA (base58).
    pub channel_id: String,
    /// The channel payer (base58).
    pub payer: String,
    /// What this request charges, in atomic units.
    pub charged_amount: u64,
    payload: BatchPayload,
    requirements: BatchRequirements,
    max_claimable: u64,
    /// The channel payer's signature over a carried setup transaction, which
    /// identifies it uniquely across retries.
    deposit_signature: Option<String>,
    /// Whether a carried setup transaction is an `open` rather than a top-up.
    /// Computed during verification with the configured program id.
    opens_channel: bool,
    /// The authorization this request pays with. `None` for a `refund`, which
    /// pays for nothing and reserves nothing.
    authorization: Option<Authorization>,
    /// The store's proof that `authorization` was reserved; set only once the
    /// reservation succeeds, and required to commit.
    reservation: Option<ReservationToken>,
    /// The co-signed setup transaction's signature, once
    /// [`X402BatchSettlement::confirm_deposit`] confirmed and recorded it, so
    /// the commit does not go back to the chain for it.
    confirmed_deposit: Option<String>,
    _guard: ChannelGuard,
}

impl BatchOutcome {
    /// The payload this outcome verified.
    pub fn payload(&self) -> &BatchPayload {
        &self.payload
    }

    /// Whether this outcome's deposit (if any) opens a brand new channel,
    /// rather than topping up an existing one — e.g. for a caller emitting a
    /// "channel opened" telemetry event, which a top-up must not repeat.
    /// `false` for a `Voucher`/`Refund` payload, which carries no deposit.
    ///
    /// Mirrors the identical check [`Self`]'s own reservation already makes
    /// (see `PendingSetup::opens_channel`); duplicated rather than plumbed
    /// through the settlement response because that type is also the wire
    /// `PAYMENT-RESPONSE` payload, not a place for an internal signal, and
    /// because callers need this before consuming the outcome by value.
    pub fn opens_channel(&self) -> bool {
        self.opens_channel
    }
}

/// Server-side handler for the SVM x402 `batch-settlement` scheme.
#[derive(Clone)]
pub struct X402BatchSettlement {
    rpc: Arc<RpcClient>,
    /// Transaction message versions accepted and advertised; see `core::tx`.
    accepted_versions: Vec<TxVersion>,
    config: BatchConfig,
    fee_payer: Pubkey,
    /// `extra.receiverAuthorizer`: the configured key, or the fee payer's.
    receiver_authorizer: Pubkey,
    store: Arc<dyn ChannelStore>,
    tx_pipeline: Arc<tokio::sync::OnceCell<TxPipeline>>,
    in_flight: InFlight,
    /// A recent blockhash refreshed out of band, so a challenge costs no RPC
    /// call. `None`, or a stale entry, falls back to a direct fetch.
    blockhash_cache: Option<crate::core::blockhash::BlockhashCache>,
}

impl X402BatchSettlement {
    /// Build a handler backed by an in-memory channel store.
    ///
    /// The store holds the only record of what a client has been charged, so a
    /// durable store is required in production — see [`Self::with_store`].
    pub fn new(config: BatchConfig) -> Result<Self, Error> {
        Self::with_store(config, Arc::new(MemoryChannelStore::new()))
    }

    /// Build a handler over a caller-provided (durable) channel store.
    ///
    /// The in-flight reservation is process-local, so multi-replica callers
    /// must consistently route each channel to one instance until settlement.
    pub fn with_store(config: BatchConfig, store: Arc<dyn ChannelStore>) -> Result<Self, Error> {
        if config.pay_to.is_empty() {
            return Err(Error::Other("pay_to is required".into()));
        }
        Pubkey::from_str(&config.pay_to)
            .map_err(|e| Error::Other(format!("invalid payTo pubkey: {e}")))?;
        crate::x402::exact::try_resolve_stablecoin_mint(&config.currency, Some(&config.cluster))?;
        check_withdraw_delay(config.withdraw_delay, config.max_timeout_seconds)
            .map_err(|e| Error::Other(e.to_string()))?;
        // A voucher admitted on a snapshot that predates a payer's close must
        // still commit and be sealed before that close's grace period ends.
        let admission_window = config
            .channel_snapshot_max_age_seconds
            .saturating_add(reservation_lease(config.max_timeout_seconds).as_secs());
        if admission_window >= u64::from(config.withdraw_delay) {
            return Err(Error::Other(format!(
                "channel_snapshot_max_age_seconds {} plus the {}s reservation lease must be \
                 shorter than withdraw_delay {}",
                config.channel_snapshot_max_age_seconds,
                reservation_lease(config.max_timeout_seconds).as_secs(),
                config.withdraw_delay
            )));
        }
        let fee_payer = config.fee_payer_signer.pubkey();
        if pc::pubkey_string(&fee_payer) == config.pay_to {
            // Not fatal onchain, but it collapses the cold-wallet separation the
            // scheme is built around, so surface it at construction.
            tracing::warn!(
                "batch-settlement payTo equals the fee payer; proceeds are not isolated"
            );
        }
        let receiver_authorizer = match &config.receiver_authorizer {
            Some(authorizer) => Pubkey::from_str(authorizer)
                .map_err(|e| Error::Other(format!("invalid receiverAuthorizer: {e}")))?,
            None => fee_payer,
        };
        let rpc_url = config
            .rpc_url
            .clone()
            .unwrap_or_else(|| default_rpc_url(&config.cluster).to_string());
        // Named because the client's default is `finalized`. Alpenglow made the
        // two all but simultaneous on Solana's clusters, but Surfpool still
        // finalizes 31 slots later, over a minute on a slow one. `confirmed`
        // is also what the other schemes wait for.
        let rpc = Arc::new(RpcClient::new_with_commitment(
            rpc_url,
            solana_commitment_config::CommitmentConfig::confirmed(),
        ));
        Ok(Self {
            // Version 0 only until the host opts in with `with_tx_v1`; no RPC call here.
            accepted_versions: vec![TxVersion::V0],
            rpc,
            config,
            fee_payer,
            receiver_authorizer,
            store,
            tx_pipeline: Arc::new(tokio::sync::OnceCell::new()),
            in_flight: InFlight::default(),
            blockhash_cache: None,
        })
    }

    /// Embed the blockhash of `cache`, which the host refreshes in the
    /// background, in challenges instead of fetching one for each.
    pub fn with_blockhash_cache(mut self, cache: crate::core::blockhash::BlockhashCache) -> Self {
        self.blockhash_cache = Some(cache);
        self
    }

    /// Choose whether version-1 transactions are accepted, advertised and used
    /// for settlement. `Auto` probes the `enable_tx_v1` gate once; the default is version 0 only.
    pub fn with_tx_v1(mut self, mode: TxV1Mode) -> Self {
        self.accepted_versions = mode.resolve(&self.rpc);
        self
    }

    fn tx_version(&self) -> TxVersion {
        crate::core::tx::highest(&self.accepted_versions)
    }

    /// Channels per claim and per settle redemption transaction: the
    /// version-1 capacities when redemptions are built as version 1, four
    /// otherwise (scheme_batch_settlement_svm.md, facilitator-built
    /// transactions).
    fn redemption_capacity(&self) -> (usize, usize) {
        match self.tx_version() {
            TxVersion::V1 => (V1_MAX_CLAIM_CHANNELS, V1_MAX_SETTLE_CHANNELS),
            TxVersion::V0 => (MAX_CLAIMS_PER_BATCH, MAX_CLAIMS_PER_BATCH),
        }
    }

    /// Route this handler's chain reads through `rpc` (a mock in tests).
    #[cfg(test)]
    pub(crate) fn with_rpc_client(mut self, rpc: RpcClient) -> Self {
        self.rpc = Arc::new(rpc);
        self
    }

    /// Use a host-owned transaction pipeline for channel redemption.
    ///
    /// Sharing one pipeline across gate instances keeps submission pacing and
    /// batched confirmation global instead of multiplying RPC pressure per
    /// lifecycle chunk.
    pub fn with_tx_pipeline(self, pipeline: TxPipeline) -> Self {
        let _ = self.tx_pipeline.set(pipeline);
        self
    }

    /// Return the lazily initialized pipeline used for claim, distribute,
    /// close-finalization, and reclaim transactions.
    pub async fn transaction_pipeline(&self) -> TxPipeline {
        let rpc_url = self
            .config
            .rpc_url
            .clone()
            .unwrap_or_else(|| default_rpc_url(&self.config.cluster).to_string());
        self.tx_pipeline
            .get_or_init(|| async { TxPipeline::new(rpc_url, TxPipelineConfig::default()) })
            .await
            .clone()
    }

    /// The advertised `extra.feePayer` (base58).
    pub fn fee_payer(&self) -> String {
        pc::pubkey_string(&self.fee_payer)
    }

    /// The channel store backing this handler, for redemption workers.
    pub fn store(&self) -> &Arc<dyn ChannelStore> {
        &self.store
    }

    fn program_id(&self) -> Result<Pubkey, Error> {
        match &self.config.program_id {
            Some(v) => {
                Pubkey::from_str(v).map_err(|e| Error::Other(format!("invalid programId: {e}")))
            }
            None => Ok(pc::default_program_id()),
        }
    }

    /// Treasury baked into the selected program deployment.
    ///
    /// A program-id override denotes a custom deployment, whose treasury
    /// cannot be inferred from the advertised cluster. Preserve the canonical
    /// program's historical treasury in that case; callers that target the
    /// standard devnet deployment leave `program_id` unset.
    fn treasury_owner(&self) -> Pubkey {
        if self.config.program_id.is_some() {
            pc::treasury_owner()
        } else {
            pc::treasury_owner_for_cluster(&self.config.cluster)
        }
    }

    fn mint(&self) -> Result<Pubkey, Error> {
        let mint = crate::x402::exact::try_resolve_stablecoin_mint(
            &self.config.currency,
            Some(&self.config.cluster),
        )?
        .ok_or_else(|| Error::Other("batch-settlement requires an SPL token".into()))?;
        Pubkey::from_str(mint).map_err(|e| Error::Other(format!("invalid mint: {e}")))
    }

    fn token_program(&self) -> Result<Pubkey, Error> {
        let declared = self.config.token_program.clone().unwrap_or_else(|| {
            default_token_program_for_currency(&self.config.currency, Some(&self.config.cluster))
                .to_string()
        });
        Ok(check_token_program(&declared)?)
    }

    fn network(&self) -> String {
        caip2_network_for_cluster(&self.config.cluster).to_string()
    }

    // ── Challenge ──

    /// Build the `batch-settlement` requirement. Pure: no RPC.
    pub fn requirements(&self, amount: &str) -> Result<BatchRequirements, Error> {
        let base_units = crate::x402::server::exact::parse_units(amount, self.config.decimals)?;
        Ok(BatchRequirements {
            scheme: BATCH_SETTLEMENT_SCHEME.to_string(),
            network: self.network(),
            amount: base_units,
            asset: pc::pubkey_string(&self.mint()?),
            pay_to: self.config.pay_to.clone(),
            max_timeout_seconds: self.config.max_timeout_seconds,
            extra: BatchExtra {
                // Omitted: the scheme already resolves to the protocol-default
                // `authorization` flow.
                payment_flow: None,
                fee_payer: self.fee_payer(),
                receiver_authorizer: Some(pc::pubkey_string(&self.receiver_authorizer)),
                withdraw_delay: self.config.withdraw_delay,
                token_program: pc::pubkey_string(&self.token_program()?),
                memo: self.config.memo.clone(),
                recent_blockhash: None,
                recent_slot: None,
                min_deposit: None,
                channel_state: None,
                voucher_state: None,
                transaction_versions: crate::core::tx::advertised(&self.accepted_versions),
                // Client-signed vouchers only, and no idle abandon-close policy:
                // both are absent rather than advertised (spec §4.1).
                voucher_signer: None,
                operator: None,
                max_idle_secs: None,
                // The redemption capacity of the message version this server
                // builds redemptions in; absent (four) when that is version 0.
                max_claim_channels: (self.tx_version() == TxVersion::V1)
                    .then_some(V1_MAX_CLAIM_CHANNELS as u32),
                max_settle_channels: (self.tx_version() == TxVersion::V1)
                    .then_some(V1_MAX_SETTLE_CHANNELS as u32),
                stream: None,
            },
        })
    }

    /// Build the full 402 challenge.
    ///
    /// One `getLatestBlockhash`, or the blockhash cache, supplies both hints: its response context
    /// carries the slot, which the client uses as `channelConfig.openSlot`. Both
    /// are construction conveniences — a client may ignore them and fetch its
    /// own, and neither is part of the signed voucher.
    ///
    /// `resource` names the URL being paid for. x402 v2 requires one, so a
    /// server that cannot know it at construction — a gate serving many routes
    /// — passes the routed request's URL here instead.
    pub fn challenge(
        &self,
        amount: &str,
        resource: Option<&str>,
    ) -> Result<BatchRequiredEnvelope, Error> {
        let mut requirement = self.requirements(amount)?;
        let cached = self.blockhash_cache.as_ref().and_then(|cache| cache.get());
        let hint = match cached {
            Some(hint) => hint,
            None => {
                crate::core::blockhash::fetch_blockhash_with_slot(&self.rpc, self.rpc.commitment())
                    .map_err(|e| Error::Rpc(format!("failed to fetch recent blockhash: {e}")))?
            }
        };
        requirement.extra.recent_blockhash = Some(hint.blockhash);
        requirement.extra.recent_slot = Some(hint.slot);
        Ok(self.envelope(requirement, None, resource))
    }

    /// Build a corrective 402 telling the client where the server's watermark
    /// actually is, after a cumulative-amount mismatch.
    ///
    /// The snapshot carries a `voucherState` proof: the signature the client
    /// itself produced at `signedMaxClaimable`. Without it the client would have
    /// to take the server's word for how much it has been charged, and a server
    /// could walk the cumulative base up arbitrarily. When the server holds no
    /// voucher yet, the proof is omitted and the client resynchronizes from
    /// onchain state instead.
    pub async fn corrective_challenge(
        &self,
        amount: &str,
        channel_id: &str,
        resource: Option<&str>,
    ) -> Result<BatchRequiredEnvelope, Error> {
        // No blockhash or slot hint: this answers a client that already has a
        // channel and will retry with a plain `voucher`, which needs neither.
        // Keeping the error path RPC-free means a degraded RPC cannot turn a
        // recoverable mismatch into an unrecoverable failure — and a client that
        // does need to top up may fetch its own, as the scheme allows.
        let mut requirement = self.requirements(amount)?;
        let state = self
            .store
            .get_channel(channel_id)
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?
            .ok_or_else(|| batch_err(codes::INVALID_CHANNEL_STATE, "unknown channel"))?;
        requirement.extra.voucher_state =
            state
                .highest_voucher_signature
                .as_ref()
                .map(|signature| VoucherState {
                    signed_max_claimable: state.cumulative.to_string(),
                    expires_at: state
                        .highest_voucher_expires_at
                        .unwrap_or(VOUCHER_EXPIRES_AT),
                    signature: signature.clone(),
                });
        requirement.extra.channel_state = Some(Self::snapshot(&state));
        Ok(self.envelope(
            requirement,
            Some(codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH.to_string()),
            resource,
        ))
    }

    fn envelope(
        &self,
        requirement: BatchRequirements,
        error: Option<String>,
        resource: Option<&str>,
    ) -> BatchRequiredEnvelope {
        // The configured resource wins when set, so a single-route server keeps
        // its declared identifier; otherwise the routed request supplies it.
        let url = (!self.config.resource.is_empty())
            .then(|| self.config.resource.clone())
            .or_else(|| resource.map(str::to_string));
        BatchRequiredEnvelope {
            x402_version: X402_VERSION_V2,
            resource: url.map(|url| ResourceInfo {
                url,
                description: self.config.description.clone(),
                mime_type: None,
            }),
            accepts: vec![requirement],
            error,
        }
    }

    /// `(header-name, base64-value)` for the 402 challenge.
    pub fn payment_required_header(
        &self,
        amount: &str,
        resource: Option<&str>,
    ) -> Result<(String, String), Error> {
        Ok((
            PAYMENT_REQUIRED_HEADER.to_string(),
            encode_json(&self.challenge(amount, resource)?)?,
        ))
    }

    /// `(header-name, base64-value)` for the `PAYMENT-RESPONSE` result.
    pub fn settlement_header(
        &self,
        response: &BatchSettlementResponse,
    ) -> Result<(String, String), Error> {
        Ok((PAYMENT_RESPONSE_HEADER.to_string(), encode_json(response)?))
    }

    /// Decode a `PAYMENT-SIGNATURE` header into a `batch-settlement` payload.
    pub fn parse_payment(&self, header: &str) -> Result<BatchPaymentPayload, Error> {
        let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, header)
            .map_err(|e| Error::InvalidPaymentRequired(e.to_string()))?;
        let envelope: BatchPaymentPayload = serde_json::from_slice(&decoded)
            .map_err(|e| Error::InvalidPaymentRequired(e.to_string()))?;
        if envelope.accepted.scheme != BATCH_SETTLEMENT_SCHEME {
            return Err(Error::InvalidPayloadType(envelope.accepted.scheme));
        }
        Ok(envelope)
    }

    /// Build the 402 to answer a failed verification with.
    ///
    /// A cumulative-amount mismatch gets the corrective challenge, carrying the
    /// server's snapshot and the voucher proof the client needs to resynchronize
    /// and retry. Every challenge carries a machine-readable error code.
    pub async fn challenge_for_failure(
        &self,
        header: &str,
        amount: &str,
        error: &Error,
        resource: Option<&str>,
    ) -> Result<(String, String), Error> {
        // Only a mismatch this server raised: the detail of any other error
        // may quote client-supplied text, which must not be able to request
        // the channel's snapshot.
        let is_mismatch =
            crate::x402::protocol::schemes::batch_settlement::leading_code(&error.to_string())
                == Some(codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH);
        if is_mismatch {
            if let Some(channel_id) = self.channel_id_for_header(header) {
                if let Ok(envelope) = self
                    .corrective_challenge(amount, &channel_id, resource)
                    .await
                {
                    return Ok((PAYMENT_REQUIRED_HEADER.to_string(), encode_json(&envelope)?));
                }
            }
        }
        let mut envelope = self.challenge(amount, resource)?;
        envelope.error = Some(
            crate::x402::protocol::schemes::batch_settlement::classify(&error.to_string())
                .to_string(),
        );
        Ok((PAYMENT_REQUIRED_HEADER.to_string(), encode_json(&envelope)?))
    }

    fn channel_id_for_header(&self, header: &str) -> Option<String> {
        let envelope = self.parse_payment(header).ok()?;
        let program_id = self.program_id().ok()?;
        let channel = derive_channel_id(
            envelope.payload.channel_config(),
            &envelope.accepted.extra.fee_payer,
            &program_id,
        )
        .ok()?;
        Some(pc::pubkey_string(&channel))
    }

    // ── Verify (before the resource handler) ──

    /// Verify a payment for a route priced at `amount`, without mutating state.
    ///
    /// On success the returned [`BatchOutcome`] holds the channel's in-flight
    /// guard. Hand it to [`Self::settle_payment`] before serving the resource,
    /// which atomically commits the voucher watermark before access is granted.
    ///
    /// A cumulative-amount mismatch fails with
    /// `invalid_batch_settlement_svm_cumulative_amount_mismatch`; answer it with
    /// [`Self::corrective_challenge`] so the client can resynchronize.
    pub async fn verify_payment(&self, header: &str, amount: &str) -> Result<BatchOutcome, Error> {
        let envelope = self.parse_payment(header)?;
        if envelope.x402_version != X402_VERSION_V2 {
            return Err(batch_err(
                codes::INVALID_X402_VERSION,
                format!(
                    "batch-settlement requires x402Version 2, got {}",
                    envelope.x402_version
                ),
            ));
        }
        let requirements = self.requirements(amount)?;
        let payload = envelope.payload;
        let config = payload.channel_config().clone();

        check_channel_config(&config, &requirements)?;
        check_client_signed_payload(&payload)?;
        check_no_refund_amount(&payload)?;
        check_no_client_close_authorization(&payload)?;
        self.check_accepted_matches(&envelope.accepted, &requirements)?;

        let program_id = self.program_id()?;
        let channel_id = derive_channel_id(&config, &requirements.extra.fee_payer, &program_id)?;
        let channel_b58 = pc::pubkey_string(&channel_id);
        let guard = self.in_flight.acquire(&channel_b58)?;

        let charge = requirements.amount()?;

        match &payload {
            // Refused above by `check_client_signed_payload`; the arm keeps the
            // match exhaustive.
            BatchPayload::Authorization { .. } => Err(batch_err(
                codes::INVALID_PAYLOAD_TYPE,
                "authorization payloads belong to server-signed channels",
            )),
            BatchPayload::Refund(refund) => {
                let max_claimable = self
                    .verify_refund(refund, &config, &requirements, &channel_id)
                    .await?;
                Ok(BatchOutcome {
                    serve: false,
                    replay: false,
                    channel_id: channel_b58,
                    payer: config.payer.clone(),
                    charged_amount: 0,
                    payload,
                    requirements,
                    max_claimable,
                    deposit_signature: None,
                    opens_channel: false,
                    authorization: None,
                    reservation: None,
                    confirmed_deposit: None,
                    _guard: guard,
                })
            }
            BatchPayload::Voucher { voucher, .. } => {
                // Hot path: extract only the scalar fields the checks need,
                // borrowing the record under the read guard. The growing
                // `committed_deliveries` deque and the `extra` map are never
                // cloned here.
                let fields: Arc<Mutex<Option<VoucherCheckFields>>> = Arc::new(Mutex::new(None));
                let out = Arc::clone(&fields);
                let binding = self.binding();
                self.store
                    .read_channel(
                        &channel_b58,
                        Box::new(move |state| {
                            if let Some(state) = state {
                                state.check_binding(&binding)?;
                                *out.lock().unwrap_or_else(|e| e.into_inner()) =
                                    Some(VoucherCheckFields {
                                        sealed: state.sealed,
                                        close_requested: state.close_requested_at.is_some(),
                                        cumulative: state.cumulative,
                                        highest_voucher_signature: state
                                            .highest_voucher_signature
                                            .clone(),
                                        deposit: state.deposit,
                                        payer: state.payer.clone(),
                                    });
                            }
                            Ok(())
                        }),
                    )
                    .await
                    .map_err(|e| {
                        batch_err(codes::INVALID_CHANNEL_STATE, format!("store error: {e}"))
                    })?;
                let VoucherCheckFields {
                    sealed,
                    close_requested,
                    cumulative,
                    highest_voucher_signature,
                    deposit,
                    payer,
                } = fields
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .ok_or_else(|| {
                        batch_err(
                            codes::INVALID_CHANNEL_STATE,
                            format!("no channel {channel_b58}; open one with a deposit payload"),
                        )
                    })?;
                self.check_channel_open(sealed, close_requested)?;
                let max_claimable = check_voucher_batched(voucher, &config, &channel_id).await?;
                let replay = self.check_watermark(
                    cumulative,
                    highest_voucher_signature.as_deref(),
                    voucher,
                    max_claimable,
                    charge,
                )?;
                self.check_deposit_cap(max_claimable, deposit)?;
                let authorization =
                    authorization_for(&channel_b58, voucher, max_claimable, &requirements);
                Ok(BatchOutcome {
                    serve: !replay,
                    replay,
                    channel_id: channel_b58,
                    payer,
                    charged_amount: if replay { 0 } else { charge },
                    payload,
                    requirements,
                    max_claimable,
                    deposit_signature: None,
                    opens_channel: false,
                    authorization: Some(authorization),
                    reservation: None,
                    confirmed_deposit: None,
                    _guard: guard,
                })
            }
            BatchPayload::Deposit {
                voucher, deposit, ..
            } => {
                // `check_client_signed_payload` refused a voucherless deposit
                // above; this only lets the borrow below be a `&BatchVoucher`.
                let Some(voucher) = voucher.as_ref() else {
                    return Err(batch_err(
                        codes::INVALID_PAYLOAD_TYPE,
                        "deposit carries no client voucher",
                    ));
                };
                let stored = self
                    .store
                    .get_channel(&channel_b58)
                    .await
                    .map_err(|e| Error::Other(format!("store error: {e}")))?;
                let max_claimable = check_voucher_batched(voucher, &config, &channel_id).await?;
                // A deposit may create a record only for a channel the chain
                // does not hold yet. A channel already onchain with no record
                // here lost it (a restart over an in-memory store, a fresh
                // replica): the vouchers it accepted lived only in that record,
                // so seeding a zero watermark would serve them again.
                // That read is `unrecorded`, joined with the others below.
                let deposit_amount = deposit.amount()?;
                let form = setup_form_from_transaction(&deposit.transaction, &program_id)?;
                if let Some(state) = &stored {
                    state
                        .check_binding(&self.binding())
                        .map_err(|e| batch_err(codes::INVALID_CHANNEL_STATE, e.to_string()))?;
                    self.check_channel_open(state.sealed, state.close_requested_at.is_some())?;
                }
                let prior = stored.as_ref();
                let replay = match prior {
                    Some(state) => self.check_watermark(
                        state.cumulative,
                        state.highest_voucher_signature.as_deref(),
                        voucher,
                        max_claimable,
                        charge,
                    )?,
                    // Its amount is checked below, once the chain has said
                    // that the channel is new.
                    None => false,
                };
                let mint = self.mint()?;
                let token_program = self.token_program()?;
                let receiver = pc::parse_pubkey(&requirements.pay_to)?;
                let payer = pc::parse_pubkey(&config.payer)?;
                let expectations = TransactionExpectations {
                    program_id: &program_id,
                    fee_payer: &self.fee_payer,
                    accepted_versions: &self.accepted_versions,
                    config: &config,
                    channel_id: &channel_id,
                    token_program: &token_program,
                    receiver: &receiver,
                    memo: self.config.memo.as_deref(),
                    receiver_authorizer: &self.receiver_authorizer,
                };
                // An `open` whose transaction already landed must not be
                // re-validated against the open-slot window: by the time the
                // client retries, its `openSlot` can be well behind the current
                // slot, and a fresh window check would reject the very channel
                // the payer has already escrowed into. A landed `open` is
                // recognized by the confirmed channel, or by the pending-setup
                // record this server wrote before broadcasting.
                let carried = pc::decode_transaction(&deposit.transaction)?;
                let carried_signature = payer_signature(&carried);
                let retrying = stored
                    .as_ref()
                    .and_then(|s| s.pending_setup.as_ref())
                    .is_some_and(|setup| {
                        Some(setup.payer_signature.as_str()) == carried_signature.as_deref()
                    })
                    || (stored.is_some() && self.lookup_channel(&channel_id).await?.is_some());
                // The payer waits for these reads before anything is served, and
                // none needs another's answer, so they share one round trip.
                // Their verdicts are still taken in order, below.
                let (unrecorded, settlement, recent_slot, can_land) = tokio::join!(
                    async {
                        match &stored {
                            Some(_) => Ok(None),
                            None => self.lookup_channel(&channel_id).await,
                        }
                    },
                    self.check_settlement_accounts_off_runtime(
                        mint,
                        token_program,
                        receiver,
                        payer
                    ),
                    async {
                        if matches!(form, SetupForm::Open) && !retrying {
                            self.current_slot().await
                        } else {
                            None
                        }
                    },
                    async {
                        // The deposit is broadcast only after the handler runs,
                        // so a transaction that cannot land must be refused now.
                        // One this server already recorded may be in flight or
                        // committed, and its funds already moved.
                        if deposit_already_recorded(stored.as_ref(), carried_signature.as_deref()) {
                            return Ok(());
                        }
                        self.check_deposit_can_land(
                            &carried,
                            &payer,
                            &mint,
                            &token_program,
                            deposit_amount,
                        )
                        .await
                    },
                );
                if unrecorded?.is_some() {
                    return Err(batch_err(
                        codes::INVALID_CHANNEL_STATE,
                        format!(
                            "channel {channel_b58} is open onchain but has no record in this \
                             store; its accepted vouchers are unknown, so open a new channel"
                        ),
                    ));
                }
                if stored.is_none() && max_claimable != charge {
                    return Err(batch_err(
                        codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH,
                        format!(
                            "first voucher must authorize exactly {charge}, got {max_claimable}"
                        ),
                    ));
                }
                settlement?;
                let validated =
                    crate::x402::protocol::schemes::batch_settlement::validate_setup_transaction(
                        &deposit.transaction,
                        form,
                        &expectations,
                        deposit_amount,
                        recent_slot,
                    )?;
                let deposit_signature = payer_signature(&validated.transaction);
                // What was checked is what was validated.
                assert_eq!(deposit_signature, carried_signature);
                can_land?;
                let deposit_after = Self::deposit_ceiling(
                    stored.as_ref(),
                    deposit_amount,
                    deposit_signature.as_deref(),
                )?;
                self.check_deposit_cap(max_claimable, deposit_after)?;
                let authorization =
                    authorization_for(&channel_b58, voucher, max_claimable, &requirements);
                Ok(BatchOutcome {
                    serve: !replay,
                    replay,
                    channel_id: channel_b58,
                    payer: config.payer.clone(),
                    charged_amount: if replay { 0 } else { charge },
                    payload,
                    requirements,
                    max_claimable,
                    deposit_signature,
                    opens_channel: matches!(form, SetupForm::Open),
                    authorization: Some(authorization),
                    reservation: None,
                    confirmed_deposit: None,
                    _guard: guard,
                })
            }
        }
    }

    /// The client must echo back the requirements it is answering, so a payload
    /// built against a different price or asset cannot be replayed onto this
    /// route.
    fn check_accepted_matches(
        &self,
        accepted: &BatchRequirements,
        requirements: &BatchRequirements,
    ) -> Result<(), Error> {
        let mismatched = accepted.network != requirements.network
            || accepted.amount != requirements.amount
            || accepted.asset != requirements.asset
            || accepted.pay_to != requirements.pay_to
            || accepted.max_timeout_seconds != requirements.max_timeout_seconds
            || accepted.extra.payment_flow != requirements.extra.payment_flow
            || accepted.extra.fee_payer != requirements.extra.fee_payer
            || accepted.extra.receiver_authorizer != requirements.extra.receiver_authorizer
            || accepted.extra.withdraw_delay != requirements.extra.withdraw_delay
            || accepted.extra.token_program != requirements.extra.token_program
            || accepted.extra.memo != requirements.extra.memo;
        if mismatched {
            return Err(batch_err(
                codes::INVALID_PAYMENT_REQUIREMENTS,
                "paymentPayload.accepted does not match the route's paymentRequirements",
            ));
        }
        Ok(())
    }

    fn check_channel_open(&self, sealed: bool, close_requested: bool) -> Result<(), Error> {
        if sealed {
            return Err(batch_err(codes::INVALID_CLOSE_STATE, "channel is sealed"));
        }
        // Once a payer-forced close has been broadcast the redemption window is
        // bounded by the grace period, so no further charge may be accepted.
        // The dedicated code tells the client this is a close in progress, not
        // a malformed channel (spec §7).
        if close_requested {
            return Err(batch_err(
                codes::INVALID_CHANNEL_CLOSING,
                "channel close is pending; open a new channel",
            ));
        }
        Ok(())
    }

    /// Apply the fixed-price watermark rule, returning whether this is an
    /// idempotent replay.
    ///
    /// A fresh voucher must advance the cumulative by exactly one request's
    /// price. An exact repeat of the highest accepted voucher — same amount and
    /// same signature — is a retry of a request that was already paid for and
    /// served. Anything else is stale or a fork, and must not be served.
    fn check_watermark(
        &self,
        cumulative: u64,
        highest_voucher_signature: Option<&str>,
        voucher: &crate::x402::protocol::schemes::batch_settlement::BatchVoucher,
        max_claimable: u64,
        charge: u64,
    ) -> Result<bool, Error> {
        if max_claimable == cumulative
            && highest_voucher_signature == Some(voucher.signature.as_str())
        {
            return Ok(true);
        }
        let expected = cumulative
            .checked_add(charge)
            .ok_or_else(|| batch_err(codes::INVALID_CHANNEL_STATE, "cumulative amount overflow"))?;
        if max_claimable != expected {
            return Err(batch_err(
                codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH,
                format!(
                    "voucher authorizes {max_claimable}, expected {expected} \
                     (charged {cumulative} + amount {charge})"
                ),
            ));
        }
        Ok(false)
    }

    /// The deposit ceiling a request may authorize against, once its carried
    /// setup transaction confirms.
    ///
    /// A retry must not add the same escrow twice. The first attempt may have
    /// broadcast, confirmed, and recorded the deposit before failing later
    /// (a store error while committing the voucher, say), and re-adding it
    /// would leave the request permanently unsatisfiable: the ceiling would
    /// exceed what the chain will ever hold, so the confirmed-state check
    /// could never pass and the escrowed funds would be stranded. The payer's
    /// signature identifies the transaction across attempts.
    fn deposit_ceiling(
        stored: Option<&ChannelState>,
        deposit_amount: u64,
        deposit_signature: Option<&str>,
    ) -> Result<u64, Error> {
        let Some(state) = stored else {
            // No channel yet: the `open` is the whole escrow.
            return Ok(deposit_amount);
        };
        if deposit_signature.is_some_and(|signature| {
            state
                .processed_topup_signatures
                .iter()
                .any(|s| s == signature)
        }) {
            return Ok(state.deposit);
        }
        state
            .deposit
            .checked_add(deposit_amount)
            .ok_or_else(|| batch_err(codes::INVALID_CHANNEL_STATE, "deposit overflow"))
    }

    fn check_deposit_cap(&self, max_claimable: u64, deposit: u64) -> Result<(), Error> {
        if max_claimable > deposit {
            return Err(batch_err(
                codes::INVALID_CUMULATIVE_EXCEEDS_DEPOSIT,
                format!("voucher authorizes {max_claimable} over a deposit of {deposit}"),
            ));
        }
        Ok(())
    }

    /// Ensure a channel can later distribute its settled funds before the
    /// sponsor co-signs the escrow transaction.
    ///
    /// Each destination must be a live token account for this mint, owned by
    /// the role that will receive the payout: an uninitialized, frozen,
    /// wrong-mint or wrong-owner account would fail `distribute` only after the
    /// escrow is already locked and the request already served.
    ///
    /// The advertised token program must really own the mint too: the account
    /// addresses here and in the setup transaction derive from it, so one that
    /// disagrees with the chain would have the sponsor validate accounts the
    /// program will never touch.
    ///
    /// All of them are read in one request: a payer waits for this before
    /// anything is served, and one round trip also sees them at one slot.
    fn check_settlement_accounts(
        &self,
        mint: &Pubkey,
        token_program: &Pubkey,
        receiver: &Pubkey,
        payer: &Pubkey,
    ) -> Result<(), Error> {
        let destinations = [
            ("payee", self.fee_payer),
            ("treasury", self.treasury_owner()),
            ("receiver", *receiver),
            // The payer's return ATA is a settlement destination too: a close
            // pays `deposit - settled` back through it, so an unusable one
            // would strand the remainder of an escrow this server sponsored.
            ("payer", *payer),
        ]
        .map(|(role, owner)| {
            let (ata, _) = pc::find_associated_token_address(&owner, mint, token_program);
            (role, owner, ata)
        });
        let addresses: Vec<Pubkey> = std::iter::once(*mint)
            .chain(destinations.iter().map(|(_, _, ata)| *ata))
            .collect();
        let accounts = read_with_retry("settlement accounts", || {
            self.rpc.get_multiple_accounts(&addresses)
        })
        .map_err(|e| {
            batch_err(
                codes::INVALID_SETTLEMENT_SIMULATION,
                format!("mint and settlement ATA reads failed: {e}"),
            )
        })?;
        // A short answer must never pass as "every account is fine".
        if accounts.len() != addresses.len() {
            return Err(batch_err(
                codes::INVALID_SETTLEMENT_SIMULATION,
                format!(
                    "mint and settlement ATA reads returned {} of {} accounts",
                    accounts.len(),
                    addresses.len()
                ),
            ));
        }
        let mint_account = accounts[0]
            .as_ref()
            .ok_or_else(|| Error::Rpc(format!("mint {mint} does not exist")))?;
        if pc::from_address(&mint_account.owner) != *token_program {
            return Err(batch_err(
                codes::INVALID_TOKEN_PROGRAM,
                format!("tokenProgram {token_program} does not own mint {mint}"),
            ));
        }
        for ((role, owner, ata), account) in destinations.iter().zip(&accounts[1..]) {
            let problem = match account {
                None => Some("does not exist".to_string()),
                Some(account) => unusable_settlement_account(
                    &pc::from_address(&account.owner),
                    &account.data,
                    owner,
                    mint,
                    token_program,
                ),
            };
            // Spec §7: "setup or settlement-readiness simulation/checks failed
            // before accepting the deposit".
            if let Some(problem) = problem {
                return Err(batch_err(
                    codes::INVALID_SETTLEMENT_SIMULATION,
                    format!("{role} settlement ATA {ata} {problem}"),
                ));
            }
        }
        Ok(())
    }

    /// [`Self::check_settlement_accounts`] on a blocking thread.
    async fn check_settlement_accounts_off_runtime(
        &self,
        mint: Pubkey,
        token_program: Pubkey,
        receiver: Pubkey,
        payer: Pubkey,
    ) -> Result<(), Error> {
        let server = self.clone();
        tokio::task::spawn_blocking(move || {
            server.check_settlement_accounts(&mint, &token_program, &receiver, &payer)
        })
        .await
        .map_err(|e| Error::Other(format!("settlement account task failed: {e}")))?
    }

    /// The chain's current slot, for the open-slot window. `None` when it
    /// cannot be read: the program enforces the window itself.
    async fn current_slot(&self) -> Option<u64> {
        let rpc = Arc::clone(&self.rpc);
        let read = tokio::task::spawn_blocking(move || {
            crate::core::blockhash::fetch_blockhash_with_slot(&rpc, rpc.commitment())
        })
        .await;
        match read {
            Ok(Ok(hint)) => Some(hint.slot),
            Ok(Err(error)) => {
                tracing::debug!(%error, "no slot for the open window check");
                None
            }
            Err(error) => {
                tracing::warn!(%error, "slot read task failed");
                None
            }
        }
    }

    /// The checks a deposit transaction must pass before the handler runs,
    /// since it is only broadcast afterwards: its blockhash is still live and
    /// the payer's token account holds the deposit (spec, canonical `open`
    /// and `top_up`: "It MUST confirm the payer has sufficient tokens"). A
    /// failed read is a refusal too. The blocking reads run on a blocking
    /// thread (`spawn_blocking`).
    async fn check_deposit_can_land(
        &self,
        transaction: &VersionedTransaction,
        payer: &Pubkey,
        mint: &Pubkey,
        token_program: &Pubkey,
        deposit_amount: u64,
    ) -> Result<(), Error> {
        let rpc = Arc::clone(&self.rpc);
        let blockhash = *transaction.message.recent_blockhash();
        let (ata, _) = pc::find_associated_token_address(payer, mint, token_program);
        tokio::task::spawn_blocking(move || {
            deposit_can_land(&rpc, &blockhash, &ata, deposit_amount)
        })
        .await
        .map_err(|e| Error::Other(format!("deposit check task failed: {e}")))?
    }

    /// The clearance to send the sealed `distribute` of `channel`, sealed at
    /// `settled` (at `sealed_at`, unix seconds), or `None` to defer it. The
    /// program forfeits a due refund to the treasury when the payer's token
    /// account cannot take it, so such a channel is sealed without its
    /// distribute and a later pass retries: as soon as the account is usable
    /// or the payer withdrew, and once the channel has been sealed for its
    /// grace period, anyway, so the payer cannot hold the payout hostage.
    fn sealed_distribute_clearance(
        &self,
        channel_id: &str,
        channel: &Pubkey,
        onchain: &Channel,
        settled: u64,
        sealed_at: i64,
        now: i64,
    ) -> Result<Option<DistributeClearance>, Error> {
        use crate::core::payment_channel::payer_refund::{
            payer_refund, ObservedAccount, PayerRefund, RefundDeadline, SealedRefundTerms,
        };
        let terms = SealedRefundTerms {
            channel: *channel,
            payer: pc::from_address(&onchain.payer),
            mint: self.mint()?,
            token_program: self.token_program()?,
            deposit: onchain.deposit,
            settled: settled.max(onchain.settlement.settled),
            payer_withdrawn_at: onchain.payer_withdrawn_at,
        };
        let deadline = RefundDeadline {
            sealed_at,
            grace_period: onchain.grace_period,
        };
        if terms.refund_due() == 0 {
            return Ok(payer_refund(&terms, None, deadline, now).clearance());
        }
        let address = terms.payer_token_account();
        let account = self
            .rpc
            .get_account_with_commitment(&address, self.rpc.commitment())
            .map_err(|e| Error::Rpc(format!("payer refund account {address}: {e}")))?
            .value;
        let observed = account.as_ref().map(|account| ObservedAccount {
            owner: pc::from_address(&account.owner),
            data: &account.data,
        });
        match payer_refund(&terms, observed, deadline, now) {
            PayerRefund::Clear(clearance) => Ok(Some(clearance)),
            PayerRefund::Deferred {
                refund,
                payer_token_account,
                reason,
                until,
            } => {
                tracing::warn!(
                    channel = %channel_id,
                    %payer_token_account,
                    refund,
                    reason,
                    until,
                    "payer refund account cannot be paid; sealing without distributing \
                     until it can, or until the deadline"
                );
                Ok(None)
            }
            PayerRefund::Forfeit {
                clearance,
                refund,
                payer_token_account,
                reason,
            } => {
                tracing::warn!(
                    channel = %channel_id,
                    %payer_token_account,
                    refund,
                    reason,
                    "payer refund account still unusable past the deadline; distributing, \
                     the refund goes to the treasury"
                );
                Ok(Some(clearance))
            }
        }
    }

    /// When this server first saw `channel_id` sealed, recording `now` when it
    /// had not; `now` for a channel this store has no record of.
    async fn first_sealed_at(&self, channel_id: &str, now: i64) -> i64 {
        self.store
            .update_channel(
                channel_id,
                Box::new(move |current| {
                    let mut state = current.ok_or_else(|| {
                        crate::core::store::StoreError::Internal("channel not found".into())
                    })?;
                    state
                        .extra
                        .entry(SEALED_AT_KEY.to_string())
                        .or_insert_with(|| now.into());
                    Ok(state)
                }),
            )
            .await
            .ok()
            .and_then(|state| state.extra.get(SEALED_AT_KEY)?.as_i64())
            .unwrap_or(now)
    }

    /// Verify a client-mode `refund` and return the watermark it closes at.
    ///
    /// The voucher must be validly signed for the derived channel and equal
    /// the cumulative this server accepted ("In client mode it MUST reject a
    /// voucher whose `maxClaimableAmount` differs from its accepted cumulative
    /// amount"), so a payer cannot close below what it was served. A carried
    /// `request_close` (the retry after the binding was unavailable) must pass
    /// the sponsor policy; without one, the channel's receiver binding must be
    /// this server's key, or the client is told to retry with one. Either way
    /// the payer's return ATA must be usable and the channel `Open` or
    /// `Closing`.
    async fn verify_refund(
        &self,
        refund: &BatchRefund,
        config: &BatchChannelConfig,
        requirements: &BatchRequirements,
        channel_id: &Pubkey,
    ) -> Result<u64, Error> {
        // `check_client_signed_payload` refused the server-mode variant.
        let voucher = refund.voucher().ok_or_else(|| {
            batch_err(
                codes::INVALID_PAYLOAD_TYPE,
                "server-mode refunds belong to server-signed channels",
            )
        })?;
        let max_claimable = check_voucher(voucher, config, channel_id)?;
        let channel_b58 = pc::pubkey_string(channel_id);
        let state = self
            .store
            .get_channel(&channel_b58)
            .await
            .map_err(|e| batch_err(codes::INVALID_CHANNEL_STATE, format!("store error: {e}")))?
            .ok_or_else(|| {
                batch_err(
                    codes::INVALID_CHANNEL_STATE,
                    format!("no channel {channel_b58}; nothing to refund"),
                )
            })?;
        state
            .check_binding(&self.binding())
            .map_err(|e| batch_err(codes::INVALID_CHANNEL_STATE, e.to_string()))?;
        if max_claimable != state.cumulative {
            return Err(batch_err(
                codes::INVALID_CLOSE_STATE,
                format!(
                    "refund voucher closes at {max_claimable}, but the accepted cumulative is {}",
                    state.cumulative
                ),
            ));
        }
        // A retry of a refund this server already closed (its response was
        // lost): the channel is gone or `Distributed` now, so the live checks
        // below would refuse it. `cooperative_close` replays the saved result.
        if recorded_cooperative_close(&state).is_some_and(|done| done.cumulative == max_claimable) {
            return Ok(max_claimable);
        }

        let program_id = self.program_id()?;
        let token_program = self.token_program()?;
        let receiver = pc::parse_pubkey(&requirements.pay_to)?;
        match &refund.transaction {
            Some(transaction) => {
                let expectations = TransactionExpectations {
                    program_id: &program_id,
                    fee_payer: &self.fee_payer,
                    accepted_versions: &self.accepted_versions,
                    config,
                    channel_id,
                    token_program: &token_program,
                    receiver: &receiver,
                    memo: self.config.memo.as_deref(),
                    receiver_authorizer: &self.receiver_authorizer,
                };
                crate::x402::protocol::schemes::batch_settlement::validate_request_close_transaction(
                    transaction,
                    &expectations,
                )?;
            }
            // The cooperative close is authenticated by the channel's bound
            // receiver authorizer, which must be this server's own key.
            None => match recorded_receiver_binding(&state) {
                Some(bound) if bound == pc::pubkey_string(&self.receiver_authorizer) => {}
                Some(bound) => {
                    return Err(batch_err(
                        codes::INVALID_RECEIVER_AUTHORIZER_MISMATCH,
                        format!(
                            "channel {channel_b58} is bound to receiver authorizer {bound}, not \
                             this server's"
                        ),
                    ))
                }
                None => {
                    return Err(batch_err(
                        codes::INVALID_RECEIVER_BINDING_UNAVAILABLE,
                        format!(
                            "no receiver binding is recorded for channel {channel_b58}; retry \
                             with a payer-signed request_close"
                        ),
                    ))
                }
            },
        }
        // The close pays out through these accounts; an unusable one would
        // leave the escrow unrecoverable.
        let payer = pc::parse_pubkey(&config.payer)?;
        self.check_settlement_accounts(&self.mint()?, &token_program, &receiver, &payer)?;
        // The channel must still be closeable. `Closing` is accepted so a
        // retried refund reports the close in progress rather than failing.
        let channel = self.fetch_channel(channel_id).await?;
        if channel.status != CHANNEL_STATUS_OPEN && channel.status != CHANNEL_STATUS_CLOSING {
            return Err(batch_err(
                codes::INVALID_CLOSE_STATE,
                format!("channel status {} cannot be closed", channel.status),
            ));
        }
        if channel.settlement.settled > max_claimable {
            return Err(batch_err(
                codes::INVALID_CLOSE_STATE,
                format!(
                    "refund voucher {max_claimable} is behind the onchain settled watermark {}",
                    channel.settlement.settled
                ),
            ));
        }
        Ok(max_claimable)
    }

    // ── Reserve (before the resource handler) ──

    /// Verify a payment and durably reserve its authorization before the
    /// resource handler runs.
    ///
    /// This is the entry point a gate should use. The returned [`BatchAccess`]
    /// says whether to run the handler, resume an unfinished commitment, or
    /// answer with a stored response — so one authorization has exactly one
    /// outcome even across a crash:
    ///
    /// - a handler failure is released with [`Self::release_authorization`] and
    ///   the client may retry the same voucher;
    /// - a handler success is recorded with [`Self::mark_handler_succeeded`]
    ///   before [`Self::finish_commit`] charges it, so a crash in between can
    ///   only ever finish the charge, never re-run the handler;
    /// - a retry after a lost response replays the stored result.
    ///
    /// The reservation is store-backed, so it holds across replicas; the
    /// process-local in-flight guard remains only as a fast path.
    pub async fn verify_and_reserve_payment(
        &self,
        header: &str,
        amount: &str,
    ) -> Result<BatchAccess, Error> {
        // A channel the chain knows and this store does not is refused, never
        // rebuilt: the vouchers accepted since its last claim lived only in
        // the lost record, so any of them could already have been served.
        let outcome = self.verify_payment(header, amount).await?;
        let Some(authorization) = outcome.authorization.clone() else {
            return Ok(BatchAccess::Control(outcome));
        };
        // Only now, holding a payload this channel's own signer authorized, is
        // an RPC worth spending: reconciling first would let any well-formed
        // header pull an account fetch out of the operator, on the one path
        // this scheme otherwise keeps free of RPC entirely.
        //
        // Verification read the pre-reconciliation snapshot, which is safe in
        // one direction only — a deposit ceiling can grow but never shrink, so
        // a stale one is conservative — while a channel that is closing or gone
        // is refused by the reconciliation itself.
        self.reconcile_channel(&outcome.channel_id).await?;
        self.complete_binding(&outcome).await?;
        // The watermark already stands at this voucher, so the request it pays
        // for was charged and served. Answer it as a replay even if the cached
        // record has since aged out — never as a fresh serve.
        if outcome.replay {
            let (response, cached) = self.replay_response(&outcome).await?;
            return Ok(BatchAccess::Replay(response, cached));
        }
        match self.reserve(&outcome, &authorization).await? {
            BatchReservation::Reserved(token) => {
                let mut outcome = outcome;
                outcome.reservation = Some(token);
                Ok(BatchAccess::Serve(outcome))
            }
            BatchReservation::HandlerSucceeded(token) => {
                let mut outcome = outcome;
                outcome.reservation = Some(token);
                Ok(BatchAccess::Resume(outcome))
            }
            BatchReservation::Closing => Err(closing_error(&outcome.channel_id)),
            BatchReservation::Committed => {
                let (response, cached) = self.replay_response(&outcome).await?;
                Ok(BatchAccess::Replay(response, cached))
            }
            BatchReservation::InProgress => Ok(BatchAccess::InProgress),
            // Another commit moved the watermark after verification priced
            // this voucher; serving it would never be charged.
            BatchReservation::Stale => Err(batch_err(
                codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH,
                format!(
                    "voucher authorizes {}, which no longer steps from the channel's watermark",
                    outcome.max_claimable
                ),
            )),
            BatchReservation::Conflict => Err(batch_err(
                codes::DUPLICATE_SETTLEMENT,
                format!(
                    "authorization {} is held by a different request",
                    authorization.id
                ),
            )),
            // A reservation that never reported an outcome may have served its
            // request already, so neither it nor a voucher stepping past it can
            // be served. The channel is stuck at this cumulative and the
            // client's recovery is a new one, which is worth an operator's
            // attention.
            BatchReservation::Abandoned => {
                tracing::error!(
                    channel = %outcome.channel_id,
                    authorization = %authorization.id,
                    "authorization was abandoned mid-request; refusing to serve it twice"
                );
                Err(batch_err(
                    codes::INVALID_CHANNEL_STATE,
                    format!(
                        "channel {} holds an authorization abandoned while it may have \
                         been served; open a new channel",
                        outcome.channel_id
                    ),
                ))
            }
        }
    }

    /// Atomically reserve this request's authorization, creating the channel
    /// record when an initial deposit is opening the channel.
    async fn reserve(
        &self,
        outcome: &BatchOutcome,
        authorization: &Authorization,
    ) -> Result<BatchReservation, Error> {
        let Authorization { id, fingerprint } = authorization.clone();
        let charge = outcome.charged_amount;
        let cumulative = outcome.max_claimable;
        let now = now_unix() as i64;
        // The reservation has to outlive the request it guards: reclaiming it
        // while a slow handler is still running would let a retry run that
        // handler alongside it. The route's advertised completion window is
        // that bound, with the charge lease as the floor.
        let lease = reservation_lease(self.config.max_timeout_seconds);
        let setup = outcome.deposit_signature.clone().map(|payer_signature| {
            let (deposit, opens_channel) = match &outcome.payload {
                BatchPayload::Deposit { deposit, .. } => {
                    (deposit.amount().unwrap_or_default(), outcome.opens_channel)
                }
                _ => (0, false),
            };
            PendingSetup {
                payer_signature,
                deposit,
                opens_channel,
                expires_at: now.saturating_add(lease.as_secs() as i64),
            }
        });
        let seed = matches!(outcome.payload, BatchPayload::Deposit { .. }).then(|| {
            let mut seed = self.seed_state(&outcome.channel_id, outcome.payload.channel_config());
            // The open was validated to carry exactly one binding memo naming
            // this server's receiver authorizer, and the payer signed it: that
            // binding is what authenticates a later cooperative close.
            if outcome.opens_channel {
                record_receiver_binding(&mut seed, &self.receiver_authorizer);
            }
            seed
        });
        let binding = self.binding();
        let withdraw_delay = self.config.withdraw_delay;
        let request = AuthorizationRequest {
            authorization_id: id,
            request_fingerprint: fingerprint,
            amount: charge,
            cumulative,
            lease,
            now,
        };
        // When no record exists yet, only an initial deposit may create one
        // (via `seed`); a plain voucher on an unknown channel is refused by the
        // store's missing-channel error. The store refuses a closing channel
        // and a voucher priced from a since-moved watermark in the same
        // transition.
        self.store
            .reserve_authorization(
                &outcome.channel_id,
                seed,
                request,
                Box::new(move |state| {
                    // Admission requires the complete binding of this
                    // deployment, in the same transition as the reservation.
                    state.check_binding_complete(&binding)?;
                    state.check_grace_period(withdraw_delay)?;
                    match (&state.pending_setup, setup) {
                        // Another setup transaction is already in flight for this
                        // channel; one of them would be credited twice.
                        (Some(current), Some(setup))
                            if current.payer_signature != setup.payer_signature =>
                        {
                            Err(crate::core::store::StoreError::Internal(format!(
                                "channel {} already has a pending setup transaction",
                                state.channel_id
                            )))
                        }
                        (_, setup) => Ok(setup),
                    }
                }),
            )
            .await
            .map_err(|e| batch_err(codes::INVALID_CHANNEL_STATE, format!("store error: {e}")))
            .and_then(|reservation| match reservation {
                BatchReservation::Closing => Err(closing_error(&outcome.channel_id)),
                reservation => Ok(reservation),
            })
    }

    /// Complete the deployment binding of a record that predates it, before
    /// anything is reserved on it.
    ///
    /// A missing or partial binding cannot rule out a record left by another
    /// deployment sharing this store, so it is completed only from a confirmed
    /// read of the channel: owned by this program and committing to this
    /// receiver's distribution. A channel that cannot be read or does not match
    /// is refused, and the reservation itself requires the complete binding.
    async fn complete_binding(&self, outcome: &BatchOutcome) -> Result<(), Error> {
        let current = self.binding();
        let withdraw_delay = self.config.withdraw_delay;
        type Recorded = (Option<ChannelBinding>, Option<u32>);
        let recorded: Arc<Mutex<Option<Recorded>>> = Arc::new(Mutex::new(None));
        let out = Arc::clone(&recorded);
        let expected = current.clone();
        self.store
            .read_channel(
                &outcome.channel_id,
                Box::new(move |state| {
                    if let Some(state) = state {
                        state.check_binding(&expected)?;
                        // A recorded grace period is the confirmed channel's:
                        // one this policy does not match is refused outright.
                        if state.grace_period().is_some() {
                            state.check_grace_period(withdraw_delay)?;
                        }
                        *out.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some((state.binding()?, state.grace_period()));
                    }
                    Ok(())
                }),
            )
            .await
            .map_err(|e| batch_err(codes::INVALID_CHANNEL_STATE, format!("store error: {e}")))?;
        let recorded = recorded.lock().unwrap_or_else(|e| e.into_inner()).take();
        match recorded {
            // No record yet: a deposit seeds one carrying the full binding.
            None => return Ok(()),
            Some((Some(binding), Some(_))) if binding == current && binding.is_complete() => {
                return Ok(())
            }
            Some(_) => {}
        }
        let channel_id = pc::parse_pubkey(&outcome.channel_id)?;
        let rpc = Arc::clone(&self.rpc);
        let program_id = self.program_id()?;
        let onchain =
            tokio::task::spawn_blocking(move || rpc_lookup_channel(&rpc, &channel_id, &program_id))
                .await
                .map_err(|e| Error::Other(format!("channel binding task failed: {e}")))??
                .ok_or_else(|| {
                    batch_err(
                        codes::INVALID_CHANNEL_STATE,
                        format!(
                            "channel {} has no complete deployment binding and is not onchain \
                             to complete it from",
                            outcome.channel_id
                        ),
                    )
                })?;
        // Binds the grace period too: the payload's withdrawDelay was already
        // held to this server's, so the channel must have been opened with it.
        self.check_channel_bindings(
            &onchain,
            outcome.payload.channel_config(),
            &self.config.pay_to,
            0,
        )?;
        let grace_period = onchain.grace_period;
        self.store
            .mutate_channel(
                &outcome.channel_id,
                None,
                Box::new(move |state| {
                    state.check_binding(&current)?;
                    state.adopt_binding(&current)?;
                    state.set_grace_period(grace_period);
                    Ok(())
                }),
            )
            .await
            .map_err(|e| batch_err(codes::INVALID_CHANNEL_STATE, format!("store error: {e}")))?;
        tracing::info!(
            channel = %outcome.channel_id,
            "completed a legacy channel binding from the confirmed channel"
        );
        Ok(())
    }

    /// Record that the resource handler succeeded, before the charge is
    /// committed.
    ///
    /// This is the crash boundary: past it, a retry can only finish the charge.
    pub async fn mark_handler_succeeded(&self, outcome: &BatchOutcome) -> Result<(), Error> {
        let token = self.reservation_of(outcome)?;
        self.store
            .mutate_channel(
                &outcome.channel_id,
                None,
                Box::new(move |state| {
                    state.mark_authorization_handler_succeeded(&token)?;
                    Ok(())
                }),
            )
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?;
        Ok(())
    }

    /// Formerly cached the handler's response so a replay of the same
    /// voucher returned it. A replay now returns the settlement response
    /// only: the voucher that unlocks a replay is public once a claim or a
    /// corrective 402 discloses it, so it cannot gate a payer's resource
    /// body. This is a no-op kept for compatibility.
    #[deprecated(note = "batch replays never return a cached body; this is a no-op")]
    pub async fn cache_response(
        &self,
        _outcome: &BatchOutcome,
        _cached: crate::core::store::CachedUpstreamResponse,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Release an authorization whose handler failed, so the client can retry
    /// the same voucher.
    ///
    /// Nothing is charged and no setup transaction is broadcast. A record that
    /// existed only to hold an opening deposit is left as an empty tombstone:
    /// deleting it in a second step could erase a newer request's commitment
    /// made on another replica in between. An empty record authorizes nothing.
    pub async fn release_authorization(&self, outcome: BatchOutcome) -> Result<(), Error> {
        let Authorization { id, fingerprint } = self.authorization_of(&outcome)?;
        let deposit_signature = outcome.deposit_signature.clone();
        self.store
            .update_channel(
                &outcome.channel_id,
                Box::new(move |current| {
                    let mut state = current.ok_or_else(|| {
                        crate::core::store::StoreError::Internal("channel not found".into())
                    })?;
                    state.release_authorization(&id, &fingerprint)?;
                    // Only this request's own setup transaction is dropped: a
                    // plain voucher must not discard a deposit another replica
                    // is holding for the same channel.
                    if state
                        .pending_setup
                        .as_ref()
                        .map(|setup| &setup.payer_signature)
                        == deposit_signature.as_ref()
                    {
                        state.pending_setup = None;
                    }
                    Ok(state)
                }),
            )
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?;
        Ok(())
    }

    /// Broadcast and record a carried deposit now, before the resource is
    /// served, instead of leaving it to [`Self::finish_commit`].
    ///
    /// For a resource whose delivery overlaps its settlement (a metered
    /// stream), where confirming the escrow mid-delivery would stall it.
    /// Nothing is charged: the voucher is still committed, or released, by
    /// the caller. A released outcome leaves the escrow on the channel's
    /// record, spendable by its next voucher.
    ///
    /// A no-op without a deposit or once confirmed, and safe to call again
    /// after a failure: a landed transaction is re-confirmed, not re-sent.
    pub async fn confirm_deposit(&self, outcome: &mut BatchOutcome) -> Result<(), Error> {
        self.reservation_of(outcome)?;
        let BatchPayload::Deposit { deposit, .. } = &outcome.payload else {
            return Ok(());
        };
        if outcome.confirmed_deposit.is_some() {
            return Ok(());
        }
        let (signature, channel) = self
            .broadcast_deposit(outcome, &deposit.transaction)
            .await?;
        let deposit_signature = outcome.deposit_signature.clone();
        let rent_payer = self.fee_payer();
        let now = now_unix() as i64;
        self.store
            .mutate_channel(
                &outcome.channel_id,
                None,
                Box::new(move |state| {
                    record_confirmed_deposit(state, &channel, rent_payer, deposit_signature, now);
                    Ok(())
                }),
            )
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?;
        outcome.confirmed_deposit = Some(signature);
        Ok(())
    }

    /// Broadcast `outcome`'s setup transaction, wait for it to confirm, and
    /// check the channel it left behind.
    async fn broadcast_deposit(
        &self,
        outcome: &BatchOutcome,
        transaction: &str,
    ) -> Result<(String, Channel), Error> {
        let signature = self.broadcast_client_transaction(transaction).await?;
        let channel = self
            .fetch_channel(&pc::parse_pubkey(&outcome.channel_id)?)
            .await?;
        self.check_channel_bindings(
            &channel,
            outcome.payload.channel_config(),
            &outcome.requirements.pay_to,
            // The escrow must cover what this voucher authorizes: that is what
            // the program enforces at `settle`, and it stays true when a retry
            // re-confirms a deposit that landed.
            outcome.max_claimable,
        )?;
        Ok((signature, channel))
    }

    /// Finish committing an authorization whose handler succeeded: broadcast
    /// any carried setup transaction, advance the voucher watermark, and store
    /// the response returned for it.
    ///
    /// Safe to call again after a failure. The watermark advance, the committed
    /// record and the stored response are one store transition, so a retry
    /// either finds the commitment done or redoes all of it.
    pub async fn finish_commit(
        &self,
        outcome: &BatchOutcome,
    ) -> Result<BatchSettlementResponse, Error> {
        let token = self.reservation_of(outcome)?;
        let voucher = voucher_of(&outcome.payload)
            .ok_or_else(|| batch_err(codes::INVALID_PAYLOAD_TYPE, "payload carries no voucher"))?
            .clone();

        // The escrow is broadcast only now, after the handler succeeded: the
        // scheme puts the deposit transaction in the post-handler settle. A
        // caller that already ran `confirm_deposit` has it recorded.
        let (transaction, amount, confirmed) = match (&outcome.payload, &outcome.confirmed_deposit)
        {
            (BatchPayload::Deposit { deposit, .. }, Some(signature)) => {
                (signature.clone(), deposit.amount.clone(), None)
            }
            (BatchPayload::Deposit { deposit, .. }, None) => {
                let (signature, channel) = self
                    .broadcast_deposit(outcome, &deposit.transaction)
                    .await?;
                (signature, deposit.amount.clone(), Some(channel))
            }
            _ => (String::new(), String::new(), None),
        };

        let payer = outcome.payer.clone();
        let network = outcome.requirements.network.clone();
        let commitment_id = voucher.commitment_id();
        let charged = outcome.charged_amount;
        let deposit_signature = outcome.deposit_signature.clone();
        let rent_payer = self.fee_payer();
        let binding = self.binding();
        let now = now_unix() as i64;
        let committed = Arc::new(Mutex::new(None));
        let out = Arc::clone(&committed);
        self.store
            .mutate_channel(
                &outcome.channel_id,
                None,
                Box::new(move |state| {
                    if let Some(channel) = &confirmed {
                        record_confirmed_deposit(
                            state,
                            channel,
                            rent_payer,
                            deposit_signature,
                            now,
                        );
                    }
                    // Completed before the reservation; never adopted here,
                    // after the handler has already been served.
                    state.check_binding_complete(&binding)?;
                    state.last_activity_at = now.max(0) as u64;
                    state.commit_authorization(
                        &token,
                        &voucher.signature,
                        voucher.expires_at,
                        now,
                        |state| {
                            let response = accepted_response(
                                &payer,
                                &network,
                                commitment_id,
                                transaction,
                                amount,
                                charged,
                                state,
                            );
                            let value = serde_json::to_value(&response).ok();
                            *out.lock().unwrap_or_else(|e| e.into_inner()) = Some(response);
                            value
                        },
                    )?;
                    Ok(())
                }),
            )
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?;

        let response = committed.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match response {
            Some(response) => Ok(response),
            // The transition found the authorization already committed, so the
            // response stored on its record is the authoritative one. The
            // cached upstream body (if any) is for a genuine replay path to
            // surface, not this one: `finish_commit`'s own contract is the
            // settlement result.
            None => self
                .replay_response(outcome)
                .await
                .map(|(response, _)| response),
        }
    }

    fn reservation_of(&self, outcome: &BatchOutcome) -> Result<ReservationToken, Error> {
        outcome.reservation.clone().ok_or_else(|| {
            batch_err(
                codes::INVALID_PAYLOAD_TYPE,
                "payment was not reserved; only a reserved authorization commits",
            )
        })
    }

    fn authorization_of(&self, outcome: &BatchOutcome) -> Result<Authorization, Error> {
        outcome.authorization.clone().ok_or_else(|| {
            batch_err(
                codes::INVALID_PAYLOAD_TYPE,
                "payload reserves no authorization",
            )
        })
    }

    /// Refresh a channel record from confirmed onchain state before it
    /// authorizes anything.
    ///
    /// The scheme requires the server to confirm the channel is still `Open`
    /// before accepting a voucher, and allows a fresh snapshot to stand in for
    /// a per-request fetch. A payer can force a close at any time; serving past
    /// the grace period that follows is unbacked work.
    async fn reconcile_channel(&self, channel_b58: &str) -> Result<(), Error> {
        // Hot path: only the last-checked timestamp decides whether a refresh
        // is due, so read that one field without cloning the whole record.
        let now = now_unix();
        let snapshot: Arc<Mutex<Option<(u64, u64, bool)>>> = Arc::new(Mutex::new(None));
        let out = Arc::clone(&snapshot);
        self.store
            .read_channel(
                channel_b58,
                Box::new(move |state| {
                    *out.lock().unwrap_or_else(|e| e.into_inner()) = state
                        .filter(|state| !is_empty_tombstone(state))
                        .map(|state| {
                            (
                                state.onchain_observed_at(),
                                state.onchain_observed_slot(),
                                has_active_pending_open(state, now),
                            )
                        });
                    Ok(())
                }),
            )
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?;
        let Some((observed_at, observed_slot, has_pending_open)) =
            *snapshot.lock().unwrap_or_else(|e| e.into_inner())
        else {
            // Nothing to reconcile: an unknown channel is refused by
            // verification, a deposit confirms its own channel, and an empty
            // tombstone left by a released opener holds nothing to protect.
            return Ok(());
        };
        let age = now.saturating_sub(observed_at);
        if age < self.config.channel_snapshot_max_age_seconds {
            return Ok(());
        }
        let channel_id = pc::parse_pubkey(channel_b58)?;
        // Run the blocking RPC on a blocking thread so a stale-snapshot refresh
        // never stalls the async worker serving other paid requests.
        let rpc = Arc::clone(&self.rpc);
        let program_id = self.program_id()?;
        let fetched = tokio::task::spawn_blocking(move || {
            rpc_observe_channel(&rpc, &channel_id, &program_id, observed_slot)
        })
        .await
        .map_err(|e| Error::Other(format!("channel reconcile task failed: {e}")))?;
        // A snapshot past its window cannot rule out a payer's close, so a
        // failed refresh, or one served by a node behind what this record
        // already saw, refuses the voucher rather than serving on it.
        let ChannelObservation {
            channel: onchain,
            slot,
        } = fetched?;
        let closed_at = match onchain {
            // Confirmed absent: reclaimed, or never opened. Either way no
            // voucher against it can ever be redeemed.
            None => {
                // An opening setup is stored before its transaction is
                // broadcast. If that broadcast returns ambiguously, a retry
                // must reach `Resume` and finish it; treating the expected
                // pre-open absence as a reclaimed channel strands the exact
                // authorization that makes the retry safe.
                if has_pending_open {
                    tracing::debug!(
                        channel = %channel_b58,
                        "channel is not onchain yet; allowing in-flight setup to resume"
                    );
                    return Ok(());
                }
                return Err(batch_err(
                    codes::INVALID_CHANNEL_STATE,
                    format!("channel {channel_b58} no longer exists onchain"),
                ));
            }
            Some(channel) => {
                let closed_at = (channel.status != CHANNEL_STATUS_OPEN
                    || channel.closure_started_at != 0)
                    .then(|| {
                        u64::try_from(channel.closure_started_at)
                            .unwrap_or(now)
                            .max(1)
                    });
                let deposit = channel.deposit;
                let settled = channel.settlement.settled;
                let distributed = channel.settlement.payout_watermark;
                let observation = OnchainObservation {
                    slot: Some(slot),
                    lifecycle: observed_lifecycle(&channel, now),
                };
                let outcome = Arc::new(Mutex::new(ObservationOutcome::Fresh));
                let out = Arc::clone(&outcome);
                self.store
                    .update_channel(
                        channel_b58,
                        Box::new(move |current| {
                            let mut state = current.ok_or_else(|| {
                                crate::core::store::StoreError::Internal("channel not found".into())
                            })?;
                            state.deposit = state.deposit.max(deposit);
                            state.settled_on_chain = state.settled_on_chain.max(settled);
                            state.distributed_on_chain =
                                state.distributed_on_chain.max(distributed);
                            // Fenced on the stored slot again inside the
                            // transition, so a concurrent fresher refresh is
                            // never overwritten by this older one.
                            *out.lock().unwrap_or_else(|e| e.into_inner()) =
                                state.record_onchain_observation(observation, now);
                            Ok(state)
                        }),
                    )
                    .await
                    .map_err(|e| Error::Other(format!("store error: {e}")))?;
                if let ObservationOutcome::Behind { recorded } =
                    *outcome.lock().unwrap_or_else(|e| e.into_inner())
                {
                    return Err(Error::Rpc(format!(
                        "channel account read at slot {slot} is behind the recorded slot \
                         {recorded}"
                    )));
                }
                closed_at
            }
        };
        if closed_at.is_some() {
            return Err(batch_err(
                codes::INVALID_CHANNEL_CLOSING,
                format!("channel {channel_b58} is closing or closed onchain"),
            ));
        }
        Ok(())
    }

    // ── Commit ──

    /// Commit a verified payment.
    ///
    /// A `refund` initiates the channel close. A `voucher` or `deposit` is
    /// charged through [`Self::finish_commit`], which the caller MUST NOT reach
    /// before its resource handler has succeeded.
    pub async fn settle_payment(
        &self,
        outcome: BatchOutcome,
    ) -> Result<BatchSettlementResponse, Error> {
        let network = outcome.requirements.network.clone();
        if let BatchPayload::Refund(_) = &outcome.payload {
            if let Some(replayed) = self.replay_cooperative_close(&outcome).await? {
                return Ok(replayed);
            }
        }
        match &outcome.payload {
            BatchPayload::Refund(BatchRefund {
                transaction: None, ..
            }) => self.cooperative_close(&outcome).await,
            BatchPayload::Refund(BatchRefund {
                transaction: Some(transaction),
                ..
            }) => {
                let channel_id = pc::parse_pubkey(&outcome.channel_id)?;
                let mut channel = self.fetch_channel(&channel_id).await?;
                self.upsert_channel(&outcome, &channel).await?;
                let signature = if channel.status == CHANNEL_STATUS_OPEN {
                    let state = self
                        .store
                        .get_channel(&outcome.channel_id)
                        .await
                        .map_err(|e| Error::Other(format!("store error: {e}")))?;
                    if state.is_some_and(|state| state.cumulative > channel.settlement.settled) {
                        self.claim(std::slice::from_ref(&outcome.channel_id))
                            .await?;
                    }
                    self.broadcast_client_transaction(transaction).await?
                } else if channel.status == CHANNEL_STATUS_CLOSING {
                    String::new()
                } else {
                    return Err(batch_err(
                        codes::INVALID_CLOSE_STATE,
                        "channel cannot be closed",
                    ));
                };
                channel = self.fetch_channel(&channel_id).await?;
                if channel.status != CHANNEL_STATUS_CLOSING {
                    return Err(batch_err(
                        codes::INVALID_CLOSE_STATE,
                        "request_close did not move the channel to Closing",
                    ));
                }
                let state = self.record_close(&outcome, &channel).await?;
                Ok(BatchSettlementResponse {
                    success: true,
                    error_reason: None,
                    payer: Some(outcome.payer.clone()),
                    transaction: signature,
                    network,
                    // The grace period may still be running: nothing has moved
                    // back to the payer yet, and claiming otherwise would be a
                    // lie the client could act on.
                    amount: String::new(),
                    extra: Some(BatchSettlementExtra {
                        commitment_id: None,
                        charged_amount: None,
                        channel_state: Some(Self::snapshot(&state)),
                        voucher: None,
                    }),
                })
            }
            BatchPayload::Voucher { .. } | BatchPayload::Deposit { .. } => {
                self.finish_commit(&outcome).await
            }
            BatchPayload::Authorization { .. } => Err(batch_err(
                codes::INVALID_PAYLOAD_TYPE,
                "authorization payloads belong to server-signed channels",
            )),
        }
    }

    /// Close a channel cooperatively at the refund's voucher (spec §3, §4.5):
    /// `settle_and_seal` — with the voucher's Ed25519 precompile when it is
    /// above the onchain `settled`, with `has_voucher = 0` when equal — then
    /// the sealed `distribute`, returning `deposit - settled` to the payer in
    /// the same transaction.
    ///
    /// The close is fenced on the durable record first, in one transition
    /// that refuses while a paid request is still reserved and freezes the
    /// watermark at the voucher, so no replica can charge past the close.
    async fn cooperative_close(
        &self,
        outcome: &BatchOutcome,
    ) -> Result<BatchSettlementResponse, Error> {
        let BatchPayload::Refund(refund) = &outcome.payload else {
            return Err(batch_err(codes::INVALID_PAYLOAD_TYPE, "not a refund"));
        };
        let voucher = refund.voucher().ok_or_else(|| {
            batch_err(
                codes::INVALID_PAYLOAD_TYPE,
                "server-mode refunds belong to server-signed channels",
            )
        })?;
        let config = &refund.channel_config;
        let cumulative = outcome.max_claimable;
        let channel_id = pc::parse_pubkey(&outcome.channel_id)?;
        let mut onchain = self.fetch_channel(&channel_id).await?;
        if onchain.status == CHANNEL_STATUS_CLOSING {
            // "A refund for a channel that is already `Closing` reports that
            // close."
            let state = self.record_close(outcome, &onchain).await?;
            return Ok(self.close_response(outcome, String::new(), String::new(), &state));
        }
        if onchain.status != CHANNEL_STATUS_OPEN {
            return Err(batch_err(
                codes::INVALID_CLOSE_STATE,
                format!("channel status {} cannot be closed", onchain.status),
            ));
        }
        self.check_channel_bindings(&onchain, config, &outcome.requirements.pay_to, cumulative)?;
        let settled = onchain.settlement.settled;
        if settled > cumulative {
            return Err(batch_err(
                codes::INVALID_CLOSE_STATE,
                format!("refund voucher {cumulative} is behind the onchain settled {settled}"),
            ));
        }
        self.fence_cooperative_close(&outcome.channel_id, cumulative)
            .await?;

        let authorized_signer = pc::parse_pubkey(&config.payer_authorizer)?;
        let deposit = onchain.deposit;
        let mut rebuilt = false;
        let signature = loop {
            let instructions = self.cooperative_close_instructions(
                &channel_id,
                &onchain,
                &authorized_signer,
                voucher,
                cumulative,
                &outcome.requirements.pay_to,
            )?;
            let submitted = self
                .submit_groups(
                    vec![ChannelInstructionGroup {
                        channel_id: outcome.channel_id.clone(),
                        instructions,
                    }],
                    1,
                )
                .await;
            let err = match submitted {
                Ok(signatures) => break signatures.into_iter().next().unwrap_or_default(),
                Err(err) => err,
            };
            // The close was built from a read that a concurrent `claim` can
            // overtake: once it lands at `cumulative`, the voucher no longer
            // raises `settled` and the close fails. Read again and decide.
            let after = self.lookup_channel(&channel_id).await?;
            match close_retry_step(&onchain, after.as_ref(), cumulative, rebuilt) {
                CloseRetry::Rebuild => {
                    rebuilt = true;
                    onchain = after.expect("Rebuild is chosen only for a present channel");
                }
                CloseRetry::Closed => break String::new(),
                CloseRetry::Fail => return Err(err),
            }
        };
        // The sealed distribute either deallocates the channel or leaves it
        // `Distributed`; anything else did not close.
        match self.lookup_channel(&channel_id).await? {
            None => {}
            Some(after) if after.status == CHANNEL_STATUS_DISTRIBUTED => {}
            Some(after) => {
                return Err(batch_err(
                    codes::INVALID_CLOSE_STATE,
                    format!(
                        "cooperative close confirmed but the channel is in status {}",
                        after.status
                    ),
                ))
            }
        }
        // Saved with the seal so a retried refund whose response was lost
        // gets this result back instead of a refusal of the closed channel.
        let refunded = deposit.saturating_sub(cumulative).to_string();
        let completed = CompletedClose {
            cumulative,
            transaction: signature.clone(),
            refunded: refunded.clone(),
        };
        let state = self
            .store
            .update_channel(
                &outcome.channel_id,
                Box::new(move |current| {
                    let mut state = current.ok_or_else(|| {
                        crate::core::store::StoreError::Internal("channel not found".into())
                    })?;
                    state.sealed = true;
                    state.settled_on_chain = state.settled_on_chain.max(cumulative);
                    state.last_activity_at = now_unix();
                    record_cooperative_close(&mut state, &completed);
                    Ok(state)
                }),
            )
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?;
        Ok(self.close_response(outcome, signature, refunded, &state))
    }

    /// The saved result of the cooperative close this refund already completed
    /// (its response was lost), if any. The channel is `Distributed` or gone by
    /// then, so a retry must get this back rather than run the close again.
    async fn replay_cooperative_close(
        &self,
        outcome: &BatchOutcome,
    ) -> Result<Option<BatchSettlementResponse>, Error> {
        let Some(state) = self
            .store
            .get_channel(&outcome.channel_id)
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?
        else {
            return Ok(None);
        };
        Ok(recorded_cooperative_close(&state)
            .filter(|done| done.cumulative == outcome.max_claimable)
            .map(|done| self.close_response(outcome, done.transaction, done.refunded, &state)))
    }

    /// The cooperative close of `channel_id` at `cumulative`: the voucher's
    /// Ed25519 precompile and `settle_and_seal` with `has_voucher = 1` when it
    /// is above the onchain `settled`, `settle_and_seal` with
    /// `has_voucher = 0` when equal (an equal voucher would fail the
    /// program's strict monotonicity check), then the sealed `distribute`.
    fn cooperative_close_instructions(
        &self,
        channel_id: &Pubkey,
        onchain: &Channel,
        authorized_signer: &Pubkey,
        voucher: &crate::x402::protocol::schemes::batch_settlement::BatchVoucher,
        cumulative: u64,
        pay_to: &str,
    ) -> Result<Vec<Instruction>, Error> {
        let program_id = self.program_id()?;
        let signature = decode_signature(&voucher.signature)?;
        let mut instructions = pc::build_settle_and_seal_instructions(
            &self.fee_payer,
            channel_id,
            authorized_signer,
            (onchain.settlement.settled < cumulative).then_some(&signature),
            cumulative,
            voucher.expires_at,
            &program_id,
        )?;
        instructions.push(pc::build_distribute_instruction(
            channel_id,
            &pc::from_address(&onchain.payer),
            &self.fee_payer,
            &self.fee_payer,
            &self.treasury_owner(),
            &self.mint()?,
            &pc::sole_recipient(&pc::parse_pubkey(pay_to)?),
            &self.token_program()?,
            &program_id,
        ));
        Ok(instructions)
    }

    /// Mark the record closing at `cumulative` in one transition: refused
    /// while a paid request is reserved ("A close transition MUST NOT be
    /// accepted while any paid request remains reserved") or when the
    /// accepted cumulative moved since verification; then the watermark is
    /// frozen at the close, so a delayed commit cannot charge past it. A
    /// retry of the same close finds its own fence and proceeds.
    async fn fence_cooperative_close(
        &self,
        channel_id: &str,
        cumulative: u64,
    ) -> Result<(), Error> {
        let now = now_unix();
        self.store
            .mutate_channel(
                channel_id,
                None,
                Box::new(move |state| {
                    let refuse = |detail: String| {
                        crate::core::store::StoreError::Internal(format!(
                            "{}: {detail}",
                            codes::INVALID_CLOSE_STATE
                        ))
                    };
                    if state.has_blocking_authorization(now as i64) {
                        return Err(refuse(format!(
                            "channel {} has a paid request in flight",
                            state.channel_id
                        )));
                    }
                    if state.cumulative != cumulative {
                        return Err(refuse(format!(
                            "accepted cumulative moved to {} since the refund was verified",
                            state.cumulative
                        )));
                    }
                    match state.final_cumulative {
                        Some(frozen) if frozen != cumulative => {
                            return Err(refuse(format!(
                                "channel {} is already closing at {frozen}",
                                state.channel_id
                            )))
                        }
                        _ => {}
                    }
                    state.close_requested_at = Some(state.close_requested_at.unwrap_or(now));
                    state.freeze_watermark_at(cumulative);
                    Ok(())
                }),
            )
            .await
            .map_err(|e| {
                let message = e.to_string();
                if message.contains(codes::INVALID_CLOSE_STATE) {
                    Error::Other(message)
                } else {
                    Error::Other(format!("store error: {message}"))
                }
            })
    }

    /// The `PAYMENT-RESPONSE` of a refund: the close signature, the amount
    /// returned to the payer (empty while a forced close's grace period
    /// runs), and the channel snapshot.
    fn close_response(
        &self,
        outcome: &BatchOutcome,
        transaction: String,
        amount: String,
        state: &ChannelState,
    ) -> BatchSettlementResponse {
        BatchSettlementResponse {
            success: true,
            error_reason: None,
            payer: Some(outcome.payer.clone()),
            transaction,
            network: outcome.requirements.network.clone(),
            amount,
            extra: Some(BatchSettlementExtra {
                commitment_id: None,
                charged_amount: None,
                channel_state: Some(Self::snapshot(state)),
                voucher: None,
            }),
        }
    }

    /// Rebuild the accepted settlement response for an idempotent voucher
    /// retry. The second element is always `None`: possession of the voucher
    /// proves nothing about who sent the original request (a claim publishes
    /// it, and the corrective 402 returns it), so no resource body is ever
    /// replayed against it (the scheme replays neither, Phase 3 step 6).
    pub async fn replay_response(
        &self,
        outcome: &BatchOutcome,
    ) -> Result<
        (
            BatchSettlementResponse,
            Option<crate::core::store::CachedUpstreamResponse>,
        ),
        Error,
    > {
        let state = self
            .store
            .get_channel(&outcome.channel_id)
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?
            .ok_or_else(|| batch_err(codes::INVALID_CHANNEL_STATE, "channel vanished"))?;
        let committed = outcome
            .authorization
            .as_ref()
            .and_then(|authorization| state.committed_authorization(&authorization.id));
        // `accepted` is unsigned, so the voucher alone does not pin the price
        // it paid. Replay only for the request that committed it: a repeat
        // presented to a differently priced route must not inherit its result.
        if let (Some(committed), Some(authorization)) = (committed, outcome.authorization.as_ref())
        {
            if committed.request_fingerprint.as_deref() != Some(authorization.fingerprint.as_str())
            {
                return Err(batch_err(
                    codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH,
                    format!(
                        "authorization {} was committed for different payment requirements",
                        authorization.id
                    ),
                ));
            }
        }
        let stored = committed
            .and_then(|committed| committed.settlement_response.clone())
            .and_then(|value| serde_json::from_value(value).ok());
        if let Some(response) = stored {
            return Ok((response, None));
        }
        Ok((
            accepted_response(
                &outcome.payer,
                &outcome.requirements.network,
                format!("{}:{}", outcome.channel_id, outcome.max_claimable),
                String::new(),
                String::new(),
                outcome.requirements.amount()?,
                &state,
            ),
            None,
        ))
    }

    /// Co-sign a client-supplied transaction as fee payer and broadcast it.
    ///
    /// The transaction was already statically validated during verification, so
    /// this only adds the sponsor signature. A rejection is not authoritative on
    /// its own: a retry of a transaction whose first submission landed dies at
    /// preflight with "already processed", so the confirmed signature status
    /// decides.
    async fn broadcast_client_transaction(&self, transaction_b64: &str) -> Result<String, Error> {
        let mut tx = pc::decode_transaction(transaction_b64)?;
        cosign_operator_fee_payer(
            self.config.fee_payer_signer.as_ref(),
            &self.fee_payer,
            &mut tx,
        )
        .await?;
        let rpc = Arc::clone(&self.rpc);
        tokio::task::spawn_blocking(move || broadcast_and_confirm_deposit(&rpc, &tx))
            .await
            .map_err(|e| Error::Other(format!("broadcast join error: {e}")))?
    }

    /// Re-read the confirmed channel and bind every immutable field to the
    /// payload and requirements before reporting settlement success.
    /// Bind every immutable field of an onchain channel to the payload and
    /// requirements that claim it.
    ///
    /// `min_deposit` is the escrow the caller needs the channel to already
    /// hold; pass `0` to check only the bindings.
    fn check_channel_bindings(
        &self,
        channel: &Channel,
        config: &BatchChannelConfig,
        pay_to: &str,
        min_deposit: u64,
    ) -> Result<(), Error> {
        let expect = |ok: bool, what: &str| -> Result<(), Error> {
            if ok {
                Ok(())
            } else {
                Err(batch_err(
                    codes::INVALID_CHANNEL_STATE,
                    format!("confirmed channel {what} does not match the payload"),
                ))
            }
        };
        expect(channel.status == CHANNEL_STATUS_OPEN, "status")?;
        // The escrow must cover what this voucher authorizes. That — not the
        // arithmetic ceiling computed before broadcast — is the property the
        // program enforces at `settle`, and it is the one that stays true when
        // a retry re-confirms a deposit that already landed.
        expect(channel.deposit >= min_deposit, "deposit")?;
        expect(
            pc::pubkey_string(&pc::from_address(&channel.payer)) == config.payer,
            "payer",
        )?;
        expect(pc::from_address(&channel.payee) == self.fee_payer, "payee")?;
        expect(
            pc::from_address(&channel.rent_payer) == self.fee_payer,
            "rent_payer",
        )?;
        expect(
            pc::pubkey_string(&pc::from_address(&channel.authorized_signer))
                == config.payer_authorizer,
            "authorized_signer",
        )?;
        expect(
            pc::pubkey_string(&pc::from_address(&channel.mint)) == config.token,
            "mint",
        )?;
        expect(
            channel.grace_period == config.withdraw_delay,
            "grace_period",
        )?;
        expect(channel.open_slot == config.open_slot, "open_slot")?;
        // The distribution is only committed as a hash, so it is checked by
        // rebuilding the single-recipient preimage the scheme requires.
        let receiver = pc::parse_pubkey(pay_to)?;
        let expected_hash = pc::distribution_hash(&pc::sole_recipient(&receiver));
        expect(channel.distribution_hash == expected_hash, "distribution")?;
        Ok(())
    }

    /// Refresh the channel record from confirmed onchain state, creating it if
    /// this is the first confirmation.
    async fn upsert_channel(&self, outcome: &BatchOutcome, channel: &Channel) -> Result<(), Error> {
        let deposit = channel.deposit;
        let settled = channel.settlement.settled;
        let distributed = channel.settlement.payout_watermark;
        let seed = self.seed_state(&outcome.channel_id, outcome.payload.channel_config());
        let deposit_signature = outcome.deposit_signature.clone();
        self.store
            .update_channel(
                &outcome.channel_id,
                Box::new(move |current| {
                    let mut state = current.unwrap_or(seed);
                    // A top-up only ever raises the ceiling; never let a stale
                    // read lower a deposit the chain has already confirmed.
                    state.deposit = state.deposit.max(deposit);
                    state.settled_on_chain = state.settled_on_chain.max(settled);
                    state.distributed_on_chain = state.distributed_on_chain.max(distributed);
                    state.last_activity_at = now_unix();
                    // Marks this escrow as applied, so a retry of the same
                    // transaction re-uses the confirmed deposit rather than
                    // adding it a second time.
                    if let Some(signature) = deposit_signature {
                        if !state.processed_topup_signatures.contains(&signature) {
                            state.processed_topup_signatures.push(signature);
                        }
                    }
                    Ok(state)
                }),
            )
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?;
        Ok(())
    }

    /// A fresh channel record for this request's channel, holding no escrow and
    /// no accepted voucher.
    fn seed_state(&self, channel_id: &str, config: &BatchChannelConfig) -> ChannelState {
        let mut state = ChannelState {
            channel_id: channel_id.to_string(),
            authorized_signer: config.payer_authorizer.clone(),
            deposit: 0,
            cumulative: 0,
            sealed: false,
            highest_voucher_signature: None,
            highest_voucher_expires_at: None,
            close_requested_at: None,
            final_cumulative: None,
            open_slot: Some(config.open_slot),
            payer: config.payer.clone(),
            rent_payer: self.fee_payer(),
            opening_challenge_id: String::new(),
            authentication: None,
            voucher_signer: "client".to_string(),
            idle_timeout_seconds: None,
            last_activity_at: now_unix(),
            spent_amount: 0,
            settled_on_chain: 0,
            distributed_on_chain: 0,
            processed_uses: vec![],
            processed_topup_signatures: vec![],
            next_delivery_sequence: 0,
            pending_deliveries: vec![],
            committed_deliveries: Default::default(),
            pending_setup: None,
            onchain_checked_at: 0,
            lifecycle: None,
            schema_version: CHANNEL_STATE_SCHEMA_VERSION,
            extra: Default::default(),
        };
        state.set_binding(&self.binding());
        // The open is validated against this delay before it is broadcast,
        // and the confirmed channel is checked against it again at commit.
        state.set_grace_period(config.withdraw_delay);
        state
    }

    /// The deployment binding this server stamps on and requires of the
    /// channel records it accepts vouchers against.
    pub fn binding(&self) -> ChannelBinding {
        ChannelBinding {
            scheme: BATCH_SETTLEMENT_SCHEME.to_string(),
            pay_to: Some(self.config.pay_to.clone()),
            network: Some(self.network()),
            program_id: Some(
                self.config
                    .program_id
                    .clone()
                    .unwrap_or_else(|| pc::pubkey_string(&pc::default_program_id())),
            ),
        }
    }

    /// Whether a record whose channel is confirmed absent onchain may be
    /// dropped: not while it carries in-flight work, and never when it belongs
    /// to another deployment, whose absence this server cannot judge.
    /// Drop the record of a channel whose account is confirmed gone onchain,
    /// unless it is in flight or bound to another deployment.
    ///
    /// The check runs inside the store's delete: a request can reserve work
    /// on the record after any earlier read, and deleting it then would erase
    /// that reservation and its replay state.
    async fn drop_absent_record(&self, channel_id: &str) -> Result<(), Error> {
        let binding = self.binding();
        let dropped = self
            .store
            .delete_channel_if(
                channel_id,
                Box::new(move |state| may_drop_absent_record(state, &binding)),
            )
            .await
            .map_err(|error| Error::Other(format!("store error: {error}")))?;
        if dropped {
            tracing::info!(
                channel = %channel_id,
                "channel account is gone onchain; dropping its record"
            );
        } else {
            tracing::debug!(
                channel = %channel_id,
                "keeping a record that is in flight, bound to another deployment, or changed"
            );
        }
        Ok(())
    }

    /// Durably record that the payer has started a forced close, and return
    /// the resulting record.
    ///
    /// Once written, `reserve` on every replica refuses new charges for the
    /// channel, which is what makes the finalizer's later snapshot of the
    /// committed watermark safe to seal at. Returns `None` when the channel
    /// has no record in this store.
    /// Record the payer's close on the durable record and choose, in the same
    /// atomic transition, what the finalizer does about it.
    ///
    /// Choosing is what freezes the record: a plan that seals now (`Apply`,
    /// `SealFrozen`) fences the watermark at the amount the seal will carry,
    /// so a commit whose store call was delayed across its lease expiry —
    /// parked while this pass ran — finds the fence and is refused instead of
    /// recording a charge above the seal. A commit that lands first is seen
    /// here and included in the choice. Neither order strands a charge, and
    /// no timestamp comparison is involved. Plans that do not seal
    /// (`InFlight`, `NothingToApply`) leave the record open for the next pass.
    ///
    /// Returns `None` for a channel this store never knew.
    async fn plan_close(
        &self,
        channel_id: &str,
        closure_started_at: i64,
        onchain_settled: u64,
        past_deadline: bool,
        now: i64,
    ) -> Result<Option<(GraceSealPlan, ChannelState)>, Error> {
        let closed_at = u64::try_from(closure_started_at).unwrap_or_else(|_| now_unix());
        let known = self
            .store
            .get_channel(channel_id)
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?
            .is_some();
        if !known {
            return Ok(None);
        }
        let chosen = Arc::new(Mutex::new(None));
        let out = Arc::clone(&chosen);
        self.store
            .mutate_channel(
                channel_id,
                None,
                Box::new(move |state| {
                    state.close_requested_at = Some(state.close_requested_at.unwrap_or(closed_at));
                    let plan = grace_seal_plan(state, onchain_settled, past_deadline, now);
                    match &plan {
                        GraceSealPlan::Apply { cumulative, .. } => {
                            state.freeze_watermark_at(*cumulative)
                        }
                        GraceSealPlan::SealFrozen => state.freeze_watermark_at(onchain_settled),
                        GraceSealPlan::InFlight | GraceSealPlan::NothingToApply => {}
                    }
                    *out.lock().unwrap_or_else(|e| e.into_inner()) = Some((plan, state.clone()));
                    Ok(())
                }),
            )
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))?;
        let chosen = chosen.lock().unwrap_or_else(|e| e.into_inner()).take();
        Ok(chosen)
    }

    async fn record_close(
        &self,
        outcome: &BatchOutcome,
        channel: &Channel,
    ) -> Result<ChannelState, Error> {
        let closed_at = u64::try_from(channel.closure_started_at).unwrap_or_else(|_| now_unix());
        self.store
            .update_channel(
                &outcome.channel_id,
                Box::new(move |current| {
                    let mut state = current.ok_or_else(|| {
                        crate::core::store::StoreError::Internal("channel not found".into())
                    })?;
                    state.close_requested_at = Some(closed_at);
                    state.last_activity_at = now_unix();
                    Ok(state)
                }),
            )
            .await
            .map_err(|e| Error::Other(format!("store error: {e}")))
    }

    pub(crate) fn snapshot(state: &ChannelState) -> ChannelStateSnapshot {
        ChannelStateSnapshot {
            channel_id: state.channel_id.clone(),
            balance: state.deposit.to_string(),
            total_claimed: state.settled_on_chain.to_string(),
            withdraw_requested_at: state.close_requested_at.unwrap_or(0) as i64,
            charged_cumulative_amount: Some(state.cumulative.to_string()),
        }
    }

    /// Read a channel account, separating confirmed absence from a transient
    /// RPC or decode failure.
    ///
    /// `Ok(None)` is a confirmed absence, which is terminal. Everything else —
    /// an unreachable RPC, an undecodable account — is an error and never an
    /// absence: a durable record must not be dropped for a condition that can
    /// clear, because it holds the only copy of this server's charge watermark.
    ///
    /// The blocking RPC read runs on a blocking thread (`spawn_blocking`), so a
    /// slow node never holds a Tokio worker that unrelated requests need.
    async fn lookup_channel(&self, channel_id: &Pubkey) -> Result<Option<Channel>, Error> {
        let rpc = Arc::clone(&self.rpc);
        let program_id = self.program_id()?;
        let channel_id = *channel_id;
        tokio::task::spawn_blocking(move || rpc_lookup_channel(&rpc, &channel_id, &program_id))
            .await
            .map_err(|e| Error::Other(format!("channel lookup task failed: {e}")))?
    }

    async fn fetch_channel(&self, channel_id: &Pubkey) -> Result<Channel, Error> {
        self.lookup_channel(channel_id).await?.ok_or_else(|| {
            batch_err(
                codes::INVALID_CHANNEL_STATE,
                format!("channel {} does not exist", pc::pubkey_string(channel_id)),
            )
        })
    }

    /// Fetch lifecycle snapshots in JSON-RPC batches instead of issuing one
    /// `getAccountInfo` round trip per channel. Large redemption sweeps are
    /// otherwise dominated by RPC latency before a transaction is even built.
    async fn lookup_channels_for_lifecycle(
        &self,
        channel_ids: &[String],
    ) -> Result<Vec<Option<Channel>>, Error> {
        let addresses = channel_ids
            .iter()
            .map(|channel_id| pc::parse_pubkey(channel_id))
            .collect::<Result<Vec<_>, _>>()?;
        let program_id = self.program_id()?;
        let mut snapshots = Vec::with_capacity(addresses.len());
        for chunk in addresses.chunks(MAX_CHANNELS_PER_RPC_READ) {
            let rpc = Arc::clone(&self.rpc);
            let request = chunk.to_vec();
            let accounts = tokio::task::spawn_blocking(move || rpc.get_multiple_accounts(&request))
                .await
                .map_err(|error| Error::Other(format!("channel batch fetch join error: {error}")))?
                .map_err(|error| Error::Rpc(format!("channel batch fetch failed: {error}")))?;
            for (address, account) in chunk.iter().zip(accounts) {
                snapshots.push(
                    account
                        .map(|account| {
                            decode_channel_account(
                                address,
                                &pc::from_address(&account.owner),
                                &account.data,
                                &program_id,
                            )
                        })
                        .transpose()?,
                );
            }
        }

        for (channel_id, snapshot) in channel_ids.iter().zip(&snapshots) {
            if snapshot.is_some() {
                continue;
            }
            self.drop_absent_record(channel_id).await?;
        }
        Ok(snapshots)
    }

    // ── Redemption (out of band) ──

    /// Advance the onchain `settled` watermark from each channel's stored
    /// voucher, packing up to [`MAX_CLAIMS_PER_BATCH`] channels per transaction.
    ///
    /// Every channel is processed or the call fails — a batch is never silently
    /// truncated, because a dropped channel is unclaimed value the server would
    /// forfeit if the payer force-closed.
    ///
    /// Returns the confirmed transaction signatures.
    pub async fn claim(&self, channel_ids: &[String]) -> Result<Vec<String>, Error> {
        let program_id = self.program_id()?;
        let onchain_channels = self.lookup_channels_for_lifecycle(channel_ids).await?;
        let mut groups = Vec::with_capacity(channel_ids.len());
        let mut claimed_watermarks = Vec::with_capacity(channel_ids.len());
        for (channel_id, onchain) in channel_ids.iter().zip(onchain_channels) {
            // The lifecycle lookup removes local state for confirmed-absent
            // accounts. Skip those entries before consulting that state so a
            // reclaimed channel cannot abort claims for valid peers.
            let Some(onchain) = onchain else {
                continue;
            };
            let mut state = self
                .store
                .get_channel(channel_id)
                .await
                .map_err(|e| Error::Other(format!("store error: {e}")))?
                .ok_or_else(|| {
                    batch_err(
                        codes::INVALID_CHANNEL_STATE,
                        format!("unknown channel {channel_id}"),
                    )
                })?;
            let channel = pc::parse_pubkey(channel_id)?;
            if onchain.status != CHANNEL_STATUS_OPEN || onchain.closure_started_at != 0 {
                continue;
            }
            let settled_on_chain = onchain.settlement.settled;
            state.settled_on_chain = state.settled_on_chain.max(settled_on_chain);
            self.store
                .update_channel(
                    channel_id,
                    Box::new(move |current| {
                        let mut current = current.ok_or_else(|| {
                            crate::core::store::StoreError::Internal("channel not found".into())
                        })?;
                        current.settled_on_chain = current.settled_on_chain.max(settled_on_chain);
                        Ok(current)
                    }),
                )
                .await
                .map_err(|e| Error::Other(format!("store error: {e}")))?;
            let Some(signature) = state.highest_voucher_signature.clone() else {
                continue;
            };
            // `settle` requires a strictly increasing watermark, so a channel
            // already claimed at this amount would only fail onchain.
            if state.cumulative <= state.settled_on_chain {
                continue;
            }
            let authorized_signer = pc::parse_pubkey(&state.authorized_signer)?;
            let signature_bytes = decode_signature(&signature)?;
            let expires_at = state
                .highest_voucher_expires_at
                .unwrap_or(VOUCHER_EXPIRES_AT);
            // Emits the Ed25519 precompile instruction immediately followed by
            // the program `settle` that reads it back from the instructions
            // sysvar; the pair must stay adjacent, so they are packed together.
            let instructions = pc::build_settle_instructions(
                &channel,
                &authorized_signer,
                &signature_bytes,
                state.cumulative,
                expires_at,
                &program_id,
            )?;
            groups.push(ChannelInstructionGroup {
                channel_id: channel_id.clone(),
                instructions,
            });
            claimed_watermarks.push((channel_id.clone(), state.cumulative));
        }
        let signatures = self
            .submit_groups(groups, self.redemption_capacity().0)
            .await?;
        for (channel_id, claimed) in claimed_watermarks {
            self.store
                .update_channel(
                    &channel_id,
                    Box::new(move |current| {
                        let mut state = current.ok_or_else(|| {
                            crate::core::store::StoreError::Internal("channel not found".into())
                        })?;
                        state.settled_on_chain = state.settled_on_chain.max(claimed);
                        state.onchain_checked_at = now_unix();
                        // A confirmed claim is lifecycle activity on the channel.
                        state.last_activity_at = now_unix();
                        Ok(state)
                    }),
                )
                .await
                .map_err(|error| Error::Other(format!("store error: {error}")))?;
        }
        Ok(signatures)
    }

    /// Pay each channel's newly claimed delta to `payTo` via program
    /// `distribute`. The channel stays open.
    pub async fn settle(&self, channel_ids: &[String]) -> Result<Vec<String>, Error> {
        let program_id = self.program_id()?;
        let mint = self.mint()?;
        let token_program = self.token_program()?;
        let receiver = pc::parse_pubkey(&self.config.pay_to)?;
        let onchain_channels = self.lookup_channels_for_lifecycle(channel_ids).await?;
        let mut groups = Vec::with_capacity(channel_ids.len());
        let mut distributed_watermarks = Vec::with_capacity(channel_ids.len());
        for (channel_id, onchain) in channel_ids.iter().zip(onchain_channels) {
            let channel = pc::parse_pubkey(channel_id)?;
            let Some(onchain) = onchain else {
                continue;
            };
            // A close freezes the distributable watermark. Never pack a
            // closing or terminal channel into a distribute batch: one
            // program-level rejection would otherwise fail every neighbour in
            // the atomic transaction.
            if onchain.status != CHANNEL_STATUS_OPEN || onchain.closure_started_at != 0 {
                continue;
            }
            if onchain.settlement.settled <= onchain.settlement.payout_watermark {
                continue;
            }
            let instruction = pc::build_distribute_instruction(
                &channel,
                &pc::from_address(&onchain.payer),
                &self.fee_payer,
                &self.fee_payer,
                &self.treasury_owner(),
                &mint,
                &pc::sole_recipient(&receiver),
                &token_program,
                &program_id,
            );
            groups.push(ChannelInstructionGroup {
                channel_id: channel_id.clone(),
                instructions: vec![instruction],
            });
            distributed_watermarks.push((channel_id.clone(), onchain.settlement.settled));
        }
        let signatures = self
            .submit_groups(groups, self.redemption_capacity().1)
            .await?;
        // A successful distribute proves the claim watermark was already
        // visible and paid. Persist it immediately so the next lifecycle tick
        // does not re-submit the same channel merely because the RPC account
        // view lags its signature-status confirmation.
        for (channel_id, distributed) in distributed_watermarks {
            self.store
                .update_channel(
                    &channel_id,
                    Box::new(move |current| {
                        let mut state = current.ok_or_else(|| {
                            crate::core::store::StoreError::Internal("channel not found".into())
                        })?;
                        state.settled_on_chain = state.settled_on_chain.max(distributed);
                        state.distributed_on_chain = state.distributed_on_chain.max(distributed);
                        state.onchain_checked_at = now_unix();
                        // A confirmed distribute is lifecycle activity too
                        // (spec Phase 4 lists deposit, claim and settle).
                        state.last_activity_at = now_unix();
                        Ok(state)
                    }),
                )
                .await
                .map_err(|error| Error::Other(format!("store error: {error}")))?;
        }
        Ok(signatures)
    }

    /// The onchain channel a lifecycle step should act on, or `None` when there
    /// is nothing left to act on.
    ///
    /// A confirmed absence is terminal: the account has been reclaimed (or
    /// never existed), so its durable record is dropped and the work queue
    /// drains. A transient RPC or decode failure is not absence and propagates
    /// instead — that record holds the only copy of this server's charge
    /// watermark.
    async fn lookup_for_lifecycle(
        &self,
        channel_id: &str,
        channel: &Pubkey,
    ) -> Result<Option<Channel>, Error> {
        if let Some(onchain) = self.lookup_channel(channel).await? {
            return Ok(Some(onchain));
        }
        // A channel being opened has a record before it has a PDA: its setup
        // transaction is only broadcast once the handler has succeeded. Absence
        // is expected there, and dropping the record would take the
        // authorization with it — losing a charge that was served but not yet
        // committed, or freeing one whose handler already ran to be served a
        // second time.
        self.drop_absent_record(channel_id).await?;
        Ok(None)
    }

    async fn submit_groups(
        &self,
        groups: Vec<ChannelInstructionGroup>,
        max_per_tx: usize,
    ) -> Result<Vec<String>, Error> {
        if groups.is_empty() {
            return Ok(vec![]);
        }
        let batches = pack(self.tx_version(), groups, &self.fee_payer, None, max_per_tx);

        // Build instruction batches first. Each bounded task below fetches a
        // fresh blockhash, signs, and broadcasts its own transaction so slow
        // remote signing cannot age later batches before they are submitted.
        let mut pending = std::collections::VecDeque::with_capacity(batches.len());
        for batch in batches {
            let groups: Vec<Vec<Instruction>> =
                batch.into_iter().map(|group| group.instructions).collect();
            pending.push_back(groups);
        }

        // Feed each independent transaction into the shared pipeline. This
        // local bound limits task creation; the pipeline supplies the global
        // send bound, pacing, retry policy, and batched confirmation tracker
        // across every concurrent lifecycle chunk.
        let mut total = pending.len();
        let pipeline = self.transaction_pipeline().await;
        let mut in_flight = tokio::task::JoinSet::new();
        for _ in 0..SUBMIT_GROUPS_CONCURRENCY {
            spawn_next_submission(
                self.tx_version(),
                &mut in_flight,
                &mut pending,
                &pipeline,
                &self.config.fee_payer_signer,
                &self.fee_payer,
            );
        }
        let mut signatures = Vec::with_capacity(total);
        let mut failures = Vec::new();
        while let Some(joined) = in_flight.join_next().await {
            match joined {
                Ok(Ok(signature)) => signatures.push(signature),
                // A transaction is atomic, so nothing in it applied: one
                // channel failing deterministically must not fail the others
                // packed with it. Each is submitted again alone.
                Ok(Err(failed)) if failed.on_chain && failed.groups.len() > 1 => {
                    tracing::warn!(
                        error = %failed.error,
                        channels = failed.groups.len(),
                        "packed settlement failed on-chain; submitting each channel alone",
                    );
                    total += failed.groups.len() - 1;
                    for group in failed.groups {
                        pending.push_back(vec![group]);
                    }
                }
                Ok(Err(failed)) => failures.push(failed.error.to_string()),
                Err(error) => failures.push(format!("submit join error: {error}")),
            }
            while in_flight.len() < SUBMIT_GROUPS_CONCURRENCY && !pending.is_empty() {
                spawn_next_submission(
                    self.tx_version(),
                    &mut in_flight,
                    &mut pending,
                    &pipeline,
                    &self.config.fee_payer_signer,
                    &self.fee_payer,
                );
            }
        }
        if !failures.is_empty() {
            return Err(Error::Rpc(format!(
                "{} of {total} settlement submissions failed after all outcomes were drained; \
                 confirmed signatures: [{}]; failures: [{}]",
                failures.len(),
                signatures.join(", "),
                failures.join("; ")
            )));
        }
        Ok(signatures)
    }

    /// Finalize channels the payer has moved to `Closing`.
    ///
    /// Once a payer broadcasts `request_close`, program `settle` is no longer
    /// available and the onchain watermark can only move through the channel
    /// `payee` — which is this server. Two cases:
    ///
    /// - **Inside the grace period**, when the server holds a voucher above the
    ///   onchain `settled` watermark, it applies that voucher immediately with
    ///   `settle_and_seal` (`has_voucher = 1`) followed by a sealed
    ///   `distribute`. This is the `seal` step of spec §4.5: waiting for the
    ///   permissionless path would freeze the watermark where the last claim
    ///   left it and forfeit every voucher accepted since to the payer.
    /// - **After `closure_started_at + grace_period`**, `seal` is
    ///   permissionless and runs at the frozen watermark, followed by the same
    ///   sealed `distribute`.
    ///
    /// Either way the sealed `distribute` pays any settled delta to `payTo`,
    /// returns `deposit - settled` to the payer, and closes the escrow token
    /// account, in one transaction per channel. A channel another crank
    /// already advanced is treated as success — the terminal onchain state is
    /// what matters, not which worker got there.
    ///
    /// Both paths are coordinated with paid requests through the durable
    /// record: the close is marked first, which makes every replica's
    /// `reserve` refuse new charges, and a channel that still has a reserved
    /// authorization in flight is deferred to a later pass rather than sealed
    /// underneath the handler that is earning the next voucher — on either
    /// side of the grace deadline.
    ///
    /// A closing channel with nothing left to apply (or whose voucher record was
    /// lost) is left for the permissionless path: sealing it early would gain
    /// nothing the payer is not already owed.
    pub async fn finalize_close(&self, channel_ids: &[String]) -> Result<Vec<String>, Error> {
        let program_id = self.program_id()?;
        let mint = self.mint()?;
        let token_program = self.token_program()?;
        let receiver = pc::parse_pubkey(&self.config.pay_to)?;
        let now = now_unix() as i64;
        let mut groups = Vec::new();
        // Channels finalized with a final voucher, and the watermark it set.
        let mut applied_watermarks: Vec<(String, u64)> = Vec::new();
        // Channels another crank already distributed: only the record is due.
        let mut already_distributed: Vec<String> = Vec::new();
        for channel_id in channel_ids {
            let channel = pc::parse_pubkey(channel_id)?;
            let Some(onchain) = self.lookup_for_lifecycle(channel_id, &channel).await? else {
                continue;
            };
            let distribute = pc::build_distribute_instruction(
                &channel,
                &pc::from_address(&onchain.payer),
                &self.fee_payer,
                &self.fee_payer,
                &self.treasury_owner(),
                &mint,
                &pc::sole_recipient(&receiver),
                &token_program,
                &program_id,
            );
            // A permissionless `seal` may have landed after an earlier pass read
            // `Closing`, failing its `[seal, distribute]`. Each pass plans from
            // the status it reads now, so that channel still gets distributed.
            let distribute = match terminal_step(onchain.status, distribute) {
                TerminalStep::PlanClose(distribute) => distribute,
                TerminalStep::Submit(instructions) => {
                    let sealed_at = self.first_sealed_at(channel_id, now).await;
                    if self
                        .sealed_distribute_clearance(
                            channel_id,
                            &channel,
                            &onchain,
                            onchain.settlement.settled,
                            sealed_at,
                            now,
                        )?
                        .is_none()
                    {
                        continue;
                    }
                    groups.push(ChannelInstructionGroup {
                        channel_id: channel_id.clone(),
                        instructions,
                    });
                    continue;
                }
                TerminalStep::RecordDistributed => {
                    already_distributed.push(channel_id.clone());
                    continue;
                }
                TerminalStep::Skip => continue,
            };
            let due = onchain
                .closure_started_at
                .saturating_add(i64::from(onchain.grace_period));
            let past_deadline = now >= due;
            // Record the close durably, so every replica's `reserve` refuses
            // new charges from here on, and choose the plan in that same
            // transition. A request that reserved before this mark is still
            // running its handler; sealing now — early with the committed
            // voucher, or late at the frozen watermark — would leave its
            // charge stranded once `finish_commit` lands, so wait for the
            // next pass instead. Reservations are only ever removed by the
            // request that owns them, so this converges. Choosing a seal
            // fences the record, so a commit delayed past its lease can no
            // longer slip in behind the choice. A channel this store never
            // knew has nothing to coordinate: past the deadline it is sealed
            // like any other crank would.
            let plan = match self
                .plan_close(
                    channel_id,
                    onchain.closure_started_at,
                    onchain.settlement.settled,
                    past_deadline,
                    now,
                )
                .await?
            {
                Some(chosen) => Some(chosen),
                None if past_deadline => None,
                None => continue,
            };
            let seal_ix = pc::build_seal_instruction(&channel, &program_id);
            match plan {
                None | Some((GraceSealPlan::SealFrozen, _)) => {
                    let mut instructions = vec![seal_ix];
                    if self
                        .sealed_distribute_clearance(
                            channel_id,
                            &channel,
                            &onchain,
                            onchain.settlement.settled,
                            now,
                            now,
                        )?
                        .is_some()
                    {
                        instructions.push(distribute);
                    }
                    groups.push(ChannelInstructionGroup {
                        channel_id: channel_id.clone(),
                        instructions,
                    });
                }
                Some((GraceSealPlan::InFlight, _)) => {
                    if past_deadline {
                        tracing::warn!(
                            channel = %channel_id,
                            "request still in flight past the grace deadline; its charge can no \
                             longer be applied onchain, deferring the seal until it resolves"
                        );
                    } else {
                        tracing::info!(
                            channel = %channel_id,
                            "channel is closing with a request in flight; deferring the seal"
                        );
                    }
                }
                Some((GraceSealPlan::NothingToApply, _)) => {}
                Some((
                    GraceSealPlan::Apply {
                        cumulative,
                        signature,
                        expires_at,
                    },
                    state,
                )) => {
                    let authorized_signer = pc::parse_pubkey(&state.authorized_signer)?;
                    let signature_bytes = decode_signature(&signature)?;
                    // Ed25519 precompile immediately followed by `settle_and_seal`
                    // (the program reads the voucher back from the instructions
                    // sysvar), then the sealed payout.
                    let mut instructions = pc::build_settle_and_seal_instructions(
                        &self.fee_payer,
                        &channel,
                        &authorized_signer,
                        Some(&signature_bytes),
                        cumulative,
                        expires_at,
                        &program_id,
                    )?;
                    if self
                        .sealed_distribute_clearance(
                            channel_id, &channel, &onchain, cumulative, now, now,
                        )?
                        .is_some()
                    {
                        instructions.push(distribute);
                    }
                    groups.push(ChannelInstructionGroup {
                        channel_id: channel_id.clone(),
                        instructions,
                    });
                    applied_watermarks.push((channel_id.clone(), cumulative));
                }
            }
        }
        // One channel per transaction: a seal/distribute pair is far larger
        // than a claim, and a single failure must not strand its neighbours.
        let finalized: Vec<_> = groups
            .iter()
            .map(|group| group.channel_id.clone())
            .collect();
        let signatures = self.submit_groups(groups, 1).await?;
        for channel_id in finalized.into_iter().chain(already_distributed) {
            let applied = applied_watermarks
                .iter()
                .find(|(id, _)| *id == channel_id)
                .map(|(_, watermark)| *watermark);
            self.store
                .update_channel(
                    &channel_id,
                    Box::new(move |current| {
                        let mut state = current.ok_or_else(|| {
                            crate::core::store::StoreError::Internal("channel not found".into())
                        })?;
                        state.sealed = true;
                        state
                            .extra
                            .entry(SEALED_AT_KEY.to_string())
                            .or_insert_with(|| now.into());
                        if let Some(watermark) = applied {
                            state.settled_on_chain = state.settled_on_chain.max(watermark);
                        }
                        state.last_activity_at = now_unix();
                        Ok(state)
                    }),
                )
                .await
                .map_err(|e| Error::Other(format!("store error: {e}")))?;
        }
        Ok(signatures)
    }

    /// Recover the PDA rent this server fronted for `Distributed` channels.
    ///
    /// Permissionless, and gated by the program on
    /// `clock.slot > open_slot + OPEN_SLOT_WINDOW`. Rent always returns to the
    /// recorded `rent_payer`, so an abandoned channel can never permanently
    /// lock what the sponsor put up.
    pub async fn reclaim(&self, channel_ids: &[String]) -> Result<Vec<String>, Error> {
        let program_id = self.program_id()?;
        let slot = self
            .rpc
            .get_slot()
            .map_err(|e| Error::Rpc(format!("slot fetch failed: {e}")))?;
        let mut groups = Vec::new();
        for channel_id in channel_ids {
            let channel = pc::parse_pubkey(channel_id)?;
            // A reclaimed channel's account is already gone. Its record is
            // dropped, but only on a confirmed absence — a transient RPC or
            // decode failure leaves the channel for the next sweep.
            let onchain = match self.lookup_for_lifecycle(channel_id, &channel).await {
                Ok(Some(onchain)) => onchain,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(channel = %channel_id, error = %e, "skipping reclaim");
                    continue;
                }
            };
            if onchain.status != CHANNEL_STATUS_DISTRIBUTED
                || slot <= onchain.open_slot.saturating_add(pc::OPEN_SLOT_WINDOW)
            {
                continue;
            }
            groups.push(ChannelInstructionGroup {
                channel_id: channel_id.clone(),
                instructions: vec![pc::build_reclaim_instruction(
                    &channel,
                    &self.fee_payer,
                    &program_id,
                )],
            });
        }
        let reclaimed: Vec<_> = groups
            .iter()
            .map(|group| group.channel_id.clone())
            .collect();
        let signatures = self
            .submit_groups(groups, pc::max_reclaims_per_tx(self.tx_version()))
            .await?;
        for channel_id in reclaimed {
            self.store
                .delete_channel(&channel_id)
                .await
                .map_err(|e| Error::Other(format!("store error: {e}")))?;
        }
        Ok(signatures)
    }

    /// Discover every channel whose rent this server sponsored.
    ///
    /// Local state can be lost; the chain cannot. This rebuilds the lifecycle
    /// work queue by filtering on `Channel.rent_payer`, then rederives each
    /// account's PDA before accepting it — a `getProgramAccounts` filter result
    /// is never trusted on its own.
    ///
    /// It does not recover the server's charge watermark or unclaimed voucher;
    /// those exist only in the store. If they are lost the server must not
    /// invent a charge — the conservative action is to close at the current
    /// onchain `settled` and return the remainder to the payer.
    pub fn discover_sponsored_channels(&self) -> Result<Vec<(Pubkey, Channel)>, Error> {
        use solana_rpc_client_api::config::{
            RpcAccountInfoConfig, RpcProgramAccountsConfig, UiAccountEncoding,
        };
        use solana_rpc_client_api::filter::{Memcmp, RpcFilterType};
        use solana_rpc_client_api::request::RpcRequest;
        use solana_rpc_client_api::response::RpcKeyedAccount;

        let program_id = self.program_id()?;
        let config = RpcProgramAccountsConfig {
            filters: Some(vec![
                RpcFilterType::DataSize(pc::CHANNEL_ACCOUNT_SIZE as u64),
                RpcFilterType::Memcmp(Memcmp::new_raw_bytes(
                    pc::CHANNEL_RENT_PAYER_OFFSET,
                    self.fee_payer.to_bytes().to_vec(),
                )),
            ]),
            account_config: RpcAccountInfoConfig {
                encoding: Some(UiAccountEncoding::Base64),
                ..Default::default()
            },
            ..Default::default()
        };
        let params = serde_json::json!([program_id.to_string(), config]);
        let keyed: Vec<RpcKeyedAccount> = self
            .rpc
            .send(RpcRequest::GetProgramAccounts, params)
            .map_err(|e| Error::Rpc(format!("getProgramAccounts failed: {e}")))?;

        let mut found = Vec::new();
        for entry in keyed {
            let Ok(address) = Pubkey::from_str(&entry.pubkey) else {
                continue;
            };
            let Some(data) = entry.account.data.decode() else {
                continue;
            };
            let Ok(channel) = Channel::from_bytes(&data) else {
                continue;
            };
            let (derived, _) = pc::find_channel_pda(
                &pc::from_address(&channel.payer),
                &pc::from_address(&channel.payee),
                &pc::from_address(&channel.mint),
                &pc::from_address(&channel.authorized_signer),
                channel.salt,
                channel.open_slot,
                &program_id,
            );
            if derived == address {
                found.push((address, channel));
            }
        }
        Ok(found)
    }
}

/// The channel payer's base58 signature over a setup transaction.
///
/// Slot 0 is the sponsor's and is still empty before co-signing, so the payer's
/// slot is what identifies a client-supplied transaction across retries. The
/// payer signs the compiled message, which commits to the blockhash and every
/// instruction, so the signature is unique to this exact transaction.
/// What `finalize_close` should do for a `Closing` channel.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GraceSealPlan {
    /// A reserved authorization has not reached its outcome yet. Sealing now
    /// would freeze the watermark below the charge its handler is earning, so
    /// the finalizer waits for the request to commit or release — before and
    /// after the grace deadline alike.
    InFlight,
    /// Inside the grace period with nothing above the onchain watermark (or no
    /// voucher to apply): leave it for the permissionless path.
    NothingToApply,
    /// Apply this voucher with `settle_and_seal` now, inside the grace period.
    Apply {
        cumulative: u64,
        signature: String,
        expires_at: i64,
    },
    /// The grace period has run out and nothing is in flight: `seal`
    /// permissionlessly at the frozen onchain watermark.
    SealFrozen,
}

/// Decide the finalization action from the durable record, the onchain
/// `settled` watermark, and whether the grace deadline has passed. Pure, so
/// the coordination rule is testable without a chain: the caller has already
/// recorded the close, which stops new reservations on every replica.
///
/// A request still in flight defers the seal on both sides of the deadline,
/// for as long as its reservation lease runs (see
/// [`ChannelState::has_blocking_authorization`]). Past the deadline the
/// program refuses any further voucher, so a handler that overran it has
/// already forfeited its charge onchain; deferring still keeps this server
/// from being the party that seals under its own live request, and the
/// request settles or releases before the next pass. A reservation whose
/// lease is dead — its owner crashed or overran — never blocks the seal
/// forever: nobody else can release it, so it is treated as gone, and the
/// caller (`plan_close`) fences the record in the same transition so it cannot
/// land a charge behind the seal either. The scheme's `withdrawDelay >=
/// maxTimeoutSeconds` bound, and the reservation lease that mirrors it, are
/// what keep a request reserved before the close from legitimately outliving
/// the grace period.
fn grace_seal_plan(
    state: &ChannelState,
    onchain_settled: u64,
    past_deadline: bool,
    now: i64,
) -> GraceSealPlan {
    if state.has_blocking_authorization(now) {
        return GraceSealPlan::InFlight;
    }
    if past_deadline {
        return GraceSealPlan::SealFrozen;
    }
    let Some(signature) = state.highest_voucher_signature.as_deref() else {
        return GraceSealPlan::NothingToApply;
    };
    if state.cumulative <= onchain_settled {
        return GraceSealPlan::NothingToApply;
    }
    GraceSealPlan::Apply {
        cumulative: state.cumulative,
        signature: signature.to_string(),
        expires_at: state
            .highest_voucher_expires_at
            .unwrap_or(VOUCHER_EXPIRES_AT),
    }
}

/// What [`X402BatchSettlement::finalize_close`] does for a channel in onchain
/// `status`.
#[derive(Debug)]
enum TerminalStep {
    /// Still `Closing`: choose a seal plan; carries the `distribute` to pair.
    PlanClose(Instruction),
    /// Already sealed by another crank: only the payout is left.
    Submit(Vec<Instruction>),
    /// Already distributed: nothing to send, only the record to finish.
    RecordDistributed,
    /// Not closing at all.
    Skip,
}

fn terminal_step(status: u8, distribute: Instruction) -> TerminalStep {
    match status {
        CHANNEL_STATUS_CLOSING => TerminalStep::PlanClose(distribute),
        CHANNEL_STATUS_SEALED => TerminalStep::Submit(vec![distribute]),
        CHANNEL_STATUS_DISTRIBUTED => TerminalStep::RecordDistributed,
        _ => TerminalStep::Skip,
    }
}

fn payer_signature(transaction: &VersionedTransaction) -> Option<String> {
    let signature = transaction.signatures.get(1)?;
    Some(signature.to_string())
}

/// Why the account at `owner`'s associated token address for `mint`, owned
/// by `program` and holding `data`, cannot receive a settlement payout, or
/// `None` when it can: it must be an
/// initialized, unfrozen account of the declared token program holding
/// `mint` for `owner`, with no extension outside the allowlist. The program
/// forfeits a payout to an unusable account to the treasury, so a server
/// checks before it accepts a deposit that would settle there.
pub(crate) fn unusable_settlement_account(
    program: &Pubkey,
    data: &[u8],
    owner: &Pubkey,
    mint: &Pubkey,
    token_program: &Pubkey,
) -> Option<String> {
    if program != token_program {
        return Some("is not owned by the declared token program".to_string());
    }
    let Some(decoded) = decode_token_account(data) else {
        return Some("is not an initialized token account".to_string());
    };
    if decoded.mint != *mint {
        return Some(format!(
            "holds mint {} rather than {}",
            pc::pubkey_string(&decoded.mint),
            pc::pubkey_string(mint)
        ));
    }
    if decoded.owner != *owner {
        return Some(format!(
            "is owned by {} rather than {}",
            pc::pubkey_string(&decoded.owner),
            pc::pubkey_string(owner)
        ));
    }
    if decoded.state == TOKEN_ACCOUNT_FROZEN {
        return Some("is frozen".to_string());
    }
    if let Some(extension) = decoded.unsupported_extension {
        return Some(format!(
            "carries token account extension {extension}, which this server \
             will not settle through"
        ));
    }
    if decoded.state != TOKEN_ACCOUNT_INITIALIZED {
        return Some(format!("is in account state {}", decoded.state));
    }
    None
}

/// Whether `signature` is a deposit this server already recorded for the
/// channel: still pending, or committed (a byte-identical retry). Its landing
/// was checked when it was first presented.
fn deposit_already_recorded(stored: Option<&ChannelState>, signature: Option<&str>) -> bool {
    let (Some(state), Some(signature)) = (stored, signature) else {
        return false;
    };
    state
        .pending_setup
        .as_ref()
        .is_some_and(|setup| setup.payer_signature == signature)
        || state
            .processed_topup_signatures
            .iter()
            .any(|recorded| recorded == signature)
}

/// [`X402BatchSettlement::check_deposit_can_land`]'s blocking reads.
fn deposit_can_land(
    rpc: &RpcClient,
    blockhash: &solana_hash::Hash,
    ata: &Pubkey,
    deposit_amount: u64,
) -> Result<(), Error> {
    let not_ready = |detail: String| batch_err(codes::INVALID_SETTLEMENT_SIMULATION, detail);
    // Two independent reads, one round trip.
    let (live, account) = std::thread::scope(|scope| {
        let account = scope.spawn(|| read_with_retry("payer balance", || rpc.get_account(ata)));
        let live = read_with_retry("blockhash", || {
            rpc.is_blockhash_valid(blockhash, rpc.commitment())
        });
        (live, account.join().expect("an RPC read does not panic"))
    });
    let live = live.map_err(|e| not_ready(format!("deposit blockhash check failed: {e}")))?;
    if !live {
        return Err(not_ready(format!(
            "deposit transaction blockhash {blockhash} is not live"
        )));
    }
    let account =
        account.map_err(|e| not_ready(format!("payer token account {ata} is unavailable: {e}")))?;
    let balance = account
        .data
        .get(64..72)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| not_ready(format!("payer token account {ata} is not a token account")))?;
    if balance < deposit_amount {
        return Err(not_ready(format!(
            "payer token account {ata} holds {balance}, less than the {deposit_amount} deposit"
        )));
    }
    Ok(())
}

/// Where a record keeps when this server first saw its channel sealed (unix
/// seconds), inside [`ChannelState::extra`]: the program records no seal
/// time, and a deferred distribute's deadline counts from it.
const SEALED_AT_KEY: &str = "x402BatchSealedAt";

/// Where a record keeps the receiver authorizer its channel's open bound
/// (spec §3), inside [`ChannelState::extra`].
const RECEIVER_BINDING_KEY: &str = "x402BatchReceiverAuthorizer";

/// The receiver authorizer recorded at open, if this record was opened here.
fn recorded_receiver_binding(state: &ChannelState) -> Option<&str> {
    state.extra.get(RECEIVER_BINDING_KEY)?.as_str()
}

fn record_receiver_binding(state: &mut ChannelState, receiver_authorizer: &Pubkey) {
    state.extra.insert(
        RECEIVER_BINDING_KEY.to_string(),
        pc::pubkey_string(receiver_authorizer).into(),
    );
}

/// Where a record keeps the result of its completed cooperative close,
/// inside [`ChannelState::extra`].
const COOPERATIVE_CLOSE_KEY: &str = "x402BatchCooperativeClose";

/// A cooperative close this server completed: replayed to a retry of the same
/// refund, whose channel no longer passes the live close checks.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompletedClose {
    cumulative: u64,
    /// The close signature; empty when the close was observed landed after
    /// its submission reported an error.
    transaction: String,
    refunded: String,
}

fn recorded_cooperative_close(state: &ChannelState) -> Option<CompletedClose> {
    serde_json::from_value(state.extra.get(COOPERATIVE_CLOSE_KEY)?.clone()).ok()
}

fn record_cooperative_close(state: &mut ChannelState, close: &CompletedClose) {
    state.extra.insert(
        COOPERATIVE_CLOSE_KEY.to_string(),
        serde_json::to_value(close).expect("CompletedClose serializes"),
    );
}

/// What a failed cooperative close submission leads to.
#[derive(Debug, PartialEq, Eq)]
enum CloseRetry {
    /// A concurrent claim moved `settled` up to at most the voucher while the
    /// channel stayed `Open`: rebuild against the new read and submit once more.
    Rebuild,
    /// The channel is `Distributed` or deallocated: the close landed.
    Closed,
    /// Anything else: report the submission error.
    Fail,
}

/// Decide from the channel read after a failed close submission. `before` is
/// the read the failed close was built from; one rebuild at most.
fn close_retry_step(
    before: &Channel,
    after: Option<&Channel>,
    cumulative: u64,
    rebuilt: bool,
) -> CloseRetry {
    match after {
        None => CloseRetry::Closed,
        Some(after) if after.status == CHANNEL_STATUS_DISTRIBUTED => CloseRetry::Closed,
        Some(after)
            if !rebuilt
                && after.status == CHANNEL_STATUS_OPEN
                && after.settlement.settled != before.settlement.settled
                && after.settlement.settled <= cumulative =>
        {
            CloseRetry::Rebuild
        }
        Some(_) => CloseRetry::Fail,
    }
}

/// The voucher a payload authorizes with, if any.
fn voucher_of(
    payload: &BatchPayload,
) -> Option<&crate::x402::protocol::schemes::batch_settlement::BatchVoucher> {
    match payload {
        BatchPayload::Voucher { voucher, .. } => Some(voucher),
        BatchPayload::Deposit { voucher, .. } => voucher.as_ref(),
        BatchPayload::Refund(refund) => refund.voucher(),
        BatchPayload::Authorization { .. } => None,
    }
}

/// The `PAYMENT-RESPONSE` for an accepted authorization.
fn accepted_response(
    payer: &str,
    network: &str,
    commitment_id: String,
    transaction: String,
    amount: String,
    charged_amount: u64,
    state: &ChannelState,
) -> BatchSettlementResponse {
    BatchSettlementResponse {
        success: true,
        error_reason: None,
        payer: Some(payer.to_string()),
        transaction,
        network: network.to_string(),
        amount,
        extra: Some(BatchSettlementExtra {
            commitment_id: Some(commitment_id),
            charged_amount: Some(charged_amount.to_string()),
            channel_state: Some(X402BatchSettlement::snapshot(state)),
            voucher: None,
        }),
    }
}

/// The authorization a voucher pays with.
fn authorization_for(
    channel_id: &str,
    voucher: &crate::x402::protocol::schemes::batch_settlement::BatchVoucher,
    max_claimable: u64,
    requirements: &BatchRequirements,
) -> Authorization {
    Authorization {
        id: format!("access:{channel_id}:{max_claimable}"),
        fingerprint: request_fingerprint(&voucher.signature, requirements),
    }
}

/// Digest binding an authorization to the request that reserved it.
///
/// The voucher signature identifies what is being paid for; the requirements
/// pin the price, asset, and sponsor it was signed against, so a payload built
/// for another route cannot resume this one's reservation. The payload variant
/// is deliberately excluded: the scheme requires a retry that switches from
/// `deposit` to `voucher` to resolve to the same authorization (§Phase 5).
fn request_fingerprint(voucher_signature: &str, requirements: &BatchRequirements) -> String {
    use sha2::{Digest, Sha256};
    let max_timeout = requirements.max_timeout_seconds.to_string();
    let withdraw_delay = requirements.extra.withdraw_delay.to_string();
    let mut hasher = Sha256::new();
    for field in [
        voucher_signature,
        requirements.scheme.as_str(),
        requirements.network.as_str(),
        requirements.amount.as_str(),
        requirements.asset.as_str(),
        requirements.pay_to.as_str(),
        max_timeout.as_str(),
        requirements.extra.payment_flow.as_deref().unwrap_or(""),
        requirements.extra.fee_payer.as_str(),
        requirements
            .extra
            .receiver_authorizer
            .as_deref()
            .unwrap_or(""),
        withdraw_delay.as_str(),
        requirements.extra.token_program.as_str(),
        requirements.extra.memo.as_deref().unwrap_or(""),
    ] {
        // Length-prefixed: a `memo` is seller-supplied UTF-8, and an unprefixed
        // concatenation would let it impersonate the fields after it.
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    let digest: [u8; 32] = hasher.finalize().into();
    crate::core::base58::encode_32(&digest)
}

fn decode_signature(signature_b58: &str) -> Result<[u8; 64], Error> {
    crate::core::base58::decode_64(signature_b58)
        .map_err(|e| Error::Other(format!("invalid voucher signature: {e}")))
}

fn encode_json<T: serde::Serialize>(value: &T) -> Result<String, Error> {
    let json = serde_json::to_string(value)
        .map_err(|e| Error::Other(format!("serialization failed: {e}")))?;
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        json.as_bytes(),
    ))
}

/// Scalar channel fields the voucher hot path reads under the store's read guard.
struct VoucherCheckFields {
    sealed: bool,
    close_requested: bool,
    cumulative: u64,
    highest_voucher_signature: Option<String>,
    deposit: u64,
    payer: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x402::protocol::schemes::batch_settlement::{
        BatchDeposit, BatchVoucher, MAX_WITHDRAW_DELAY_SECONDS,
    };
    use crate::x402::protocol::schemes::exact::programs;
    use async_trait::async_trait;
    use ed25519_dalek::{Signer as _, SigningKey};
    use solana_keychain::{SignTransactionResult, SignerError, SolanaSigner};
    use solana_signature::Signature;

    const PAY_TO: &str = "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY";

    struct TestSigner {
        key: SigningKey,
        pubkey: Pubkey,
    }

    impl TestSigner {
        fn new(seed: u8) -> Self {
            let key = SigningKey::from_bytes(&[seed; 32]);
            let pubkey = Pubkey::from(key.verifying_key().to_bytes());
            Self { key, pubkey }
        }
    }

    #[async_trait]
    impl SolanaSigner for TestSigner {
        fn pubkey(&self) -> Pubkey {
            self.pubkey
        }
        async fn sign_message(&self, message: &[u8]) -> Result<Signature, SignerError> {
            Ok(Signature::from(self.key.sign(message).to_bytes()))
        }
        async fn is_available(&self) -> bool {
            true
        }
    }

    #[async_trait]
    impl TransactionSigner for TestSigner {
        async fn sign_transaction(
            &self,
            _tx: &mut solana_transaction::versioned::VersionedTransaction,
        ) -> Result<SignTransactionResult, SignerError> {
            Err(SignerError::Other("unused in these tests".to_string()))
        }
    }

    fn handler(store: Arc<dyn ChannelStore>) -> (X402BatchSettlement, Pubkey) {
        let signer = TestSigner::new(21);
        let fee_payer = signer.pubkey();
        let mut config = BatchConfig::new(PAY_TO, "localnet", Arc::new(signer));
        config.withdraw_delay = 3600;
        config.memo = Some("invoice-1".to_string());
        (
            X402BatchSettlement::with_store(config, store).expect("valid config"),
            fee_payer,
        )
    }

    /// A client keypair, its channel config against `fee_payer`, and the derived
    /// channel PDA.
    fn client(
        fee_payer: &Pubkey,
        requirements: &BatchRequirements,
    ) -> (SigningKey, BatchChannelConfig, Pubkey) {
        let key = SigningKey::from_bytes(&[22u8; 32]);
        let payer = pc::pubkey_string(&Pubkey::from(key.verifying_key().to_bytes()));
        let config = BatchChannelConfig {
            payer: payer.clone(),
            payer_authorizer: payer,
            receiver: requirements.pay_to.clone(),
            receiver_authorizer: requirements.extra.receiver_authorizer.clone(),
            token: requirements.asset.clone(),
            withdraw_delay: requirements.extra.withdraw_delay,
            salt: "42".to_string(),
            open_slot: 341_000_000,
            voucher_signer: None,
        };
        let channel = derive_channel_id(
            &config,
            &pc::pubkey_string(fee_payer),
            &pc::default_program_id(),
        )
        .expect("derivable");
        (key, config, channel)
    }

    fn voucher(key: &SigningKey, channel: &Pubkey, max_claimable: u64) -> BatchVoucher {
        let message =
            pc::voucher_message_bytes(channel, max_claimable, VOUCHER_EXPIRES_AT).unwrap();
        BatchVoucher {
            channel_id: pc::pubkey_string(channel),
            max_claimable_amount: max_claimable.to_string(),
            expires_at: VOUCHER_EXPIRES_AT,
            signature: bs58::encode(key.sign(&message).to_bytes()).into_string(),
        }
    }

    fn header(requirements: &BatchRequirements, payload: BatchPayload) -> String {
        let envelope = BatchPaymentPayload {
            x402_version: X402_VERSION_V2,
            accepted: requirements.clone(),
            payload,
        };
        encode_json(&envelope).unwrap()
    }

    fn seeded(
        channel: &Pubkey,
        config: &BatchChannelConfig,
        deposit: u64,
        cumulative: u64,
    ) -> ChannelState {
        let mut state = unbound(channel, config, deposit, cumulative);
        // Bound to the deployment `handler` builds, as a deposit seeds it.
        state.set_binding(&handler(Arc::new(MemoryChannelStore::new())).0.binding());
        state.set_grace_period(config.withdraw_delay);
        state
    }

    /// [`seeded`] without a deployment binding, as a record that predates
    /// bindings was written.
    fn unbound(
        channel: &Pubkey,
        config: &BatchChannelConfig,
        deposit: u64,
        cumulative: u64,
    ) -> ChannelState {
        let mut state = ChannelState {
            channel_id: pc::pubkey_string(channel),
            authorized_signer: config.payer_authorizer.clone(),
            deposit,
            cumulative,
            sealed: false,
            highest_voucher_signature: None,
            highest_voucher_expires_at: None,
            close_requested_at: None,
            final_cumulative: None,
            open_slot: Some(config.open_slot),
            payer: config.payer.clone(),
            rent_payer: String::new(),
            opening_challenge_id: String::new(),
            authentication: None,
            voucher_signer: "client".to_string(),
            idle_timeout_seconds: None,
            last_activity_at: 0,
            spent_amount: 0,
            settled_on_chain: 0,
            distributed_on_chain: 0,
            processed_uses: vec![],
            processed_topup_signatures: vec![],
            next_delivery_sequence: 0,
            pending_deliveries: vec![],
            committed_deliveries: Default::default(),
            pending_setup: None,
            onchain_checked_at: 0,
            lifecycle: None,
            schema_version: CHANNEL_STATE_SCHEMA_VERSION,
            extra: Default::default(),
        };
        // Fresh enough that the reservation path trusts it instead of
        // reaching for an RPC these tests do not have.
        state.record_onchain_observation(open_observation(), now_unix());
        state
    }

    /// An observation of an open channel with no slot.
    fn open_observation() -> OnchainObservation {
        OnchainObservation {
            slot: None,
            lifecycle: ObservedLifecycle::Open,
        }
    }

    #[test]
    fn ambiguous_deposit_status_distinguishes_landed_failed_and_pending() {
        assert_eq!(
            interpret_deposit_signature_status(Ok(Some(Ok(())))),
            DepositSignatureStatus::Confirmed
        );
        assert_eq!(
            interpret_deposit_signature_status(Ok(Some(Err("program error".to_string())))),
            DepositSignatureStatus::Failed("program error".to_string())
        );
        assert_eq!(
            interpret_deposit_signature_status(Ok(None)),
            DepositSignatureStatus::Pending
        );
        assert_eq!(
            interpret_deposit_signature_status(Err("rpc unavailable".to_string())),
            DepositSignatureStatus::Pending
        );
    }

    #[test]
    fn only_an_unexpired_open_setup_allows_an_absent_channel() {
        let (handler, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = handler.requirements("0.001").unwrap();
        let (_, config, channel) = client(&fee_payer, &requirements);
        let now = now_unix();
        let mut state = seeded(&channel, &config, 0, 0);

        state.pending_setup = Some(PendingSetup {
            payer_signature: "open".to_string(),
            deposit: 5_000,
            opens_channel: true,
            expires_at: i64::try_from(now + 60).unwrap(),
        });
        assert!(has_active_pending_open(&state, now));

        state.pending_setup.as_mut().unwrap().opens_channel = false;
        assert!(!has_active_pending_open(&state, now));

        state.pending_setup.as_mut().unwrap().opens_channel = true;
        state.pending_setup.as_mut().unwrap().expires_at = i64::try_from(now - 1).unwrap();
        assert!(!has_active_pending_open(&state, now));
    }

    /// A deposit that confirmed on a first attempt must not be counted again
    /// when the request is retried.
    ///
    /// The first attempt can broadcast, confirm, and record the escrow and
    /// still fail afterwards — a store error while committing the voucher, say.
    /// If the retry re-added the same amount, the ceiling would exceed anything
    /// the chain will ever hold, the confirmed-state check could never pass,
    /// and the client's escrow would be stranded with its voucher permanently
    /// uncommittable.
    #[test]
    fn a_confirmed_deposit_is_not_counted_twice_on_retry() {
        let (_, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = BatchRequirements {
            scheme: BATCH_SETTLEMENT_SCHEME.to_string(),
            network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp".to_string(),
            amount: "1000".to_string(),
            asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string(),
            pay_to: PAY_TO.to_string(),
            max_timeout_seconds: 300,
            extra: BatchExtra {
                payment_flow: None,
                fee_payer: pc::pubkey_string(&fee_payer),
                receiver_authorizer: None,
                withdraw_delay: 3600,
                token_program: programs::TOKEN_PROGRAM.to_string(),
                memo: None,
                recent_blockhash: None,
                recent_slot: None,
                min_deposit: None,
                channel_state: None,
                voucher_state: None,
                transaction_versions: None,
                voucher_signer: None,
                operator: None,
                max_idle_secs: None,
                max_claim_channels: None,
                max_settle_channels: None,
                stream: None,
            },
        };
        let (_, config, channel) = client(&fee_payer, &requirements);
        let signature = "5xTopUpSignature";

        // Before the top-up is applied, its amount raises the ceiling.
        let state = seeded(&channel, &config, 5_000, 0);
        assert_eq!(
            X402BatchSettlement::deposit_ceiling(Some(&state), 3_000, Some(signature)).unwrap(),
            8_000
        );

        // After it confirms, the stored deposit already includes it, so the
        // ceiling is the confirmed deposit — not the confirmed deposit plus the
        // same top-up a second time.
        let mut applied = seeded(&channel, &config, 8_000, 0);
        applied
            .processed_topup_signatures
            .push(signature.to_string());
        assert_eq!(
            X402BatchSettlement::deposit_ceiling(Some(&applied), 3_000, Some(signature)).unwrap(),
            8_000
        );

        // A different top-up against the same channel still adds.
        assert_eq!(
            X402BatchSettlement::deposit_ceiling(Some(&applied), 3_000, Some("otherSignature"))
                .unwrap(),
            11_000
        );

        // A first deposit has no stored channel: the open is the whole escrow.
        assert_eq!(
            X402BatchSettlement::deposit_ceiling(None, 3_000, Some(signature)).unwrap(),
            3_000
        );
    }

    #[test]
    fn requirements_advertise_the_scheme_wire_contract() {
        let (handler, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = handler.requirements("0.001").expect("requirements build");
        assert_eq!(requirements.scheme, BATCH_SETTLEMENT_SCHEME);
        assert_eq!(requirements.amount, "1000");
        assert_eq!(requirements.pay_to, PAY_TO);
        assert_eq!(requirements.extra.fee_payer, pc::pubkey_string(&fee_payer));
        assert_eq!(requirements.extra.withdraw_delay, 3600);
        assert_eq!(requirements.extra.token_program, programs::TOKEN_PROGRAM);
        assert_eq!(requirements.extra.memo.as_deref(), Some("invoice-1"));
        // The flow is the protocol default, so it stays off the wire, and the
        // program id is never negotiated through `extra`.
        let json = serde_json::to_value(&requirements).unwrap();
        assert!(json["extra"].get("paymentFlow").is_none());
        assert!(json["extra"].get("channelProgram").is_none());
    }

    /// The advertised version-1 claim capacity packs into one transaction:
    /// 18 Ed25519+settle pairs fit 4096 bytes, where version 0 needs five.
    #[test]
    fn eighteen_claims_pack_into_one_version_1_transaction() {
        let program_id = Pubkey::from_str(pc::PAYMENT_CHANNELS_PROGRAM_ID).unwrap();
        let groups: Vec<ChannelInstructionGroup> = (0..V1_MAX_CLAIM_CHANNELS)
            .map(|_| ChannelInstructionGroup {
                channel_id: Pubkey::new_unique().to_string(),
                instructions: pc::build_settle_instructions(
                    &Pubkey::new_unique(),
                    &Pubkey::new_unique(),
                    &[7u8; 64],
                    123_456_789,
                    0,
                    &program_id,
                )
                .unwrap(),
            })
            .collect();
        let fee_payer = Pubkey::new_unique();
        let v1 = pack(
            TxVersion::V1,
            groups.clone(),
            &fee_payer,
            None,
            V1_MAX_CLAIM_CHANNELS,
        );
        assert_eq!(v1.len(), 1);
        let v0 = pack(
            TxVersion::V0,
            groups,
            &fee_payer,
            None,
            MAX_CLAIMS_PER_BATCH,
        );
        assert_eq!(
            v0.len(),
            V1_MAX_CLAIM_CHANNELS.div_ceil(MAX_CLAIMS_PER_BATCH)
        );
    }

    #[test]
    fn requirements_advertise_the_redemption_capacity_of_version_1() {
        let (mut handler, _) = handler(Arc::new(MemoryChannelStore::new()));
        let v0 = handler.requirements("0.001").unwrap();
        assert_eq!(handler.redemption_capacity(), (4, 4));
        assert_eq!(v0.extra.max_claim_channels, None);
        assert_eq!(v0.extra.max_settle_channels, None);

        handler.accepted_versions = vec![TxVersion::V0, TxVersion::V1];
        let v1 = handler.requirements("0.001").unwrap();
        assert_eq!(handler.redemption_capacity(), (18, 13));
        let json = serde_json::to_value(&v1).unwrap();
        assert_eq!(json["extra"]["maxClaimChannels"], 18);
        assert_eq!(json["extra"]["maxSettleChannels"], 13);
        assert_eq!(
            json["extra"]["transactionVersions"],
            serde_json::json!([0, 1])
        );
    }

    #[tokio::test]
    async fn withdraw_delay_outside_the_conformance_range_is_refused_at_verify() {
        let (mut handler, _) = handler(Arc::new(MemoryChannelStore::new()));
        handler.config.withdraw_delay = MAX_WITHDRAW_DELAY_SECONDS + 1;
        let requirements = handler.requirements("0.001").unwrap();
        // The challenge is still constructible, but a payment against it fails
        // closed rather than opening a channel the client cannot escape.
        let (key, config, channel) = client(&handler.fee_payer, &requirements);
        let payload = BatchPayload::Voucher {
            channel_config: config,
            voucher: voucher(&key, &channel, 1000),
        };
        let header = header(&requirements, payload);
        let err = handler.verify_payment(&header, "0.001").await.unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_WITHDRAW_DELAY_OUT_OF_RANGE
        );
    }

    #[tokio::test]
    async fn a_voucher_for_an_unknown_channel_is_refused() {
        let (handler, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let payload = BatchPayload::Voucher {
            channel_config: config,
            voucher: voucher(&key, &channel, 1000),
        };
        let err = handler
            .verify_payment(&header(&requirements, payload), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_CHANNEL_STATE
        );
    }

    #[tokio::test]
    async fn fixed_pricing_binds_the_next_voucher_and_the_deposit_ceiling() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        store
            .put_channel(
                &pc::pubkey_string(&channel),
                seeded(&channel, &config, 5_000, 2_000),
            )
            .await
            .unwrap();

        let payload = |max: u64| BatchPayload::Voucher {
            channel_config: config.clone(),
            voucher: voucher(&key, &channel, max),
        };

        // Exactly one price above the watermark is the only fresh voucher the
        // server accepts.
        let outcome = handler
            .verify_payment(&header(&requirements, payload(3_000)), "0.001")
            .await
            .expect("a correctly-stepped voucher verifies");
        assert!(outcome.serve);
        assert!(!outcome.replay);
        assert_eq!(outcome.charged_amount, 1_000);
        drop(outcome);

        // A larger step would let the client buy one request and authorize two.
        let err = handler
            .verify_payment(&header(&requirements, payload(4_000)), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH
        );

        // A stale voucher must not replay a past request into a fresh serve.
        let err = handler
            .verify_payment(&header(&requirements, payload(2_000)), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH
        );

        // And nothing may authorize beyond what is actually escrowed.
        let reseeded = seeded(&channel, &config, 3_500, 3_000);
        store
            .update_channel(
                &pc::pubkey_string(&channel),
                Box::new(move |_| Ok(reseeded)),
            )
            .await
            .unwrap();
        let err = handler
            .verify_payment(&header(&requirements, payload(4_000)), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_CUMULATIVE_EXCEEDS_DEPOSIT
        );
    }

    #[tokio::test]
    async fn an_exact_repeat_is_a_replay_rather_than_a_second_serve() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let repeated = voucher(&key, &channel, 3_000);
        let mut state = seeded(&channel, &config, 5_000, 3_000);
        state.highest_voucher_signature = Some(repeated.signature.clone());
        state.highest_voucher_expires_at = Some(VOUCHER_EXPIRES_AT);
        store
            .put_channel(&pc::pubkey_string(&channel), state)
            .await
            .unwrap();

        let payload = BatchPayload::Voucher {
            channel_config: config,
            voucher: repeated,
        };
        let outcome = handler
            .verify_payment(&header(&requirements, payload), "0.001")
            .await
            .expect("an exact repeat verifies");
        // The request was already paid for: it must not be charged or served
        // again.
        assert!(outcome.replay);
        assert!(!outcome.serve);
        assert_eq!(outcome.charged_amount, 0);
    }

    /// A channel seeded with `deposit`, and a closure that builds the paid
    /// request for one step above the current watermark.
    async fn paid_channel(
        store: &Arc<MemoryChannelStore>,
        handler: &X402BatchSettlement,
        fee_payer: &Pubkey,
        cumulative: u64,
    ) -> (BatchRequirements, String) {
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(fee_payer, &requirements);
        store
            .put_channel(
                &pc::pubkey_string(&channel),
                seeded(&channel, &config, 5_000, cumulative),
            )
            .await
            .unwrap();
        let payload = BatchPayload::Voucher {
            channel_config: config,
            voucher: voucher(&key, &channel, cumulative + 1_000),
        };
        let request = header(&requirements, payload);
        (requirements, request)
    }

    /// A handler failure charges nothing and leaves the same voucher usable.
    #[tokio::test]
    async fn a_failed_handler_releases_its_authorization_for_retry() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;

        let BatchAccess::Serve(outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect("a correctly-stepped voucher reserves")
        else {
            panic!("a fresh authorization must be served");
        };
        let channel_id = outcome.channel_id.clone();
        handler
            .release_authorization(outcome)
            .await
            .expect("a failed handler releases");

        let state = store.get_channel(&channel_id).await.unwrap().unwrap();
        assert_eq!(state.cumulative, 2_000, "a released request is not charged");
        assert!(state.pending_deliveries.is_empty());

        // The same voucher is reservable again, which is the retry the client
        // is entitled to after a 500.
        assert!(matches!(
            handler
                .verify_and_reserve_payment(&request, "0.001")
                .await
                .expect("the same voucher verifies again"),
            BatchAccess::Serve(_)
        ));
    }

    /// A served request is charged exactly once, and a retry after a lost
    /// response gets the original result instead of a second execution.
    #[tokio::test]
    async fn a_served_handler_is_charged_once_and_then_replays() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;

        let BatchAccess::Serve(outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .unwrap()
        else {
            panic!("a fresh authorization must be served");
        };
        let channel_id = outcome.channel_id.clone();
        handler.mark_handler_succeeded(&outcome).await.unwrap();
        let settled = handler.finish_commit(&outcome).await.expect("commits");
        // The outcome holds the channel's in-flight slot until it drops.
        drop(outcome);
        let charged = |response: &BatchSettlementResponse| {
            response
                .extra
                .as_ref()
                .and_then(|extra| extra.charged_amount.clone())
        };
        assert_eq!(charged(&settled).as_deref(), Some("1000"));

        let state = store.get_channel(&channel_id).await.unwrap().unwrap();
        assert_eq!(state.cumulative, 3_000);

        // The retry is answered from the stored response, not by serving again.
        let BatchAccess::Replay(replayed, _cached) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect("the same voucher verifies")
        else {
            panic!("a committed authorization must replay");
        };
        assert_eq!(charged(&replayed), charged(&settled));
        assert_eq!(
            store
                .get_channel(&channel_id)
                .await
                .unwrap()
                .unwrap()
                .cumulative,
            3_000,
            "a replay must not charge again"
        );
    }

    /// A replay returns the settlement only, never a stored resource body:
    /// the voucher that reaches it is public once a claim publishes it or a
    /// corrective 402 returns it, so it cannot gate a payer's response.
    #[tokio::test]
    async fn a_replay_never_returns_a_stored_response_body() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;

        let BatchAccess::Serve(outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .unwrap()
        else {
            panic!("a fresh authorization must be served");
        };
        handler.mark_handler_succeeded(&outcome).await.unwrap();
        let settled = handler.finish_commit(&outcome).await.expect("commits");
        // A body stored against the authorization, as an earlier release
        // cached it.
        let id = handler.authorization_of(&outcome).unwrap().id;
        store
            .mutate_channel(
                &outcome.channel_id,
                None,
                Box::new(move |state| {
                    state.attach_cached_response(
                        &id,
                        crate::core::store::CachedUpstreamResponse {
                            status: 200,
                            content_type: Some("application/json".to_string()),
                            headers: vec![],
                            body: br#"{"secret":42}"#.to_vec(),
                        },
                    );
                    Ok(())
                }),
            )
            .await
            .unwrap();
        drop(outcome);

        let BatchAccess::Replay(replayed, replayed_body) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect("the same voucher verifies")
        else {
            panic!("a committed authorization must replay");
        };
        assert_eq!(replayed_body, None);
        // Positive control: the settlement result itself still replays.
        assert_eq!(
            replayed.extra.and_then(|extra| extra.charged_amount),
            settled.extra.and_then(|extra| extra.charged_amount)
        );
    }

    /// A repeat of a committed voucher presented to a higher-priced route,
    /// with `accepted.amount` rewritten to match it, is refused rather than
    /// replayed: the original settlement belongs to the route that was paid
    /// for.
    #[tokio::test]
    async fn a_replay_is_bound_to_the_route_that_committed_it() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let low = handler.requirements("0.001").unwrap();
        let high = handler.requirements("0.002").unwrap();
        let (key, config, channel) = client(&fee_payer, &low);
        store
            .put_channel(
                &pc::pubkey_string(&channel),
                seeded(&channel, &config, 5_000, 0),
            )
            .await
            .unwrap();
        let repeated = voucher(&key, &channel, 1_000);
        let payload = || BatchPayload::Voucher {
            channel_config: config.clone(),
            voucher: repeated.clone(),
        };
        let low_request = header(&low, payload());

        let BatchAccess::Serve(first) = handler
            .verify_and_reserve_payment(&low_request, "0.001")
            .await
            .unwrap()
        else {
            panic!("the low-priced request is served");
        };
        handler.mark_handler_succeeded(&first).await.unwrap();
        handler.finish_commit(&first).await.unwrap();
        drop(first);

        let err = handler
            .verify_and_reserve_payment(&header(&high, payload()), "0.002")
            .await
            .expect_err("a cross-price replay must be refused");
        assert!(
            err.to_string()
                .contains(codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH),
            "{err}"
        );
        let state = store
            .get_channel(&pc::pubkey_string(&channel))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.cumulative, 1_000);

        // The route that committed it still replays its own result.
        assert!(matches!(
            handler
                .verify_and_reserve_payment(&low_request, "0.001")
                .await
                .unwrap(),
            BatchAccess::Replay(_, None)
        ));
    }

    /// A served request is still charged when the success marker could not be
    /// written. The marker makes "the handler ran" survive a crash; committing
    /// needs the reservation, not the marker, so losing it must not turn a
    /// served request into a free one.
    #[tokio::test]
    async fn a_served_request_is_charged_even_without_its_marker() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;

        let BatchAccess::Serve(outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .unwrap()
        else {
            panic!("a fresh authorization must be served");
        };
        let channel_id = outcome.channel_id.clone();
        // The marker write failed, so the reservation is still unmarked.
        let settled = handler
            .finish_commit(&outcome)
            .await
            .expect("an unmarked reservation still commits");
        drop(outcome);
        assert!(settled.success);
        assert_eq!(
            store
                .get_channel(&channel_id)
                .await
                .unwrap()
                .unwrap()
                .cumulative,
            3_000,
            "the served request is charged exactly once"
        );

        // And the retry is answered as a replay, not refused: an unmarked
        // reservation that was charged anyway leaves nothing stranded.
        assert!(matches!(
            handler
                .verify_and_reserve_payment(&request, "0.001")
                .await
                .expect("the same voucher verifies"),
            BatchAccess::Replay(_, _)
        ));
    }

    /// The crash boundary. Once the handler has succeeded, a retry may only
    /// finish the charge — it must never run the handler a second time.
    #[tokio::test]
    async fn a_crash_after_serving_can_only_finish_the_charge() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;

        let BatchAccess::Serve(outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .unwrap()
        else {
            panic!("a fresh authorization must be served");
        };
        let channel_id = outcome.channel_id.clone();
        handler.mark_handler_succeeded(&outcome).await.unwrap();
        // The commit never ran: drop the outcome as a crashed process would.
        drop(outcome);

        let BatchAccess::Resume(outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect("the same voucher verifies")
        else {
            panic!("a served authorization must resume, not serve");
        };
        let settled = handler.finish_commit(&outcome).await.expect("commits");
        assert!(settled.success);
        assert_eq!(
            store
                .get_channel(&channel_id)
                .await
                .unwrap()
                .unwrap()
                .cumulative,
            3_000,
            "the resumed commit charges exactly one request"
        );
    }

    /// The reservation is store-backed, so a second replica presenting the same
    /// authorization is turned away instead of serving it in parallel — the
    /// process-local guard is only a fast path.
    #[tokio::test]
    async fn a_live_reservation_turns_away_a_second_replica() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;

        let BatchAccess::Serve(outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .unwrap()
        else {
            panic!("a fresh authorization must be served");
        };
        // Release the in-process guard while leaving the durable reservation
        // live: the shape another replica sees.
        drop(outcome);

        assert!(matches!(
            handler
                .verify_and_reserve_payment(&request, "0.001")
                .await
                .expect("verification itself succeeds"),
            BatchAccess::InProgress
        ));
    }

    /// Every immutable field of a recovered channel is bound to the payload
    /// that claims it. A channel this server did not sponsor, or one carrying
    /// a distribution that pays someone else, must not become a usable record.
    #[test]
    fn recovering_a_channel_binds_it_to_the_payload_that_claims_it() {
        use crate::core::payment_channels::generated::types::SettlementWatermarks;

        let (handler, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = handler.requirements("0.001").unwrap();
        let (_, config, _) = client(&fee_payer, &requirements);
        let receiver = pc::parse_pubkey(&requirements.pay_to).unwrap();
        let onchain = |mutate: &dyn Fn(&mut Channel)| {
            let mut channel = Channel {
                discriminator: CHANNEL_ACCOUNT_DISCRIMINATOR,
                version: 1,
                bump: 0,
                status: CHANNEL_STATUS_OPEN,
                salt: config.salt.parse().unwrap(),
                deposit: 5_000,
                settlement: SettlementWatermarks {
                    settled: 2_000,
                    payout_watermark: 0,
                },
                closure_started_at: 0,
                payer_withdrawn_at: 0,
                grace_period: config.withdraw_delay,
                distribution_hash: pc::distribution_hash(&pc::sole_recipient(&receiver)),
                payer: pc::to_address(&pc::parse_pubkey(&config.payer).unwrap()),
                payee: pc::to_address(&fee_payer),
                authorized_signer: pc::to_address(
                    &pc::parse_pubkey(&config.payer_authorizer).unwrap(),
                ),
                mint: pc::to_address(&pc::parse_pubkey(&config.token).unwrap()),
                rent_payer: pc::to_address(&fee_payer),
                open_slot: config.open_slot,
            };
            mutate(&mut channel);
            channel
        };
        let check = |channel: &Channel, min_deposit: u64| {
            handler.check_channel_bindings(channel, &config, &requirements.pay_to, min_deposit)
        };

        check(&onchain(&|_| {}), 0).expect("a matching channel recovers");

        // A channel whose rent this server never fronted is not its channel to
        // charge against, and neither is one it is not the payee of.
        let stranger = pc::to_address(&Pubkey::from([9u8; 32]));
        type Mutation<'a> = (&'a str, &'a dyn Fn(&mut Channel));
        let cases: [Mutation; 9] = [
            ("payee", &|c: &mut Channel| c.payee = stranger),
            ("rent_payer", &|c: &mut Channel| c.rent_payer = stranger),
            ("payer", &|c: &mut Channel| c.payer = stranger),
            ("authorized_signer", &|c: &mut Channel| {
                c.authorized_signer = stranger
            }),
            ("mint", &|c: &mut Channel| c.mint = stranger),
            ("grace_period", &|c: &mut Channel| c.grace_period += 1),
            ("open_slot", &|c: &mut Channel| c.open_slot += 1),
            // The payout destination is only committed as a hash, so a channel
            // that would pay someone else must be caught by rebuilding it.
            ("distribution", &|c: &mut Channel| {
                c.distribution_hash = [7u8; 32]
            }),
            ("status", &|c: &mut Channel| {
                c.status = CHANNEL_STATUS_CLOSING
            }),
        ];
        for (what, mutate) in cases {
            let err = check(&onchain(mutate), 0)
                .err()
                .unwrap_or_else(|| panic!("{what} must not bind"));
            assert_eq!(
                crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
                codes::INVALID_CHANNEL_STATE,
                "{what}"
            );
        }

        // `salt` is deliberately absent: it is a PDA seed, so an account at the
        // address the caller derived can only have been opened with it.

        // And the escrow must cover what the caller needs it to.
        check(&onchain(&|_| {}), 5_000).expect("a deposit that exactly covers passes");
        check(&onchain(&|_| {}), 5_001).expect_err("an escrow short of the need is refused");
    }

    /// A released opening deposit leaves its record in place instead of
    /// deleting it in a second, unconditional step: by then another replica
    /// may have reserved and committed the same channel, and the delete would
    /// erase that commitment and reopen its voucher.
    /// A top-up refused at reserve (priced from a watermark that has since
    /// moved) must not leave its setup transaction pending: it was never
    /// broadcast, and a later fresh top-up has to go through.
    #[tokio::test]
    async fn a_refused_top_up_does_not_block_a_later_one() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        store
            .put_channel(&channel_b58, seeded(&channel, &config, 5_000, 500))
            .await
            .unwrap();
        let top_up = |cumulative: u64, deposit_signature: &str| {
            let voucher = voucher(&key, &channel, cumulative);
            BatchOutcome {
                serve: true,
                replay: false,
                channel_id: channel_b58.clone(),
                payer: config.payer.clone(),
                charged_amount: 1_000,
                payload: BatchPayload::Voucher {
                    channel_config: config.clone(),
                    voucher: voucher.clone(),
                },
                requirements: requirements.clone(),
                max_claimable: cumulative,
                deposit_signature: Some(deposit_signature.to_string()),
                opens_channel: false,
                authorization: Some(authorization_for(
                    &channel_b58,
                    &voucher,
                    cumulative,
                    &requirements,
                )),
                reservation: None,
                confirmed_deposit: None,
                _guard: handler.in_flight.acquire(&channel_b58).unwrap(),
            }
        };

        // Verified against the watermark before it moved to 500.
        let stale = top_up(1_000, "topup-stale");
        let authorization = stale.authorization.clone().unwrap();
        let refused = handler.reserve(&stale, &authorization).await.unwrap();
        assert_eq!(refused, BatchReservation::Stale);
        drop(stale);
        let state = store.get_channel(&channel_b58).await.unwrap().unwrap();
        assert!(
            state.pending_setup.is_none(),
            "the refused setup is not kept"
        );

        let fresh = top_up(1_500, "topup-fresh");
        let authorization = fresh.authorization.clone().unwrap();
        assert!(matches!(
            handler.reserve(&fresh, &authorization).await.unwrap(),
            BatchReservation::Reserved(_)
        ));
        let state = store.get_channel(&channel_b58).await.unwrap().unwrap();
        assert_eq!(
            state.pending_setup.map(|setup| setup.payer_signature),
            Some("topup-fresh".to_string())
        );
    }

    /// A handler whose chain confirms every deposit and holds the opened
    /// channel, with a reserved opening deposit.
    async fn reserved_open() -> (X402BatchSettlement, Arc<MemoryChannelStore>, BatchOutcome) {
        let store = Arc::new(MemoryChannelStore::new());
        let key = SigningKey::from_bytes(&[21; 32]);
        let mut keypair = [0u8; 64];
        keypair[..32].copy_from_slice(key.as_bytes());
        keypair[32..].copy_from_slice(key.verifying_key().as_bytes());
        let signer = solana_keychain::MemorySigner::from_bytes(&keypair).unwrap();
        let fee_payer = signer.pubkey();
        let mut config = BatchConfig::new(PAY_TO, "localnet", Arc::new(signer));
        config.withdraw_delay = 3600;
        let handler = X402BatchSettlement::with_store(config, store.clone()).unwrap();
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let landed = onchain_channel(&config, &fee_payer, 5_000);
        let handler = handler.with_rpc_client(chain_with(Some(&landed)));
        let channel_b58 = pc::pubkey_string(&channel);
        let first_voucher = voucher(&key, &channel, 1_000);
        let authorization = authorization_for(&channel_b58, &first_voucher, 1_000, &requirements);
        let tx = VersionedTransaction {
            signatures: vec![solana_signature::Signature::default()],
            message: solana_message::VersionedMessage::V0(
                solana_message::v0::Message::try_compile(
                    &fee_payer,
                    &[],
                    &[],
                    solana_hash::Hash::new_unique(),
                )
                .unwrap(),
            ),
        };
        let mut outcome = BatchOutcome {
            serve: true,
            replay: false,
            channel_id: channel_b58.clone(),
            payer: config.payer.clone(),
            charged_amount: 1_000,
            payload: BatchPayload::Deposit {
                channel_config: config,
                voucher: Some(first_voucher),
                deposit: crate::x402::protocol::schemes::batch_settlement::BatchDeposit {
                    amount: "5000".to_string(),
                    transaction: crate::core::tx::encode(&tx).unwrap(),
                },
                authorization: None,
            },
            requirements,
            max_claimable: 1_000,
            deposit_signature: Some("opener".to_string()),
            opens_channel: true,
            authorization: Some(authorization.clone()),
            reservation: None,
            confirmed_deposit: None,
            _guard: handler.in_flight.acquire(&channel_b58).unwrap(),
        };
        let reserved = handler.reserve(&outcome, &authorization).await.unwrap();
        let BatchReservation::Reserved(token) = reserved else {
            panic!("the opening voucher reserves, got {reserved:?}");
        };
        outcome.reservation = Some(token);
        (handler, store, outcome)
    }

    /// The RPC client defaults to `finalized`, which Surfpool reaches 31 slots
    /// later.
    #[test]
    fn a_failed_read_is_tried_once_more_and_no_further() {
        let reads = std::cell::Cell::new(0);
        let read = |failures: u32| {
            reads.set(0);
            read_with_retry("test", || {
                reads.set(reads.get() + 1);
                if reads.get() > failures {
                    Ok("answer")
                } else {
                    Err("unavailable")
                }
            })
        };
        assert_eq!((read(0), reads.get()), (Ok("answer"), 1));
        assert_eq!((read(1), reads.get()), (Ok("answer"), 2));
        assert_eq!((read(9), reads.get()), (Err("unavailable"), READ_ATTEMPTS));
    }

    #[test]
    fn deposits_are_awaited_at_confirmed() {
        let (handler, _) = handler(Arc::new(MemoryChannelStore::new()));
        assert_eq!(
            handler.rpc.commitment(),
            solana_commitment_config::CommitmentConfig::confirmed()
        );
    }

    #[test]
    fn a_cached_blockhash_makes_a_challenge_without_an_rpc_call() {
        let offline = || {
            let (handler, _) = handler(Arc::new(MemoryChannelStore::new()));
            handler.with_rpc_client(RpcClient::new_mock("fails".to_string()))
        };
        let cache = crate::core::blockhash::BlockhashCache::new();
        // An empty cache is no answer: the challenge still asks the chain.
        assert!(offline()
            .with_blockhash_cache(cache.clone())
            .challenge("0.001", None)
            .is_err());
        cache.set("11111111111111111111111111111111".into(), 1_000, 42);
        let challenge = offline()
            .with_blockhash_cache(cache)
            .challenge("0.001", None)
            .unwrap();
        let extra = &challenge.accepts[0].extra;
        assert_eq!(
            extra.recent_blockhash.as_deref(),
            Some("11111111111111111111111111111111")
        );
        assert_eq!(extra.recent_slot, Some(42));
    }

    #[test]
    fn settlement_accounts_are_each_checked_in_one_read() {
        use base64::Engine as _;
        let (unread, _) = handler(Arc::new(MemoryChannelStore::new()));
        let (mint, token_program) = (unread.mint().unwrap(), unread.token_program().unwrap());
        let (receiver, payer) = (Pubkey::new_unique(), Pubkey::new_unique());
        let account = |data: &[u8], owner: &Pubkey| {
            serde_json::json!({
                "lamports": 1_000_000,
                "data": [base64::engine::general_purpose::STANDARD.encode(data), "base64"],
                "owner": pc::pubkey_string(owner),
                "executable": false,
                "rentEpoch": 0,
                "space": data.len(),
            })
        };
        let token_account = |owner: &Pubkey| {
            let mut data = vec![0u8; 165];
            data[..32].copy_from_slice(mint.as_ref());
            data[32..64].copy_from_slice(owner.as_ref());
            data[108] = 1;
            account(&data, &token_program)
        };
        let healthy = vec![
            account(&[0; 82], &token_program),
            token_account(&unread.fee_payer),
            token_account(&unread.treasury_owner()),
            token_account(&receiver),
            token_account(&payer),
        ];
        let check = |accounts: Vec<serde_json::Value>| {
            let (handler, _) = handler(Arc::new(MemoryChannelStore::new()));
            let mut mocks = std::collections::HashMap::new();
            // The only answer available: a second read would not find it.
            mocks.insert(
                solana_rpc_client_api::request::RpcRequest::GetMultipleAccounts,
                serde_json::json!({ "context": { "slot": 1 }, "value": accounts }),
            );
            handler
                .with_rpc_client(RpcClient::new_mock_with_mocks("fails".to_string(), mocks))
                .check_settlement_accounts(&mint, &token_program, &receiver, &payer)
                .map_err(|e| e.to_string())
        };
        check(healthy.clone()).unwrap();

        let stranger = token_account(&Pubkey::new_unique());
        for (index, role) in [(1, "payee"), (2, "treasury"), (3, "receiver"), (4, "payer")] {
            for bad in [serde_json::Value::Null, stranger.clone()] {
                let mut accounts = healthy.clone();
                accounts[index] = bad;
                let error = check(accounts).unwrap_err();
                assert!(
                    error.contains(codes::INVALID_SETTLEMENT_SIMULATION),
                    "{error}"
                );
                assert!(error.contains(&format!("{role} settlement ATA")), "{error}");
            }
        }
        let mut wrong_program = healthy.clone();
        wrong_program[0] = account(&[0; 82], &Pubkey::new_unique());
        let error = check(wrong_program).unwrap_err();
        assert!(error.contains(codes::INVALID_TOKEN_PROGRAM), "{error}");
        let mut no_mint = healthy.clone();
        no_mint[0] = serde_json::Value::Null;
        assert!(check(no_mint).is_err());
        assert!(check(healthy[..4].to_vec()).is_err(), "a short answer");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_confirmed_deposit_is_recorded_uncharged_and_committed_off_chain() {
        let (handler, store, mut outcome) = reserved_open().await;
        let channel = outcome.channel_id.clone();

        handler.confirm_deposit(&mut outcome).await.unwrap();
        let state = store.get_channel(&channel).await.unwrap().unwrap();
        assert_eq!((state.deposit, state.cumulative), (5_000, 0));
        assert!(state.pending_setup.is_none());

        // An empty chain: a second confirmation or a commit that went back to
        // it for the channel would fail here.
        let handler = handler.with_rpc_client(chain_with(None));
        handler.confirm_deposit(&mut outcome).await.unwrap();
        let response = handler.finish_commit(&outcome).await.unwrap();
        assert!(response.success);
        assert!(!response.transaction.is_empty(), "the deposit's signature");
        assert_eq!(response.amount, "5000");
        let state = store.get_channel(&channel).await.unwrap().unwrap();
        assert_eq!((state.deposit, state.cumulative), (5_000, 1_000));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_commit_without_a_prior_confirmation_still_broadcasts_the_deposit() {
        let (handler, store, outcome) = reserved_open().await;
        let response = handler.finish_commit(&outcome).await.unwrap();
        assert_eq!(response.amount, "5000");
        let state = store.get_channel(&outcome.channel_id).await.unwrap();
        let state = state.unwrap();
        assert_eq!((state.deposit, state.cumulative), (5_000, 1_000));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn releasing_a_confirmed_open_keeps_its_escrow_on_record() {
        let (handler, store, mut outcome) = reserved_open().await;
        let channel = outcome.channel_id.clone();
        handler.confirm_deposit(&mut outcome).await.unwrap();
        handler.release_authorization(outcome).await.unwrap();
        let state = store.get_channel(&channel).await.unwrap().unwrap();
        assert_eq!((state.deposit, state.cumulative), (5_000, 0));
        assert!(state.pending_deliveries.is_empty());
        assert!(!is_empty_tombstone(&state));
    }

    #[tokio::test]
    async fn a_released_opener_never_deletes_the_channel_record() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        let first_voucher = voucher(&key, &channel, 1_000);
        let authorization = authorization_for(&channel_b58, &first_voucher, 1_000, &requirements);

        // Replica A reserved an opening deposit: the record holds only that.
        let mut opening = handler.seed_state(&channel_b58, &config);
        opening.pending_setup = Some(PendingSetup {
            payer_signature: "opener-a".to_string(),
            deposit: 5_000,
            opens_channel: true,
            expires_at: now_unix() as i64 + 300,
        });
        let BatchReservation::Reserved(token_a) =
            opening.reserve_authorization(&AuthorizationRequest {
                authorization_id: authorization.id.clone(),
                request_fingerprint: authorization.fingerprint.clone(),
                amount: 1_000,
                cumulative: 1_000,
                lease: std::time::Duration::from_secs(300),
                now: now_unix() as i64,
            })
        else {
            panic!("replica A reserves the opening voucher");
        };
        store.put_channel(&channel_b58, opening).await.unwrap();
        let outcome_a = BatchOutcome {
            serve: true,
            replay: false,
            channel_id: channel_b58.clone(),
            payer: config.payer.clone(),
            charged_amount: 1_000,
            payload: BatchPayload::Voucher {
                channel_config: config.clone(),
                voucher: first_voucher.clone(),
            },
            requirements: requirements.clone(),
            max_claimable: 1_000,
            deposit_signature: Some("opener-a".to_string()),
            opens_channel: true,
            authorization: Some(authorization),
            reservation: Some(token_a),
            confirmed_deposit: None,
            _guard: handler.in_flight.acquire(&channel_b58).unwrap(),
        };

        handler.release_authorization(outcome_a).await.unwrap();
        let tombstone = store
            .get_channel(&channel_b58)
            .await
            .unwrap()
            .expect("the record survives the release");
        assert!(tombstone.pending_setup.is_none());
        assert!(tombstone.pending_deliveries.is_empty());
        assert!(is_empty_tombstone(&tombstone));

        // Replica B's later commitment on the same record is what the delete
        // used to race with; it stays put.
        store
            .update_channel(
                &channel_b58,
                Box::new(|current| {
                    let mut state = current.unwrap();
                    state.deposit = 5_000;
                    state.cumulative = 1_000;
                    Ok(state)
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .get_channel(&channel_b58)
                .await
                .unwrap()
                .unwrap()
                .cumulative,
            1_000
        );
    }

    /// An empty tombstone is not reconciled against the chain: a retried
    /// opening deposit must reach its reservation, not an absent-channel error.
    #[tokio::test]
    async fn an_empty_tombstone_needs_no_reconciliation() {
        let store = Arc::new(MemoryChannelStore::new());
        let signer = TestSigner::new(21);
        let mut config = BatchConfig::new(PAY_TO, "localnet", Arc::new(signer));
        config.withdraw_delay = 3600;
        config.rpc_url = Some("http://127.0.0.1:1".to_string());
        let handler = X402BatchSettlement::with_store(config, store.clone()).unwrap();
        let requirements = handler.requirements("0.001").unwrap();
        let (_, client_config, channel) = client(
            &pc::parse_pubkey(&handler.fee_payer()).unwrap(),
            &requirements,
        );
        let channel_b58 = pc::pubkey_string(&channel);
        store
            .put_channel(
                &channel_b58,
                handler.seed_state(&channel_b58, &client_config),
            )
            .await
            .unwrap();
        handler
            .reconcile_channel(&channel_b58)
            .await
            .expect("no RPC is needed for a record that holds nothing");
    }

    /// A channel sealed by someone else between a finalizer's read and its
    /// `[seal, distribute]` is not stranded: the next pass sends only the
    /// payout, and a distributed one only finishes its record.
    #[test]
    fn a_sealed_channel_is_distributed_rather_than_skipped() {
        let distribute = pc::build_distribute_instruction(
            &Pubkey::new_unique(),
            &Pubkey::new_unique(),
            &Pubkey::new_unique(),
            &Pubkey::new_unique(),
            &Pubkey::new_unique(),
            &Pubkey::new_unique(),
            &pc::sole_recipient(&Pubkey::new_unique()),
            &Pubkey::new_unique(),
            &pc::default_program_id(),
        );
        match terminal_step(CHANNEL_STATUS_SEALED, distribute.clone()) {
            TerminalStep::Submit(instructions) => {
                assert_eq!(instructions, vec![distribute.clone()])
            }
            other => panic!("a sealed channel must be distributed, got {other:?}"),
        }
        assert!(matches!(
            terminal_step(CHANNEL_STATUS_CLOSING, distribute.clone()),
            TerminalStep::PlanClose(_)
        ));
        assert!(matches!(
            terminal_step(CHANNEL_STATUS_DISTRIBUTED, distribute.clone()),
            TerminalStep::RecordDistributed
        ));
        assert!(matches!(
            terminal_step(CHANNEL_STATUS_OPEN, distribute),
            TerminalStep::Skip
        ));
    }

    /// Concurrent vouchers for different cumulative steps from the same
    /// watermark cannot both be served: the second waits, and once the first
    /// commits it no longer steps from the watermark.
    #[tokio::test]
    async fn concurrent_cumulative_vouchers_are_served_one_at_a_time() {
        let store = Arc::new(MemoryChannelStore::new());
        let (low_handler, fee_payer) = handler(store.clone());
        let (high_handler, _) = handler(store.clone());
        let low_requirements = low_handler.requirements("0.0005").unwrap();
        let high_requirements = high_handler.requirements("0.002").unwrap();
        let (key, config, channel) = client(&fee_payer, &low_requirements);
        store
            .put_channel(
                &pc::pubkey_string(&channel),
                seeded(&channel, &config, 5_000, 0),
            )
            .await
            .unwrap();
        let low_header = header(
            &low_requirements,
            BatchPayload::Voucher {
                channel_config: config.clone(),
                voucher: voucher(&key, &channel, 500),
            },
        );
        let high_header = header(
            &high_requirements,
            BatchPayload::Voucher {
                channel_config: config,
                voucher: voucher(&key, &channel, 2_000),
            },
        );

        let BatchAccess::Serve(low) = low_handler
            .verify_and_reserve_payment(&low_header, "0.0005")
            .await
            .unwrap()
        else {
            panic!("the first voucher is served");
        };
        assert!(matches!(
            high_handler
                .verify_and_reserve_payment(&high_header, "0.002")
                .await
                .unwrap(),
            BatchAccess::InProgress
        ));
        low_handler.mark_handler_succeeded(&low).await.unwrap();
        low_handler.finish_commit(&low).await.unwrap();
        drop(low);

        let err = high_handler
            .verify_and_reserve_payment(&high_header, "0.002")
            .await
            .expect_err("the high voucher no longer steps from the watermark");
        assert!(
            err.to_string()
                .contains(codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH),
            "{err}"
        );
        let state = store
            .get_channel(&pc::pubkey_string(&channel))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.cumulative, 500);
    }

    /// Two replicas verify vouchers against the same watermark; one commits
    /// before the other reserves. The second is refused at reserve rather than
    /// served, charged nothing, and left holding a reservation that blocks the
    /// channel.
    #[tokio::test]
    async fn a_reservation_priced_from_a_moved_watermark_is_refused() {
        let store = Arc::new(MemoryChannelStore::new());
        let (low_handler, fee_payer) = handler(store.clone());
        let (high_handler, _) = handler(store.clone());
        let low_requirements = low_handler.requirements("0.0005").unwrap();
        let high_requirements = high_handler.requirements("0.002").unwrap();
        let (key, config, channel) = client(&fee_payer, &low_requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        store
            .put_channel(&channel_b58, seeded(&channel, &config, 5_000, 0))
            .await
            .unwrap();
        let voucher_header = |requirements: &BatchRequirements, cumulative| {
            header(
                requirements,
                BatchPayload::Voucher {
                    channel_config: config.clone(),
                    voucher: voucher(&key, &channel, cumulative),
                },
            )
        };

        let BatchAccess::Serve(low) = low_handler
            .verify_and_reserve_payment(&voucher_header(&low_requirements, 500), "0.0005")
            .await
            .unwrap()
        else {
            panic!("the first voucher is served");
        };
        // Replica B verifies against the watermark A has not moved yet.
        let high = high_handler
            .verify_payment(&voucher_header(&high_requirements, 2_000), "0.002")
            .await
            .unwrap();
        let high_authorization = high.authorization.clone().unwrap();
        low_handler.mark_handler_succeeded(&low).await.unwrap();
        low_handler.finish_commit(&low).await.unwrap();
        drop(low);

        assert_eq!(
            high_handler
                .reserve(&high, &high_authorization)
                .await
                .unwrap(),
            BatchReservation::Stale
        );
        drop(high);
        let state = store.get_channel(&channel_b58).await.unwrap().unwrap();
        assert_eq!(state.cumulative, 500);
        assert!(
            state.pending_deliveries.is_empty(),
            "a refused reservation must not block the channel"
        );

        // Positive control: a voucher stepping from the moved watermark serves.
        let step_requirements = high_handler.requirements("0.0015").unwrap();
        assert!(matches!(
            high_handler
                .verify_and_reserve_payment(&voucher_header(&step_requirements, 2_000), "0.0015")
                .await
                .unwrap(),
            BatchAccess::Serve(_)
        ));
    }

    /// A snapshot past its freshness window cannot rule out a payer's forced
    /// close, so a failed refresh refuses the voucher instead of serving on it.
    #[tokio::test]
    async fn a_stale_snapshot_with_a_failed_refresh_refuses_the_voucher() {
        let store = Arc::new(MemoryChannelStore::new());
        let signer = TestSigner::new(21);
        let fee_payer = signer.pubkey();
        let mut config = BatchConfig::new(PAY_TO, "localnet", Arc::new(signer));
        config.withdraw_delay = 3600;
        config.rpc_url = Some("http://127.0.0.1:1".to_string());
        let handler = X402BatchSettlement::with_store(config, store.clone()).unwrap();
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;
        let requirements = handler.requirements("0.001").unwrap();
        let (_, _, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        // Checked a minute ago: past the 30s window, well inside the old
        // half-grace allowance.
        store
            .update_channel(
                &channel_b58,
                Box::new(|current| {
                    let mut state = current.unwrap();
                    state.record_onchain_observation(open_observation(), now_unix() - 60);
                    Ok(state)
                }),
            )
            .await
            .unwrap();

        assert!(handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .is_err());
        let state = store.get_channel(&channel_b58).await.unwrap().unwrap();
        assert!(state.pending_deliveries.is_empty(), "nothing was reserved");
    }

    #[test]
    fn the_snapshot_window_must_fit_inside_the_grace_period() {
        let config = |snapshot_age: u64| {
            let mut config = BatchConfig::new(PAY_TO, "localnet", Arc::new(TestSigner::new(21)));
            config.withdraw_delay = 900;
            config.channel_snapshot_max_age_seconds = snapshot_age;
            config
        };
        let store = || Arc::new(MemoryChannelStore::new()) as Arc<dyn ChannelStore>;
        // 30s snapshot + 300s lease < 900s grace.
        assert!(X402BatchSettlement::with_store(config(30), store()).is_ok());
        assert!(X402BatchSettlement::with_store(config(599), store()).is_ok());
        assert!(X402BatchSettlement::with_store(config(600), store()).is_err());
    }

    /// A record another scheme's ledger stamped is not a batch channel, even
    /// when it names the same PDA and the voucher signature is valid for it.
    #[tokio::test]
    async fn a_record_bound_to_another_scheme_is_refused() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;
        let requirements = handler.requirements("0.001").unwrap();
        let (_, _, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        store
            .update_channel(
                &channel_b58,
                Box::new(|current| {
                    let mut state = current.unwrap();
                    state.set_binding(&ChannelBinding {
                        scheme: "session".to_string(),
                        pay_to: None,
                        network: None,
                        program_id: None,
                    });
                    Ok(state)
                }),
            )
            .await
            .unwrap();

        let err = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect_err("another scheme's record is refused");
        assert!(err.to_string().contains("another deployment"), "{err}");
    }

    /// A channel committed to one API's receiver is refused by another API
    /// sharing the fee payer and store, even though the receiver is not a PDA
    /// seed and only unsigned metadata names it.
    #[tokio::test]
    async fn a_channel_bound_to_another_receiver_is_refused() {
        const API_B: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
        let store = Arc::new(MemoryChannelStore::new());
        let (api_a, fee_payer) = handler(store.clone());
        let mut config_b = BatchConfig::new(API_B, "localnet", Arc::new(TestSigner::new(21)));
        config_b.withdraw_delay = 3600;
        config_b.memo = Some("invoice-1".to_string());
        let api_b = X402BatchSettlement::with_store(config_b, store.clone()).unwrap();

        let requirements_a = api_a.requirements("0.001").unwrap();
        let requirements_b = api_b.requirements("0.001").unwrap();
        let (key, config_a, channel) = client(&fee_payer, &requirements_a);
        let mut seeded_a = seeded(&channel, &config_a, 5_000, 1_000);
        seeded_a.set_binding(&api_a.binding());
        store
            .put_channel(&pc::pubkey_string(&channel), seeded_a)
            .await
            .unwrap();
        let mut config_b_channel = config_a.clone();
        config_b_channel.receiver = requirements_b.pay_to.clone();
        assert_eq!(
            derive_channel_id(
                &config_b_channel,
                &api_b.fee_payer(),
                &pc::default_program_id()
            )
            .unwrap(),
            channel,
            "the receiver is not a PDA seed"
        );
        let header_b = header(
            &requirements_b,
            BatchPayload::Voucher {
                channel_config: config_b_channel,
                voucher: voucher(&key, &channel, 2_000),
            },
        );

        let err = api_b
            .verify_and_reserve_payment(&header_b, "0.001")
            .await
            .expect_err("API B must not serve against API A's channel");
        assert!(err.to_string().contains("payTo differs"), "{err}");
        let state = store
            .get_channel(&pc::pubkey_string(&channel))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.cumulative, 1_000);
        assert!(state.pending_deliveries.is_empty());
    }

    /// A record written by a deployment on another cluster is refused even
    /// when the channel inputs, and so the PDA and voucher, are identical and
    /// the caller rewrote the unsigned `accepted.network`.
    #[tokio::test]
    async fn a_channel_bound_to_another_cluster_is_refused() {
        let mint = pc::pubkey_string(&Pubkey::from([0x4d; 32]));
        let make = |cluster: &str, store: Arc<MemoryChannelStore>| {
            let mut config = BatchConfig::new(PAY_TO, cluster, Arc::new(TestSigner::new(21)));
            config.withdraw_delay = 3600;
            config.currency = mint.clone();
            config.token_program = Some(programs::TOKEN_PROGRAM.to_string());
            X402BatchSettlement::with_store(config, store).unwrap()
        };
        let store = Arc::new(MemoryChannelStore::new());
        let source = make("devnet", store.clone());
        let destination = make("mainnet", store.clone());
        let fee_payer = pc::parse_pubkey(&source.fee_payer()).unwrap();
        let requirements = destination.requirements("0.001").unwrap();
        assert_ne!(
            source.requirements("0.001").unwrap().network,
            requirements.network
        );
        let (key, config, channel) = client(&fee_payer, &requirements);
        let mut imported = seeded(&channel, &config, 5_000, 0);
        imported.set_binding(&source.binding());
        store
            .put_channel(&pc::pubkey_string(&channel), imported)
            .await
            .unwrap();

        let err = destination
            .verify_and_reserve_payment(
                &header(
                    &requirements,
                    BatchPayload::Voucher {
                        channel_config: config,
                        voucher: voucher(&key, &channel, 1_000),
                    },
                ),
                "0.001",
            )
            .await
            .expect_err("another cluster's channel record is refused");
        assert!(err.to_string().contains("network differs"), "{err}");
    }

    /// An account at the channel address owned by another program is an
    /// error rather than an absence, so lifecycle work never drops the record
    /// (and its voucher watermark) on that basis; a record bound to another
    /// program is neither served nor dropped.
    #[tokio::test]
    async fn a_channel_of_another_program_is_neither_served_nor_dropped() {
        let channel = Pubkey::new_unique();
        let ours = pc::default_program_id();
        let custom = Pubkey::new_unique();
        let err = decode_channel_account(&channel, &custom, &[], &ours)
            .expect_err("a foreign owner is refused before decoding");
        assert!(
            err.to_string().contains("not the configured program"),
            "{err}"
        );
        assert!(
            decode_channel_account(&channel, &ours, &[], &ours)
                .unwrap_err()
                .to_string()
                .contains("decode failed"),
            "the right owner proceeds to decoding"
        );

        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;
        let requirements = handler.requirements("0.001").unwrap();
        let (_, _, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        let foreign = ChannelBinding {
            program_id: Some(pc::pubkey_string(&custom)),
            ..handler.binding()
        };
        store
            .update_channel(
                &channel_b58,
                Box::new(move |current| {
                    let mut state = current.unwrap();
                    state.set_binding(&foreign);
                    Ok(state)
                }),
            )
            .await
            .unwrap();
        let state = store.get_channel(&channel_b58).await.unwrap().unwrap();
        assert!(!may_drop_absent_record(&state, &handler.binding()));
        let err = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect_err("a record bound to another program is refused");
        assert!(err.to_string().contains("programId differs"), "{err}");

        let mut own = state.clone();
        own.set_binding(&handler.binding());
        assert!(may_drop_absent_record(&own, &handler.binding()));
    }

    /// A record from before bindings is bound from its confirmed channel
    /// before anything is reserved on it, never adopted after serving.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unbound_record_is_bound_from_the_confirmed_channel_before_serving() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        store
            .put_channel(
                &pc::pubkey_string(&channel),
                unbound(&channel, &config, 5_000, 2_000),
            )
            .await
            .unwrap();
        let handler = handler.with_rpc_client(chain_with(Some(&onchain_channel(
            &config, &fee_payer, 5_000,
        ))));
        let request = header(
            &requirements,
            BatchPayload::Voucher {
                channel_config: config,
                voucher: voucher(&key, &channel, 3_000),
            },
        );
        let BatchAccess::Serve(_outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .unwrap()
        else {
            panic!("an unbound record matching its channel is served");
        };
        let state = store
            .get_channel(&pc::pubkey_string(&channel))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.binding().unwrap(), Some(handler.binding()));
    }

    /// A partial legacy binding does not let another deployment sharing the
    /// store serve on the channel: the confirmed channel pays the original
    /// receiver, so the binding is not completed and nothing is reserved.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_partial_binding_is_not_admitted_by_another_deployment() {
        const API_B: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
        let store = Arc::new(MemoryChannelStore::new());
        let (api_a, fee_payer) = handler(store.clone());
        let requirements_a = api_a.requirements("0.001").unwrap();
        let (key, config_a, channel) = client(&fee_payer, &requirements_a);
        let partial = ChannelBinding {
            scheme: BATCH_SETTLEMENT_SCHEME.to_string(),
            pay_to: None,
            network: None,
            program_id: None,
        };
        let mut legacy = unbound(&channel, &config_a, 5_000, 1_000);
        legacy.set_binding(&partial);
        store
            .put_channel(&pc::pubkey_string(&channel), legacy)
            .await
            .unwrap();
        // The channel commits to deployment A's receiver.
        let chain = || chain_with(Some(&onchain_channel(&config_a, &fee_payer, 5_000)));

        let mut config = BatchConfig::new(API_B, "localnet", Arc::new(TestSigner::new(21)));
        config.withdraw_delay = 3600;
        config.memo = Some("invoice-1".to_string());
        let api_b = X402BatchSettlement::with_store(config, store.clone())
            .unwrap()
            .with_rpc_client(chain());
        let requirements_b = api_b.requirements("0.001").unwrap();
        let mut config_b = config_a.clone();
        config_b.receiver = requirements_b.pay_to.clone();
        let request_b = header(
            &requirements_b,
            BatchPayload::Voucher {
                channel_config: config_b,
                voucher: voucher(&key, &channel, 2_000),
            },
        );
        let err = api_b
            .verify_and_reserve_payment(&request_b, "0.001")
            .await
            .expect_err("deployment B is refused");
        assert!(err.to_string().contains("distribution"), "{err}");
        let state = store
            .get_channel(&pc::pubkey_string(&channel))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.binding().unwrap(), Some(partial));
        assert!(state.pending_deliveries.is_empty());

        // Positive control: deployment A completes the binding and serves.
        let api_a = api_a.with_rpc_client(chain());
        let request_a = header(
            &requirements_a,
            BatchPayload::Voucher {
                channel_config: config_a,
                voucher: voucher(&key, &channel, 2_000),
            },
        );
        assert!(matches!(
            api_a
                .verify_and_reserve_payment(&request_a, "0.001")
                .await
                .unwrap(),
            BatchAccess::Serve(_)
        ));
    }

    /// A channel opened under an older, shorter grace period is not served
    /// after the policy changed: the reservation lease is sized for the new
    /// delay and could outlast the old channel's close window. Its recorded
    /// grace period is refused outright; a record without one is checked
    /// against the confirmed channel.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_channel_with_a_drifted_grace_period_is_refused() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        let request = header(
            &requirements,
            BatchPayload::Voucher {
                channel_config: config.clone(),
                voucher: voucher(&key, &channel, 2_000),
            },
        );

        let mut drifted = seeded(&channel, &config, 5_000, 1_000);
        drifted.set_grace_period(900);
        store.put_channel(&channel_b58, drifted).await.unwrap();
        let err = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect_err("a recorded shorter grace period is refused");
        assert!(err.to_string().contains("grace period"), "{err}");

        let mut old_open = onchain_channel(&config, &fee_payer, 5_000);
        old_open.grace_period = 900;
        let mut unrecorded = seeded(&channel, &config, 5_000, 1_000);
        unrecorded.extra.remove("gracePeriod");
        store
            .update_channel(&channel_b58, Box::new(move |_| Ok(unrecorded)))
            .await
            .unwrap();
        let (chained, _) = super::tests::handler(store.clone());
        let chained = chained.with_rpc_client(chain_with(Some(&old_open)));
        let err = chained
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect_err("an unrecorded grace period is read from the chain");
        assert!(err.to_string().contains("grace_period"), "{err}");
        assert_eq!(
            store
                .get_channel(&channel_b58)
                .await
                .unwrap()
                .unwrap()
                .grace_period(),
            None
        );

        // Positive control: the grace period this server advertises.
        let matching = seeded(&channel, &config, 5_000, 1_000);
        store
            .update_channel(&channel_b58, Box::new(move |_| Ok(matching)))
            .await
            .unwrap();
        assert!(matches!(
            handler
                .verify_and_reserve_payment(&request, "0.001")
                .await
                .unwrap(),
            BatchAccess::Serve(_)
        ));
    }

    /// A refreshed `onchain_checked_at` alone, as a lifecycle worker that
    /// observed the channel without recording its status leaves it, is not a
    /// fresh snapshot: admission reads the chain, sees the distribution and
    /// fences the record.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_bare_checked_timestamp_does_not_admit_a_distributed_channel() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        let mut state = seeded(&channel, &config, 5_000, 1_000);
        state.extra.remove("onchainObservedAt");
        state.onchain_checked_at = now_unix();
        store.put_channel(&channel_b58, state).await.unwrap();
        let mut distributed = onchain_channel(&config, &fee_payer, 5_000);
        distributed.status = CHANNEL_STATUS_DISTRIBUTED;
        distributed.closure_started_at = 1;
        let handler = handler.with_rpc_client(chain_with(Some(&distributed)));
        let request = header(
            &requirements,
            BatchPayload::Voucher {
                channel_config: config,
                voucher: voucher(&key, &channel, 2_000),
            },
        );

        let err = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect_err("the distributed channel is refused");
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_CHANNEL_CLOSING,
            "{err}"
        );
        let state = store.get_channel(&channel_b58).await.unwrap().unwrap();
        assert!(state.sealed, "the terminal observation is persisted");
        assert!(state.close_requested_at.is_some());
        assert!(state.pending_deliveries.is_empty());
    }

    /// A terminal observation fences the record even from a read behind the
    /// recorded slot, which only declines to renew the snapshot.
    #[test]
    fn a_terminal_observation_fences_even_when_behind() {
        let (probe, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = probe.requirements("0.001").unwrap();
        let (_, config, channel) = client(&fee_payer, &requirements);
        let mut state = seeded(&channel, &config, 5_000, 0);
        let observed = |slot, lifecycle| OnchainObservation {
            slot: Some(slot),
            lifecycle,
        };
        assert_eq!(
            state.record_onchain_observation(observed(500, ObservedLifecycle::Open), 10),
            ObservationOutcome::Fresh
        );
        assert!(!state.sealed);
        assert_eq!(
            state.record_onchain_observation(
                observed(
                    400,
                    ObservedLifecycle::Terminal {
                        started_at: Some(7)
                    }
                ),
                20
            ),
            ObservationOutcome::Behind { recorded: 500 }
        );
        assert!(state.sealed);
        assert_eq!(state.close_requested_at, Some(7));
        assert_eq!(state.onchain_observed_at(), 10);
    }

    /// A voucher for a channel this store has no record of is refused, never
    /// rebuilt from the onchain `settled` watermark: vouchers accepted after
    /// the last claim lived only in the lost record and may have been served.
    #[tokio::test]
    async fn a_channel_missing_from_the_store_is_not_rebuilt_from_chain() {
        let store_a = Arc::new(MemoryChannelStore::new());
        let (handler_a, fee_payer) = handler(store_a.clone());
        let (_, request) = paid_channel(&store_a, &handler_a, &fee_payer, 2_000).await;
        let BatchAccess::Serve(outcome) = handler_a
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .unwrap()
        else {
            panic!("the first instance serves the voucher");
        };
        handler_a.mark_handler_succeeded(&outcome).await.unwrap();
        handler_a.finish_commit(&outcome).await.unwrap();
        drop(outcome);

        // A replacement instance whose store lost the record.
        let (handler_b, _) = handler(Arc::new(MemoryChannelStore::new()));
        let err = handler_b
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .expect_err("an unknown channel is refused");
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_CHANNEL_STATE,
            "{err}"
        );
        assert!(err.to_string().contains("open one with a deposit"), "{err}");
    }

    /// An RPC whose `getAccountInfo` answers with `channel` (owned by the
    /// default program), or with an absent account for `None`.
    fn chain_with(channel: Option<&Channel>) -> RpcClient {
        chain_at(channel, 1)
    }

    /// [`chain_with`], served from a bank at `slot`.
    fn chain_at(channel: Option<&Channel>, slot: u64) -> RpcClient {
        use base64::Engine as _;
        let mut mocks = solana_rpc_client::mock_sender::MocksMap::default();
        if let Some(channel) = channel {
            let data = borsh::to_vec(channel).unwrap();
            for _ in 0..8 {
                mocks.insert(
                    solana_rpc_client_api::request::RpcRequest::GetAccountInfo,
                    serde_json::json!({
                        "context": { "slot": slot },
                        "value": {
                            "lamports": 1_000_000,
                            "data": [
                                base64::engine::general_purpose::STANDARD.encode(&data),
                                "base64"
                            ],
                            "owner": pc::pubkey_string(&pc::default_program_id()),
                            "executable": false,
                            "rentEpoch": 0,
                            "space": data.len(),
                        }
                    }),
                );
            }
        }
        RpcClient::new_mock_with_mocks_map("succeeds".to_string(), mocks)
    }

    /// The confirmed channel `config` derives, open with `deposit` escrowed.
    fn onchain_channel(config: &BatchChannelConfig, fee_payer: &Pubkey, deposit: u64) -> Channel {
        use crate::core::payment_channels::generated::types::SettlementWatermarks;
        let receiver = pc::parse_pubkey(&config.receiver).unwrap();
        Channel {
            discriminator: CHANNEL_ACCOUNT_DISCRIMINATOR,
            version: 1,
            bump: 0,
            status: CHANNEL_STATUS_OPEN,
            salt: config.salt.parse().unwrap(),
            deposit,
            settlement: SettlementWatermarks {
                settled: 0,
                payout_watermark: 0,
            },
            closure_started_at: 0,
            payer_withdrawn_at: 0,
            grace_period: config.withdraw_delay,
            distribution_hash: pc::distribution_hash(&pc::sole_recipient(&receiver)),
            payer: pc::to_address(&pc::parse_pubkey(&config.payer).unwrap()),
            payee: pc::to_address(fee_payer),
            authorized_signer: pc::to_address(&pc::parse_pubkey(&config.payer_authorizer).unwrap()),
            mint: pc::to_address(&pc::parse_pubkey(&config.token).unwrap()),
            rent_payer: pc::to_address(fee_payer),
            open_slot: config.open_slot,
        }
    }

    /// A pipeline RPC that confirms every broadcast and records the program
    /// ids each sent transaction invokes.
    async fn recording_pipeline_rpc() -> (
        String,
        Arc<Mutex<Vec<Vec<Pubkey>>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::{routing::post, Json, Router};
        let sent = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&sent);
        let app = Router::new().route(
            "/",
            post(move |Json(request): Json<serde_json::Value>| {
                let recorded = Arc::clone(&recorded);
                async move {
                    let result = match request["method"].as_str().unwrap() {
                        "getLatestBlockhash" => serde_json::json!({
                            "context": { "slot": 1 },
                            "value": {
                                "blockhash": solana_hash::Hash::new_unique().to_string(),
                                "lastValidBlockHeight": 100
                            }
                        }),
                        "sendTransaction" => {
                            let tx =
                                crate::core::tx::decode(request["params"][0].as_str().unwrap())
                                    .unwrap();
                            let keys = tx.message.static_account_keys();
                            recorded.lock().unwrap().push(
                                tx.message
                                    .instructions()
                                    .iter()
                                    .map(|ix| keys[ix.program_id_index as usize])
                                    .collect(),
                            );
                            serde_json::json!(tx.signatures[0].to_string())
                        }
                        "getSignatureStatuses" => {
                            let statuses = request["params"][0]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|_| {
                                    serde_json::json!({
                                        "slot": 2, "confirmations": null, "err": null,
                                        "confirmationStatus": "finalized",
                                        "status": { "Ok": null }
                                    })
                                })
                                .collect::<Vec<_>>();
                            serde_json::json!({ "context": { "slot": 2 }, "value": statuses })
                        }
                        method => panic!("unexpected RPC method {method}"),
                    };
                    Json(serde_json::json!({
                        "jsonrpc": "2.0", "id": request["id"], "result": result
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, sent, server)
    }

    /// The program forfeits a due refund to the treasury when the payer's
    /// token account cannot take it, so `finalize_close` seals such a
    /// channel without distributing it.
    /// Run `finalize_close` over one channel at onchain `status`, its payer
    /// refund account usable or not, its record seeded with `sealed_at`.
    /// Returns the payment-channels instructions sent and the seal time the
    /// record holds afterwards.
    async fn finalize_close_once(
        status: u8,
        payable: bool,
        sealed_at: Option<i64>,
    ) -> (usize, Option<i64>) {
        use base64::Engine as _;
        use solana_rpc_client_api::request::RpcRequest;

        {
            let (url, sent, rpc) = recording_pipeline_rpc().await;
            let key = SigningKey::from_bytes(&[21; 32]);
            let mut keypair = [0u8; 64];
            keypair[..32].copy_from_slice(key.as_bytes());
            keypair[32..].copy_from_slice(key.verifying_key().as_bytes());
            let signer = solana_keychain::MemorySigner::from_bytes(&keypair).unwrap();
            let fee_payer = signer.pubkey();
            let mut config = BatchConfig::new(PAY_TO, "localnet", Arc::new(signer));
            config.withdraw_delay = 3600;
            config.rpc_url = Some(url);
            let store = Arc::new(MemoryChannelStore::new());
            let handler = X402BatchSettlement::with_store(config, store.clone()).unwrap();
            let requirements = handler.requirements("0.001").unwrap();
            let (_, client_config, channel) = client(&fee_payer, &requirements);
            let channel_b58 = pc::pubkey_string(&channel);
            let mut seeded = handler.seed_state(&channel_b58, &client_config);
            if let Some(sealed_at) = sealed_at {
                seeded
                    .extra
                    .insert(SEALED_AT_KEY.to_string(), sealed_at.into());
            }
            store.put_channel(&channel_b58, seeded).await.unwrap();
            // 4_000 of the 5_000 deposit is due back to the payer; the
            // closing channel is past its grace deadline.
            let mut onchain = onchain_channel(&client_config, &fee_payer, 5_000);
            onchain.status = status;
            onchain.settlement.settled = 1_000;
            onchain.closure_started_at = 1;
            let mint = handler.mint().unwrap();
            let token_program = handler.token_program().unwrap();
            let payer = pc::from_address(&onchain.payer);
            let mut token_account = vec![0u8; 165];
            token_account[..32].copy_from_slice(mint.as_ref());
            token_account[32..64].copy_from_slice(payer.as_ref());
            token_account[108] = 1;
            let account = |data: &[u8], owner: &Pubkey| {
                serde_json::json!({
                    "context": { "slot": 1 },
                    "value": {
                        "lamports": 1_000_000,
                        "data": [base64::engine::general_purpose::STANDARD.encode(data), "base64"],
                        "owner": pc::pubkey_string(owner),
                        "executable": false,
                        "rentEpoch": 0,
                        "space": data.len(),
                    }
                })
            };
            let mut mocks = solana_rpc_client::mock_sender::MocksMap::default();
            mocks.insert(
                RpcRequest::GetAccountInfo,
                account(&borsh::to_vec(&onchain).unwrap(), &pc::default_program_id()),
            );
            mocks.insert(
                RpcRequest::GetAccountInfo,
                if payable {
                    account(&token_account, &token_program)
                } else {
                    serde_json::json!({ "context": { "slot": 1 }, "value": null })
                },
            );
            let handler = handler.with_rpc_client(RpcClient::new_mock_with_mocks_map(
                "succeeds".to_string(),
                mocks,
            ));

            handler
                .finalize_close(std::slice::from_ref(&channel_b58))
                .await
                .unwrap();
            let program_id = pc::default_program_id();
            let sent = sent.lock().unwrap().clone();
            let distributes = sent
                .iter()
                .flatten()
                .filter(|program| **program == program_id)
                .count();
            rpc.abort();
            let recorded = store
                .get_channel(&channel_b58)
                .await
                .unwrap()
                .and_then(|state| state.extra.get(SEALED_AT_KEY)?.as_i64());
            (distributes, recorded)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn finalize_close_never_distributes_into_an_unusable_refund_account() {
        // (on-chain status, payer refund account usable) → programs invoked.
        for (status, payable) in [
            (CHANNEL_STATUS_SEALED, false),
            (CHANNEL_STATUS_SEALED, true),
            (CHANNEL_STATUS_CLOSING, false),
            (CHANNEL_STATUS_CLOSING, true),
        ] {
            let (distributes, sealed_at) = finalize_close_once(status, payable, None).await;
            let expected = match (status, payable) {
                // Already sealed: distribute only, or nothing this pass.
                (CHANNEL_STATUS_SEALED, true) => 1,
                (CHANNEL_STATUS_SEALED, false) => 0,
                // Closing: seal + distribute, or the seal alone.
                (_, true) => 2,
                (_, false) => 1,
            };
            assert_eq!(distributes, expected, "status {status}, payable {payable}");
            // The seal time a deferred distribute's deadline counts from.
            let now = now_unix() as i64;
            assert!(
                sealed_at.is_some_and(|at| now - at <= 1),
                "status {status}, payable {payable}: {sealed_at:?}"
            );
        }
    }

    /// A deferred distribute is retried on every later pass and, once the
    /// channel has been sealed for its grace period, sent anyway: a payer
    /// keeping its refund account unusable cannot hold the payout. The first
    /// seal time recorded is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deferred_distribute_runs_once_the_grace_period_after_the_seal_ends() {
        let now = now_unix() as i64;
        // Grace 3600 s: inside it the distribute still waits. The margin
        // keeps a slow run from crossing the deadline between `now` here and
        // the check in `finalize_close`.
        let inside = now - 3_000;
        assert_eq!(
            finalize_close_once(CHANNEL_STATUS_SEALED, false, Some(inside)).await,
            (0, Some(inside))
        );
        let past = now - 3_600;
        assert_eq!(
            finalize_close_once(CHANNEL_STATUS_SEALED, false, Some(past)).await,
            (1, Some(past))
        );
        // Positive control: a payable account distributes inside the grace.
        assert_eq!(
            finalize_close_once(CHANNEL_STATUS_SEALED, true, Some(inside))
                .await
                .0,
            1
        );
    }

    /// A replayed opening deposit for a channel the chain already holds, sent
    /// to a store that has no record of it (a restart over the in-memory
    /// store), is refused instead of seeding a zero watermark that would serve
    /// the already-accepted first voucher again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_replayed_open_for_an_unrecorded_onchain_channel_is_refused() {
        use base64::Engine as _;
        // Recognizable as an open, and nothing more: the refusal must come
        // before the transaction's own validation.
        let open = |fee_payer: &Pubkey| {
            let message = solana_message::v0::Message::try_compile(
                fee_payer,
                &[solana_instruction::Instruction {
                    program_id: pc::default_program_id(),
                    accounts: vec![],
                    data: vec![1],
                }],
                &[],
                solana_hash::Hash::new_unique(),
            )
            .unwrap();
            let transaction = VersionedTransaction {
                signatures: vec![solana_signature::Signature::default()],
                message: solana_message::VersionedMessage::V0(message),
            };
            base64::engine::general_purpose::STANDARD
                .encode(bincode::serialize(&transaction).unwrap())
        };
        let deposit_header = |handler: &X402BatchSettlement, fee_payer: &Pubkey| {
            let requirements = handler.requirements("0.001").unwrap();
            let (key, config, channel) = client(fee_payer, &requirements);
            let payload = BatchPayload::Deposit {
                channel_config: config.clone(),
                voucher: Some(voucher(&key, &channel, 1_000)),
                deposit: crate::x402::protocol::schemes::batch_settlement::BatchDeposit {
                    amount: "5000".to_string(),
                    transaction: open(fee_payer),
                },
                authorization: None,
            };
            (header(&requirements, payload), config)
        };

        let (probe, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let (_, config) = deposit_header(&probe, &fee_payer);
        let landed = onchain_channel(&config, &fee_payer, 5_000);

        let (restarted, _) = handler(Arc::new(MemoryChannelStore::new()));
        let restarted = restarted.with_rpc_client(chain_with(Some(&landed)));
        let (request, _) = deposit_header(&restarted, &fee_payer);
        let err = restarted
            .verify_payment(&request, "0.001")
            .await
            .expect_err("an unrecorded onchain channel is refused");
        assert!(
            err.to_string().contains("has no record in this store"),
            "{err}"
        );

        // Positive control: the same deposit for a channel the chain does not
        // hold yet passes this check and proceeds to validate its transaction.
        let (fresh, _) = handler(Arc::new(MemoryChannelStore::new()));
        let fresh = fresh.with_rpc_client(chain_with(None));
        let (request, _) = deposit_header(&fresh, &fee_payer);
        let err = fresh
            .verify_payment(&request, "0.001")
            .await
            .expect_err("a bare open does not validate");
        assert!(!err.to_string().contains("has no record"), "{err}");
    }

    /// One channel whose settlement fails on-chain fails the transaction it
    /// was packed into; the other channels are submitted again alone and
    /// land, and only the failing one is reported.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_channel_does_not_fail_the_channels_packed_with_it() {
        use axum::{routing::post, Json, Router};
        use std::collections::HashSet;
        use std::sync::Mutex as StdMutex;

        #[derive(Clone, Default)]
        struct Chain {
            poison: Arc<StdMutex<Option<Pubkey>>>,
            failing: Arc<StdMutex<HashSet<String>>>,
            sends: Arc<StdMutex<Vec<usize>>>,
        }
        async fn rpc(
            axum::extract::State(chain): axum::extract::State<Chain>,
            Json(request): Json<serde_json::Value>,
        ) -> Json<serde_json::Value> {
            let result = match request["method"].as_str().unwrap_or_default() {
                "getLatestBlockhash" => serde_json::json!({
                    "context": { "slot": 1 },
                    "value": {
                        "blockhash": solana_hash::Hash::new_unique().to_string(),
                        "lastValidBlockHeight": 100
                    }
                }),
                "sendTransaction" => {
                    let tx =
                        crate::core::tx::decode(request["params"][0].as_str().unwrap()).unwrap();
                    let signature = tx.signatures[0].to_string();
                    chain
                        .sends
                        .lock()
                        .unwrap()
                        .push(tx.message.instructions().len());
                    let poison = *chain.poison.lock().unwrap();
                    if poison.is_some_and(|p| tx.message.static_account_keys().contains(&p)) {
                        chain.failing.lock().unwrap().insert(signature.clone());
                    }
                    serde_json::json!(signature)
                }
                "getSignatureStatuses" => {
                    let failing = chain.failing.lock().unwrap().clone();
                    let values: Vec<_> = request["params"][0]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|sig| {
                            let err = failing
                                .contains(sig.as_str().unwrap())
                                .then(|| serde_json::json!({ "InstructionError": [0, { "Custom": 1 }] }));
                            serde_json::json!({
                                "slot": 1,
                                "confirmations": null,
                                "err": err,
                                "status": match &err { Some(e) => serde_json::json!({ "Err": e }), None => serde_json::json!({ "Ok": null }) },
                                "confirmationStatus": "confirmed"
                            })
                        })
                        .collect();
                    serde_json::json!({ "context": { "slot": 1 }, "value": values })
                }
                other => panic!("unexpected RPC method {other}"),
            };
            Json(serde_json::json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }))
        }

        let chain = Chain::default();
        let app = Router::new()
            .route("/", post(rpc))
            .with_state(chain.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let pipeline = TxPipeline::new(
            url,
            TxPipelineConfig {
                batch_coalesce_interval: std::time::Duration::from_millis(10),
                confirmation_poll_interval: std::time::Duration::from_millis(10),
                confirmation_timeout: std::time::Duration::from_secs(2),
                ..TxPipelineConfig::default()
            },
        );
        let key = SigningKey::from_bytes(&[21u8; 32]);
        let mut keypair = [0u8; 64];
        keypair[..32].copy_from_slice(key.as_bytes());
        keypair[32..].copy_from_slice(key.verifying_key().as_bytes());
        let signer = solana_keychain::MemorySigner::from_bytes(&keypair).unwrap();
        let handler = X402BatchSettlement::with_store(
            BatchConfig::new(PAY_TO, "localnet", Arc::new(signer)),
            Arc::new(MemoryChannelStore::new()),
        )
        .unwrap()
        .with_tx_pipeline(pipeline);
        let groups = |accounts: &[Pubkey]| -> Vec<ChannelInstructionGroup> {
            accounts
                .iter()
                .map(|account| ChannelInstructionGroup {
                    channel_id: pc::pubkey_string(account),
                    instructions: vec![Instruction::new_with_bytes(
                        Pubkey::new_unique(),
                        &[0],
                        vec![solana_instruction::AccountMeta::new(*account, false)],
                    )],
                })
                .collect()
        };
        let accounts: Vec<Pubkey> = (0..3).map(|_| Pubkey::new_unique()).collect();
        *chain.poison.lock().unwrap() = Some(accounts[1]);

        let err = handler
            .submit_groups(groups(&accounts), MAX_CLAIMS_PER_BATCH)
            .await
            .expect_err("the failing channel is reported");
        assert!(err.to_string().contains("1 of 3"), "{err}");
        // The packed attempt, then one transaction per channel.
        assert_eq!(chain.sends.lock().unwrap().clone(), vec![3, 1, 1, 1]);

        // Positive control: without a failing channel the pack lands as one.
        *chain.poison.lock().unwrap() = None;
        chain.sends.lock().unwrap().clear();
        let accounts: Vec<Pubkey> = (0..3).map(|_| Pubkey::new_unique()).collect();
        let signatures = handler
            .submit_groups(groups(&accounts), MAX_CLAIMS_PER_BATCH)
            .await
            .unwrap();
        assert_eq!(signatures.len(), 1);
        assert_eq!(chain.sends.lock().unwrap().clone(), vec![3]);
    }

    /// A deposit is broadcast only after the handler runs, so one that cannot
    /// land (an expired blockhash, a payer short of the deposit) is refused
    /// before the handler, and a failed read refuses too.
    /// A retry of a deposit already committed skips the landing check like a
    /// pending one: its funds moved, so a balance read now would refuse it.
    #[test]
    fn a_committed_deposit_retry_skips_the_landing_check() {
        let (handler, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = handler.requirements("0.001").unwrap();
        let (_, config, channel) = client(&fee_payer, &requirements);
        let mut state = seeded(&channel, &config, 5_000, 0);
        state.processed_topup_signatures = vec!["committed".to_string()];
        assert!(deposit_already_recorded(Some(&state), Some("committed")));
        // Positive controls: an unknown deposit, or none at all, is checked.
        assert!(!deposit_already_recorded(Some(&state), Some("fresh")));
        assert!(!deposit_already_recorded(None, Some("committed")));
        assert!(!deposit_already_recorded(Some(&state), None));
        state.processed_topup_signatures.clear();
        assert!(!deposit_already_recorded(Some(&state), Some("committed")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deposit_that_cannot_land_is_refused_before_serving() {
        use base64::Engine as _;
        let (probe, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let (payer, mint, token_program) = (
            Pubkey::new_unique(),
            probe.mint().unwrap(),
            probe.token_program().unwrap(),
        );
        let tx = VersionedTransaction {
            signatures: vec![solana_signature::Signature::default()],
            message: solana_message::VersionedMessage::V0(
                solana_message::v0::Message::try_compile(
                    &fee_payer,
                    &[],
                    &[],
                    solana_hash::Hash::new_unique(),
                )
                .unwrap(),
            ),
        };
        let chain = |live: bool, balance: u64| {
            let mut data = vec![0u8; 165];
            data[..32].copy_from_slice(mint.as_ref());
            data[32..64].copy_from_slice(payer.as_ref());
            data[64..72].copy_from_slice(&balance.to_le_bytes());
            data[108] = 1;
            let mut mocks = std::collections::HashMap::new();
            mocks.insert(
                solana_rpc_client_api::request::RpcRequest::IsBlockhashValid,
                serde_json::json!({ "context": { "slot": 1 }, "value": live }),
            );
            mocks.insert(
                solana_rpc_client_api::request::RpcRequest::GetAccountInfo,
                serde_json::json!({
                    "context": { "slot": 1 },
                    "value": {
                        "lamports": 2_039_280,
                        "data": [base64::engine::general_purpose::STANDARD.encode(&data), "base64"],
                        "owner": pc::pubkey_string(&token_program),
                        "executable": false,
                        "rentEpoch": 0,
                        "space": 165,
                    }
                }),
            );
            let (handler, _) = handler(Arc::new(MemoryChannelStore::new()));
            handler.with_rpc_client(RpcClient::new_mock_with_mocks(
                "succeeds".to_string(),
                mocks,
            ))
        };
        let check = |handler: X402BatchSettlement| {
            let tx = tx.clone();
            async move {
                handler
                    .check_deposit_can_land(&tx, &payer, &mint, &token_program, 5_000)
                    .await
            }
        };
        let refused = |result: Result<(), Error>, detail: &str| {
            let err = result.expect_err(detail);
            assert_eq!(
                crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
                codes::INVALID_SETTLEMENT_SIMULATION,
                "{err}"
            );
            assert!(err.to_string().contains(detail), "{err}");
        };

        refused(
            check(chain(true, 4_999)).await,
            "less than the 5000 deposit",
        );
        refused(check(chain(false, 5_000)).await, "is not live");
        let (unreachable, _) = handler(Arc::new(MemoryChannelStore::new()));
        let unreachable = unreachable.with_rpc_client(RpcClient::new_mock("fails".to_string()));
        refused(check(unreachable).await, "blockhash check failed");
        // Positive control: a live blockhash and exactly the deposit.
        check(chain(true, 5_000))
            .await
            .expect("a fundable deposit passes");
    }

    /// Channel reads run off the async worker. The blocking RPC client parks
    /// its calling thread (`block_in_place`, which a current-thread runtime
    /// refuses outright), so a read made inline from async verification would
    /// hold a Tokio worker for a full RPC round trip.
    #[tokio::test(flavor = "current_thread")]
    async fn channel_reads_do_not_block_the_async_worker() {
        let store = Arc::new(MemoryChannelStore::new());
        let (probe, fee_payer) = handler(store.clone());
        let requirements = probe.requirements("0.001").unwrap();
        let (_, config, channel) = client(&fee_payer, &requirements);
        let open = onchain_channel(&config, &fee_payer, 5_000);

        let (absent, _) = handler(store.clone());
        let absent = absent.with_rpc_client(chain_at(None, 1));
        assert!(absent.lookup_channel(&channel).await.unwrap().is_none());

        let (present, _) = handler(store);
        let present = present.with_rpc_client(chain_at(Some(&open), 1));
        assert_eq!(
            present.fetch_channel(&channel).await.unwrap().deposit,
            5_000
        );
    }

    /// A refresh served by a node behind the slot this record already
    /// accepted is refused and does not renew the snapshot: a lagging node can
    /// still show a distributed channel as open.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refresh_from_a_lagging_node_does_not_renew_admission() {
        let store = Arc::new(MemoryChannelStore::new());
        let (probe, fee_payer) = handler(store.clone());
        let requirements = probe.requirements("0.001").unwrap();
        let (_, config, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        let mut state = seeded(&channel, &config, 5_000, 1_000);
        state.record_onchain_observation(
            OnchainObservation {
                slot: Some(500),
                lifecycle: ObservedLifecycle::Open,
            },
            0,
        );
        store.put_channel(&channel_b58, state).await.unwrap();
        let open = onchain_channel(&config, &fee_payer, 5_000);

        let (lagging, _) = handler(store.clone());
        let lagging = lagging.with_rpc_client(chain_at(Some(&open), 400));
        let err = lagging
            .reconcile_channel(&channel_b58)
            .await
            .expect_err("a read behind the recorded slot is refused");
        assert!(
            err.to_string().contains("behind the recorded slot"),
            "{err}"
        );
        let state = store.get_channel(&channel_b58).await.unwrap().unwrap();
        assert_eq!(
            state.onchain_observed_at(),
            0,
            "the snapshot was not renewed"
        );
        assert_eq!(state.onchain_observed_slot(), 500);

        // Positive control: a node at or past the recorded slot refreshes it.
        let (current, _) = handler(store.clone());
        let current = current.with_rpc_client(chain_at(Some(&open), 600));
        current.reconcile_channel(&channel_b58).await.unwrap();
        let state = store.get_channel(&channel_b58).await.unwrap().unwrap();
        assert!(state.onchain_observed_at() > 0);
        assert_eq!(state.onchain_observed_slot(), 600);
    }

    /// A stale snapshot refreshed from an account carrying the
    /// `ClosedChannel` discriminator is refused with `channel_state`: every
    /// other field may still read as the open channel the record describes,
    /// but the account is not an open payment channel (Phase 3 step 3).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refresh_onto_a_closed_channel_account_refuses_the_voucher() {
        let store = Arc::new(MemoryChannelStore::new());
        let (probe, fee_payer) = handler(store.clone());
        let requirements = probe.requirements("0.001").unwrap();
        let (_, config, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        let mut state = seeded(&channel, &config, 5_000, 1_000);
        // Last observed at the epoch: the snapshot is stale and must refresh.
        state.record_onchain_observation(open_observation(), 0);
        state.onchain_checked_at = 0;
        store.put_channel(&channel_b58, state).await.unwrap();
        let mut closed = onchain_channel(&config, &fee_payer, 5_000);
        closed.discriminator = 2;

        let (refreshing, _) = handler(store.clone());
        let refreshing = refreshing.with_rpc_client(chain_with(Some(&closed)));
        let err = refreshing
            .reconcile_channel(&channel_b58)
            .await
            .expect_err("a ClosedChannel account is not an open channel");
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_CHANNEL_STATE,
            "{err}"
        );

        // Positive control: the same account with the Channel discriminator.
        let open = onchain_channel(&config, &fee_payer, 5_000);
        let (current, _) = handler(store.clone());
        let current = current.with_rpc_client(chain_with(Some(&open)));
        current.reconcile_channel(&channel_b58).await.unwrap();
    }

    /// Settlement accounts are decoded, not just probed for existence: a
    /// frozen, wrong-mint or uninitialized ATA fails `distribute` only after
    /// the escrow is locked and the request served.
    #[test]
    fn settlement_account_decoding_rejects_unusable_token_accounts() {
        let mint = Pubkey::from([3u8; 32]);
        let owner = Pubkey::from([4u8; 32]);
        let account = |state: u8, len: usize| {
            let mut data = vec![0u8; len];
            if len >= 64 {
                data[0..32].copy_from_slice(&mint.to_bytes());
                data[32..64].copy_from_slice(&owner.to_bytes());
            }
            if len > 108 {
                data[108] = state;
            }
            data
        };

        let live = decode_token_account(&account(TOKEN_ACCOUNT_INITIALIZED, TOKEN_ACCOUNT_LEN))
            .expect("an initialized token account decodes");
        assert_eq!(live.mint, mint);
        assert_eq!(live.owner, owner);
        assert_eq!(live.state, TOKEN_ACCOUNT_INITIALIZED);

        // Token-2022 appends extensions after the same base layout.
        assert!(decode_token_account(&account(TOKEN_ACCOUNT_INITIALIZED, 300)).is_some());

        // A frozen account is decodable but unusable, and the caller rejects it
        // on the state byte.
        assert_eq!(
            decode_token_account(&account(TOKEN_ACCOUNT_FROZEN, TOKEN_ACCOUNT_LEN))
                .expect("a frozen account still decodes")
                .state,
            TOKEN_ACCOUNT_FROZEN
        );

        // An uninitialized (or non-token) account is too short to be one.
        assert!(decode_token_account(&account(0, 0)).is_none());
        assert!(decode_token_account(&account(0, TOKEN_ACCOUNT_LEN - 1)).is_none());

        // A Token-2022 account carries a type byte and a TLV extension list.
        // `ImmutableOwner` is inert and every ATA has it, so it passes; a
        // padded tail is the end of the list, not an extension.
        let extended = |extensions: &[(u16, &[u8])]| {
            let mut data = account(TOKEN_ACCOUNT_INITIALIZED, TOKEN_ACCOUNT_LEN);
            data.push(TOKEN_ACCOUNT_TYPE);
            for (kind, value) in extensions {
                data.extend_from_slice(&kind.to_le_bytes());
                data.extend_from_slice(&(value.len() as u16).to_le_bytes());
                data.extend_from_slice(value);
            }
            data
        };
        assert!(decode_token_account(&extended(&[]))
            .unwrap()
            .unsupported_extension
            .is_none());
        assert!(
            decode_token_account(&extended(&[(EXTENSION_IMMUTABLE_OWNER, &[])]))
                .unwrap()
                .unsupported_extension
                .is_none()
        );

        // Everything else changes what a payout means: withholding part of a
        // transfer, requiring a memo before it, blocking it from a CPI, or
        // moving the balance out of the classic ledger.
        for unsupported in [
            2u16, // TransferFeeAmount
            5,    // ConfidentialTransferAccount
            8,    // MemoTransfer
            11,   // CpiGuard
            13,   // NonTransferableAccount
            15,   // TransferHookAccount
            27,   // PausableAccount
        ] {
            assert_eq!(
                decode_token_account(&extended(&[(unsupported, &[0u8; 8])]))
                    .unwrap()
                    .unsupported_extension,
                Some(unsupported),
                "extension {unsupported} must be refused"
            );
        }
        // Including one hiding behind an allowed extension.
        assert_eq!(
            decode_token_account(&extended(&[
                (EXTENSION_IMMUTABLE_OWNER, &[]),
                (8, &[0u8; 8]),
            ]))
            .unwrap()
            .unsupported_extension,
            Some(8)
        );
        // A truncated TLV is refused rather than skipped.
        let mut truncated = extended(&[]);
        truncated.extend_from_slice(&[7u8, 0]);
        assert!(decode_token_account(&truncated)
            .unwrap()
            .unsupported_extension
            .is_some());
    }

    #[tokio::test]
    async fn a_channel_admits_one_request_at_a_time() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        store
            .put_channel(
                &pc::pubkey_string(&channel),
                seeded(&channel, &config, 5_000, 0),
            )
            .await
            .unwrap();
        let payload = || BatchPayload::Voucher {
            channel_config: config.clone(),
            voucher: voucher(&key, &channel, 1_000),
        };

        let first = handler
            .verify_payment(&header(&requirements, payload()), "0.001")
            .await
            .expect("first request verifies");
        // Without serialization two concurrent requests could both read the
        // watermark, both serve, and only one commit.
        let err = handler
            .verify_payment(&header(&requirements, payload()), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::DUPLICATE_SETTLEMENT
        );

        // Dropping the outcome releases the channel, including on the error and
        // panic paths.
        drop(first);
        handler
            .verify_payment(&header(&requirements, payload()), "0.001")
            .await
            .expect("the channel is free again");
    }

    #[tokio::test]
    async fn a_payload_built_for_other_requirements_is_refused() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        store
            .put_channel(
                &pc::pubkey_string(&channel),
                seeded(&channel, &config, 5_000, 0),
            )
            .await
            .unwrap();

        // A payload whose `accepted` names a cheaper price than the route: the
        // client must not be able to pay one route's price for another's.
        let mut cheaper = requirements.clone();
        cheaper.amount = "1".to_string();
        let payload = BatchPayload::Voucher {
            channel_config: config,
            voucher: voucher(&key, &channel, 1),
        };
        let err = handler
            .verify_payment(&header(&cheaper, payload), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_PAYMENT_REQUIREMENTS
        );
    }

    /// A client-mode refund closes only at the accepted cumulative, needs
    /// the channel's receiver binding to be this server's key unless it
    /// carries the `request_close` retry, and never carries a client-authored
    /// close authorization.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refund_closes_only_at_the_accepted_cumulative_of_a_bound_channel() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        store
            .put_channel(&channel_b58, seeded(&channel, &config, 5_000, 1_000))
            .await
            .unwrap();
        let refund = |cumulative: u64| {
            BatchPayload::Refund(BatchRefund::client(
                config.clone(),
                voucher(&key, &channel, cumulative),
            ))
        };
        let code = |err: Error| {
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string())
        };
        let verify = |payload: BatchPayload| {
            let handler = handler.clone();
            let header = header(&requirements, payload);
            async move { handler.verify_payment(&header, "0.001").await }
        };

        // No binding recorded (a channel opened before bindings): the client
        // must retry with a request_close.
        assert_eq!(
            code(verify(refund(1_000)).await.unwrap_err()),
            codes::INVALID_RECEIVER_BINDING_UNAVAILABLE
        );
        // Bound to another key: not this server's channel to close.
        let stamp = |key: Pubkey| {
            let store = store.clone();
            let channel_b58 = channel_b58.clone();
            async move {
                store
                    .update_channel(
                        &channel_b58,
                        Box::new(move |current| {
                            let mut state = current.unwrap();
                            record_receiver_binding(&mut state, &key);
                            Ok(state)
                        }),
                    )
                    .await
                    .unwrap();
            }
        };
        stamp(Pubkey::new_unique()).await;
        assert_eq!(
            code(verify(refund(1_000)).await.unwrap_err()),
            codes::INVALID_RECEIVER_AUTHORIZER_MISMATCH
        );
        stamp(handler.receiver_authorizer).await;
        // An older watermark: a payer cannot close below what it was served.
        assert_eq!(
            code(verify(refund(900)).await.unwrap_err()),
            codes::INVALID_CLOSE_STATE
        );
        // A close authorization is the server's to add, never the client's.
        let forged = BatchPayload::Refund(BatchRefund {
            close_authorization: Some(
                crate::x402::protocol::schemes::batch_settlement::CloseAuthorization {
                    valid_before: 1,
                    signature: "sig".to_string(),
                },
            ),
            ..BatchRefund::client(config.clone(), voucher(&key, &channel, 1_000))
        });
        assert_eq!(
            code(verify(forged).await.unwrap_err()),
            codes::INVALID_CLOSE_AUTHORIZATION
        );
        // Without the REQUIRED voucher the payload is not a client refund.
        let bare = serde_json::json!({
            "x402Version": 2,
            "accepted": requirements,
            "payload": { "type": "refund", "channelConfig": config, "transaction": "AQID" },
        });
        let bare = encode_json(&bare).unwrap();
        assert_eq!(
            code(handler.verify_payment(&bare, "0.001").await.unwrap_err()),
            codes::INVALID_PAYLOAD_TYPE
        );
        // Positive control: the accepted cumulative on a channel bound to this
        // server passes every refund check and reaches the chain reads (none
        // are served here).
        let err = verify(refund(1_000)).await.unwrap_err().to_string();
        let reached = crate::x402::protocol::schemes::batch_settlement::classify(&err);
        for refused in [
            codes::INVALID_RECEIVER_BINDING_UNAVAILABLE,
            codes::INVALID_RECEIVER_AUTHORIZER_MISMATCH,
            codes::INVALID_CLOSE_STATE,
            codes::INVALID_PAYLOAD_TYPE,
        ] {
            assert_ne!(reached, refused, "{err}");
        }
        assert!(err.contains("settlement ATA"), "{err}");
    }

    /// A cooperative close applies the voucher only above the onchain
    /// watermark, and always pays out with the sealed distribute.
    #[test]
    fn a_cooperative_close_applies_the_voucher_only_above_settled() {
        let (handler, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let signer = pc::parse_pubkey(&config.payer_authorizer).unwrap();
        let program_id = pc::default_program_id();
        let ed25519 = pc::to_address(&pc::parse_pubkey(pc::ED25519_PROGRAM_ID).unwrap());
        let build = |settled: u64| {
            let mut onchain = onchain_channel(&config, &fee_payer, 5_000);
            onchain.settlement.settled = settled;
            handler
                .cooperative_close_instructions(
                    &channel,
                    &onchain,
                    &signer,
                    &voucher(&key, &channel, 3_000),
                    3_000,
                    &requirements.pay_to,
                )
                .unwrap()
        };
        let above = build(1_000);
        assert_eq!(above.len(), 3, "precompile, settle_and_seal, distribute");
        assert_eq!(above[0].program_id, ed25519);
        assert!(above[1..]
            .iter()
            .all(|ix| ix.program_id == pc::to_address(&program_id)));
        let equal = build(3_000);
        assert_eq!(
            equal.len(),
            2,
            "settle_and_seal (has_voucher = 0), distribute"
        );
        assert!(equal.iter().all(|ix| ix.program_id != ed25519));
    }

    /// A refund retried after its cooperative close completed (the response
    /// was lost) gets the saved result back, with no chain read: the channel
    /// is `Distributed` or gone by then and would fail every live check. A
    /// record without a saved close still goes to the chain.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_retried_refund_replays_its_completed_close() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        let mut state = seeded(&channel, &config, 5_000, 1_000);
        record_receiver_binding(&mut state, &handler.receiver_authorizer);
        store.put_channel(&channel_b58, state).await.unwrap();
        let refund = || {
            header(
                &requirements,
                BatchPayload::Refund(BatchRefund::client(
                    config.clone(),
                    voucher(&key, &channel, 1_000),
                )),
            )
        };

        // Control: no saved close, so verification reaches the chain reads
        // (none are served here).
        let err = handler
            .verify_payment(&refund(), "0.001")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("settlement ATA"), "{err}");

        let completed = CompletedClose {
            cumulative: 1_000,
            transaction: "closeSig".to_string(),
            refunded: "4000".to_string(),
        };
        store
            .update_channel(
                &channel_b58,
                Box::new(move |current| {
                    let mut state = current.unwrap();
                    state.sealed = true;
                    record_cooperative_close(&mut state, &completed);
                    Ok(state)
                }),
            )
            .await
            .unwrap();
        let outcome = handler
            .verify_payment(&refund(), "0.001")
            .await
            .expect("a retry of the completed refund verifies");
        let response = handler.settle_payment(outcome).await.unwrap();
        assert!(response.success);
        assert_eq!(response.transaction, "closeSig");
        assert_eq!(response.amount, "4000");
    }

    /// After a failed close submission, a concurrent claim that moved
    /// `settled` up to the voucher triggers one rebuild; a channel that is
    /// distributed or gone has closed; anything else reports the failure.
    #[test]
    fn a_failed_cooperative_close_rebuilds_once_after_a_concurrent_claim() {
        let (handler, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = handler.requirements("0.001").unwrap();
        let (_, config, _) = client(&fee_payer, &requirements);
        let at = |status: u8, settled: u64| {
            let mut channel = onchain_channel(&config, &fee_payer, 5_000);
            channel.status = status;
            channel.settlement.settled = settled;
            channel
        };
        let before = at(CHANNEL_STATUS_OPEN, 1_000);
        let step = |after: Option<Channel>, rebuilt: bool| {
            close_retry_step(&before, after.as_ref(), 3_000, rebuilt)
        };
        // The claim landed at the voucher's cumulative.
        assert_eq!(
            step(Some(at(CHANNEL_STATUS_OPEN, 3_000)), false),
            CloseRetry::Rebuild
        );
        // Only once.
        assert_eq!(
            step(Some(at(CHANNEL_STATUS_OPEN, 3_000)), true),
            CloseRetry::Fail
        );
        // Nothing moved: the failure has another cause.
        assert_eq!(
            step(Some(at(CHANNEL_STATUS_OPEN, 1_000)), false),
            CloseRetry::Fail
        );
        // Settled past the voucher: the refund is behind the chain.
        assert_eq!(
            step(Some(at(CHANNEL_STATUS_OPEN, 4_000)), false),
            CloseRetry::Fail
        );
        // A forced close started meanwhile.
        assert_eq!(
            step(Some(at(CHANNEL_STATUS_CLOSING, 3_000)), false),
            CloseRetry::Fail
        );
        // The close landed although its submission reported an error.
        assert_eq!(
            step(Some(at(CHANNEL_STATUS_DISTRIBUTED, 3_000)), false),
            CloseRetry::Closed
        );
        assert_eq!(step(None, false), CloseRetry::Closed);

        // The rebuilt close against the claimed read drops the voucher, which
        // would no longer raise `settled`.
        let (key, config, channel) = client(&fee_payer, &requirements);
        let rebuilt = handler
            .cooperative_close_instructions(
                &channel,
                &at(CHANNEL_STATUS_OPEN, 3_000),
                &pc::parse_pubkey(&config.payer_authorizer).unwrap(),
                &voucher(&key, &channel, 3_000),
                3_000,
                &requirements.pay_to,
            )
            .unwrap();
        assert_eq!(
            rebuilt.len(),
            2,
            "settle_and_seal (has_voucher = 0), distribute"
        );
    }

    /// The cooperative close fences the record in one transition: refused
    /// while a paid request is reserved or once the watermark moved, then
    /// frozen at the close so no later commit can charge past it.
    #[tokio::test]
    async fn a_cooperative_close_fences_the_record_at_its_voucher() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (_, config, channel) = client(&fee_payer, &requirements);
        let channel_b58 = pc::pubkey_string(&channel);
        let mut state = seeded(&channel, &config, 5_000, 1_000);
        state.pending_setup = Some(PendingSetup {
            payer_signature: "sig".to_string(),
            deposit: 1,
            opens_channel: false,
            expires_at: now_unix() as i64 + 600,
        });
        store.put_channel(&channel_b58, state).await.unwrap();
        let code = |err: Error| {
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string())
        };
        assert_eq!(
            code(
                handler
                    .fence_cooperative_close(&channel_b58, 1_000)
                    .await
                    .unwrap_err()
            ),
            codes::INVALID_CLOSE_STATE,
            "a reserved request blocks the close"
        );
        store
            .update_channel(
                &channel_b58,
                Box::new(|current| {
                    let mut state = current.unwrap();
                    state.pending_setup = None;
                    Ok(state)
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            code(
                handler
                    .fence_cooperative_close(&channel_b58, 900)
                    .await
                    .unwrap_err()
            ),
            codes::INVALID_CLOSE_STATE,
            "the watermark moved since verification"
        );
        handler
            .fence_cooperative_close(&channel_b58, 1_000)
            .await
            .unwrap();
        let state = store.get_channel(&channel_b58).await.unwrap().unwrap();
        assert!(state.close_requested_at.is_some());
        assert_eq!(state.final_cumulative, Some(1_000));
        // A retry of the same close proceeds.
        handler
            .fence_cooperative_close(&channel_b58, 1_000)
            .await
            .unwrap();
    }

    /// The refusals the spec names for requests this server never serves are
    /// answered by code, before any onchain read.
    #[tokio::test]
    async fn partial_refunds_and_server_mode_requests_are_refused_by_code() {
        let (handler, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);

        let partial = BatchPayload::Refund(BatchRefund {
            amount: Some("1500".to_string()),
            ..BatchRefund::client(config.clone(), voucher(&key, &channel, 1_000))
        });
        let err = handler
            .verify_payment(&header(&requirements, partial), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_CLOSE_AMOUNT_UNSUPPORTED
        );

        // A channel config asking for server mode describes a channel whose
        // voucher signer would be the operator; this server never offers one.
        let mut delegated = config.clone();
        delegated.voucher_signer = Some("server".to_string());
        let payload = BatchPayload::Voucher {
            channel_config: delegated,
            voucher: voucher(&key, &channel, 1_000),
        };
        let err = handler
            .verify_payment(&header(&requirements, payload), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_CHANNEL_STATE
        );

        // A server-mode deposit (payer proof, no voucher) parses and is refused
        // by type as well, rather than dying in deserialization.
        let proof = crate::x402::protocol::schemes::batch_settlement::BatchAuthorization {
            kind: "proof".to_string(),
            channel_id: pc::pubkey_string(&channel),
            payer: pc::pubkey_string(&Pubkey::from(key.verifying_key().to_bytes())),
            request_id: "req-1".to_string(),
            authorized_amount: requirements.amount.clone(),
            expires_at: i64::MAX,
            signature: "sig".to_string(),
        };
        let payload = BatchPayload::Deposit {
            channel_config: config.clone(),
            voucher: None,
            deposit: crate::x402::protocol::schemes::batch_settlement::BatchDeposit {
                amount: "100000".to_string(),
                transaction: "b64".to_string(),
            },
            authorization: Some(proof.clone()),
        };
        let err = handler
            .verify_payment(&header(&requirements, payload), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_PAYLOAD_TYPE
        );

        // And the server-mode steady-state payload is refused by type.
        let payload = BatchPayload::Authorization {
            channel_config: config,
            authorization: proof,
        };
        let err = handler
            .verify_payment(&header(&requirements, payload), "0.001")
            .await
            .unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&err.to_string()),
            codes::INVALID_PAYLOAD_TYPE
        );
    }

    /// A payer's forced close racing a request already in its handler: the
    /// finalizer must not seal at the committed watermark while that charge
    /// is outstanding, and once committed the higher voucher is what seals.
    #[tokio::test]
    async fn closing_during_a_handler_keeps_its_charge_redeemable() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&store, &handler, &fee_payer, 2_000).await;

        // The request reserves its authorization and its handler starts.
        let BatchAccess::Serve(outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .unwrap()
        else {
            panic!("a fresh authorization must be served");
        };
        let channel_id = outcome.channel_id.clone();
        let now = now_unix() as i64;

        // The payer's request_close lands onchain meanwhile. The finalizer
        // records the close and chooses its plan: with the handler still
        // running, sealing has to wait, and the record stays open.
        let (plan, state) = handler
            .plan_close(&channel_id, 1_700_000_000, 0, false, now)
            .await
            .unwrap()
            .expect("known channel");
        assert!(state.close_requested_at.is_some());
        assert_eq!(plan, GraceSealPlan::InFlight);
        assert_eq!(
            state.final_cumulative, None,
            "a deferred seal fences nothing"
        );
        // Past the deadline the request can no longer be applied onchain, but
        // the finalizer still does not seal underneath it.
        assert_eq!(
            grace_seal_plan(&state, 0, true, now),
            GraceSealPlan::InFlight
        );

        // From here no replica may start another charge on the channel, even
        // one whose verification read the record before the close was marked.
        let authorization = handler.authorization_of(&outcome).unwrap();
        let refused = handler.reserve(&outcome, &authorization).await.unwrap_err();
        assert_eq!(
            crate::x402::protocol::schemes::batch_settlement::classify(&refused.to_string()),
            codes::INVALID_CHANNEL_CLOSING
        );

        // The handler succeeds and its charge commits at 3000.
        handler.mark_handler_succeeded(&outcome).await.unwrap();
        handler.finish_commit(&outcome).await.expect("commits");
        drop(outcome);
        let state = store.get_channel(&channel_id).await.unwrap().unwrap();
        assert_eq!(state.cumulative, 3_000);

        // Now the finalizer seals with the 3000 voucher, not the 2000 it saw
        // while the request was in flight, and fences the record there.
        let (plan, state) = handler
            .plan_close(&channel_id, 1_700_000_000, 0, false, now)
            .await
            .unwrap()
            .expect("known channel");
        match plan {
            GraceSealPlan::Apply {
                cumulative,
                signature,
                ..
            } => {
                assert_eq!(cumulative, 3_000);
                assert_eq!(
                    Some(signature.as_str()),
                    state.highest_voucher_signature.as_deref()
                );
            }
            other => panic!("expected the committed voucher to be applied, got {other:?}"),
        }
        assert_eq!(state.final_cumulative, Some(3_000));
        // Once the chain already carries that watermark there is nothing to
        // apply early; the permissionless seal after the grace period suffices.
        assert_eq!(
            grace_seal_plan(&state, 3_000, false, now),
            GraceSealPlan::NothingToApply
        );
        // And with nothing in flight past the deadline, the frozen watermark is
        // sealed permissionlessly.
        assert_eq!(
            grace_seal_plan(&state, 3_000, true, now),
            GraceSealPlan::SealFrozen
        );
    }

    /// A store whose next mutation parks until released, standing in for a
    /// replica whose commit call stalls while its reservation lease runs out
    /// and the finalizer passes. Every other call goes straight through.
    struct PausingStore {
        inner: Arc<MemoryChannelStore>,
        pause_next: std::sync::atomic::AtomicBool,
        gate: tokio::sync::Notify,
    }

    impl PausingStore {
        fn new(inner: Arc<MemoryChannelStore>) -> Self {
            Self {
                inner,
                pause_next: std::sync::atomic::AtomicBool::new(false),
                gate: tokio::sync::Notify::new(),
            }
        }

        fn pause_next_mutation(&self) {
            self.pause_next
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn release(&self) {
            self.gate.notify_one();
        }
    }

    use crate::core::store::StoreError;
    use std::future::Future;
    use std::pin::Pin;

    type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

    impl ChannelStore for PausingStore {
        fn list_channels(&self) -> StoreFuture<'_, Vec<ChannelState>> {
            self.inner.list_channels()
        }
        fn list_channel_ids(&self) -> StoreFuture<'_, Vec<String>> {
            self.inner.list_channel_ids()
        }
        fn get_channel(&self, channel_id: &str) -> StoreFuture<'_, Option<ChannelState>> {
            self.inner.get_channel(channel_id)
        }
        fn put_channel(&self, channel_id: &str, state: ChannelState) -> StoreFuture<'_, ()> {
            self.inner.put_channel(channel_id, state)
        }
        fn delete_channel(&self, channel_id: &str) -> StoreFuture<'_, ()> {
            self.inner.delete_channel(channel_id)
        }
        fn delete_channel_if(
            &self,
            channel_id: &str,
            approve: crate::core::store::ChannelPredicate,
        ) -> StoreFuture<'_, bool> {
            self.inner.delete_channel_if(channel_id, approve)
        }
        fn update_channel(
            &self,
            channel_id: &str,
            updater: Box<
                dyn FnOnce(Option<ChannelState>) -> Result<ChannelState, StoreError> + Send,
            >,
        ) -> StoreFuture<'_, ChannelState> {
            self.inner.update_channel(channel_id, updater)
        }
        fn read_channel(
            &self,
            channel_id: &str,
            reader: Box<dyn FnOnce(Option<&ChannelState>) -> Result<(), StoreError> + Send>,
        ) -> StoreFuture<'_, ()> {
            self.inner.read_channel(channel_id, reader)
        }
        fn mutate_channel(
            &self,
            channel_id: &str,
            seed: Option<ChannelState>,
            mutator: Box<dyn FnOnce(&mut ChannelState) -> Result<(), StoreError> + Send>,
        ) -> StoreFuture<'_, ()> {
            let channel_id = channel_id.to_string();
            let paused = self
                .pause_next
                .swap(false, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                if paused {
                    self.gate.notified().await;
                }
                self.inner.mutate_channel(&channel_id, seed, mutator).await
            })
        }
        fn touch_channel_lifecycle(
            &self,
            channel_id: &str,
            lifecycle: crate::core::store::ChannelLifecycle,
        ) -> StoreFuture<'_, ChannelState> {
            self.inner.touch_channel_lifecycle(channel_id, lifecycle)
        }
        fn advance_cumulative(
            &self,
            channel_id: &str,
            expected: u64,
            new: u64,
        ) -> StoreFuture<'_, bool> {
            self.inner.advance_cumulative(channel_id, expected, new)
        }
        fn update_deposit(&self, channel_id: &str, new_deposit: u64) -> StoreFuture<'_, ()> {
            self.inner.update_deposit(channel_id, new_deposit)
        }
        fn mark_sealed(&self, channel_id: &str) -> StoreFuture<'_, ()> {
            self.inner.mark_sealed(channel_id)
        }
        fn mark_finalized(&self, channel_id: &str) -> StoreFuture<'_, ()> {
            self.inner.mark_finalized(channel_id)
        }
    }

    /// The interleaving a timestamp check cannot close: a commit's store call
    /// stalls, its reservation lease runs out meanwhile, and the finalizer
    /// passes, finds only a dead lease, and chooses the 2000 voucher. The
    /// parked commit then resumes with the `now` it captured before the stall.
    /// Because choosing fences the record in the same transition, that commit
    /// is refused rather than recording an unredeemable 3000. (The other
    /// order — commit first, then the pass — includes the 3000 voucher; see
    /// `closing_during_a_handler_keeps_its_charge_redeemable`.)
    #[tokio::test]
    async fn a_commit_delayed_across_its_lease_expiry_is_fenced_out_of_the_seal() {
        let inner = Arc::new(MemoryChannelStore::new());
        let store = Arc::new(PausingStore::new(inner.clone()));
        let (handler, fee_payer) = handler(store.clone());
        let (_, request) = paid_channel(&inner, &handler, &fee_payer, 2_000).await;
        let BatchAccess::Serve(outcome) = handler
            .verify_and_reserve_payment(&request, "0.001")
            .await
            .unwrap()
        else {
            panic!("a fresh authorization must be served");
        };
        let channel_id = outcome.channel_id.clone();
        handler.mark_handler_succeeded(&outcome).await.unwrap();

        // The commit reaches the store and parks there, `now` already taken.
        store.pause_next_mutation();
        let mut commit = std::pin::pin!(handler.finish_commit(&outcome));
        let parked = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(commit.as_mut().poll(cx).is_pending())
        })
        .await;
        assert!(parked, "the commit must be parked at its store call");

        // Wall-clock passes while it is parked: the reservation lease dies.
        // (The seeded 2000 watermark gets the voucher signature a real commit
        // would have left, so the finalizer has something to apply.)
        let now = now_unix() as i64;
        inner
            .update_channel(
                &channel_id,
                Box::new(move |current| {
                    let mut state = current.expect("known channel");
                    for delivery in &mut state.pending_deliveries {
                        delivery.expires_at = now - 1;
                    }
                    state.highest_voucher_signature = Some("sig-2000".to_string());
                    Ok(state)
                }),
            )
            .await
            .unwrap();

        // The payer's request_close has landed; the finalizer's pass sees a
        // dead lease, chooses the committed 2000 voucher, and fences there.
        let (plan, state) = handler
            .plan_close(&channel_id, now - 30, 0, false, now)
            .await
            .unwrap()
            .expect("known channel");
        assert!(
            matches!(
                plan,
                GraceSealPlan::Apply {
                    cumulative: 2_000,
                    ..
                }
            ),
            "{plan:?}"
        );
        assert_eq!(state.final_cumulative, Some(2_000));

        // The parked commit resumes and is refused: nothing lands above the
        // amount the seal carries, however stale its timestamp.
        store.release();
        let refused = commit.await.expect_err("a fenced commit is refused");
        assert!(refused.to_string().contains("final watermark"), "{refused}");
        let state = inner.get_channel(&channel_id).await.unwrap().unwrap();
        assert_eq!(state.cumulative, 2_000, "the refused commit wrote nothing");
        assert_eq!(state.final_cumulative, Some(2_000));
    }

    /// A replica that crashed after reserving leaves a reservation nobody else
    /// can release. Once its lease is dead it must not hold the seal hostage:
    /// past the grace deadline the channel is sealed at the frozen watermark,
    /// and before it the committed voucher is applied. The commit side agrees:
    /// once the finalizer has chosen, the record is fenced and a late commit
    /// is refused, so the seal never strands one.
    #[test]
    fn a_dead_reservation_does_not_block_the_seal() {
        let (handler, fee_payer) = handler(Arc::new(MemoryChannelStore::new()));
        let requirements = handler.requirements("0.001").unwrap();
        let (_, config, channel) = client(&fee_payer, &requirements);
        let now = 1_700_000_000_i64;
        let reservation =
            |expires_at: i64, handler_succeeded: bool| crate::core::store::PendingDelivery {
                delivery_id: "access:test:3000".to_string(),
                amount: 1_000,
                sequence: 1,
                expires_at,
                request_fingerprint: Some("digest".to_string()),
                handler_succeeded,
            };
        let mut state = seeded(&channel, &config, 5_000, 2_000);
        state.highest_voucher_signature = Some("sig-2000".to_string());

        // A live lease blocks on both sides of the deadline.
        state.pending_deliveries = vec![reservation(now + 60, false)];
        assert_eq!(
            grace_seal_plan(&state, 0, false, now),
            GraceSealPlan::InFlight
        );
        assert_eq!(
            grace_seal_plan(&state, 0, true, now),
            GraceSealPlan::InFlight
        );

        // A dead lease whose handler never reported is gone for good: apply
        // the committed voucher early, or seal frozen once the deadline passed.
        state.pending_deliveries = vec![reservation(now - 1, false)];
        assert!(matches!(
            grace_seal_plan(&state, 0, false, now),
            GraceSealPlan::Apply {
                cumulative: 2_000,
                ..
            }
        ));
        assert_eq!(
            grace_seal_plan(&state, 0, true, now),
            GraceSealPlan::SealFrozen
        );

        // A dead lease is gone whether or not its handler reported success:
        // the commit side refuses it (below), so waiting on it would only hold
        // the seal for a charge that can never be written.
        state.pending_deliveries = vec![reservation(now - 1, true)];
        assert!(matches!(
            grace_seal_plan(&state, 0, false, now),
            GraceSealPlan::Apply {
                cumulative: 2_000,
                ..
            }
        ));
        assert_eq!(
            grace_seal_plan(&state, 0, true, now),
            GraceSealPlan::SealFrozen
        );

        // Once the finalizer has chosen to seal, that dead-lease request can
        // no longer land its charge: the record is fenced at the choice.
        state.close_requested_at = Some(now as u64);
        state.freeze_watermark_at(2_000);
        let refused = state
            .commit_authorization(
                &ReservationToken::for_pending(&state, "access:test:3000", "digest", 3_000),
                "sig-3000",
                0,
                now,
                |_| None,
            )
            .unwrap_err();
        assert!(refused.to_string().contains("final watermark"), "{refused}");
        assert_eq!(state.cumulative, 2_000, "a refused commit writes nothing");
        // Merely closing, with no choice made yet, a commit still lands — even
        // from a dead lease; the next pass will include it.
        state.final_cumulative = None;
        state
            .commit_authorization(
                &ReservationToken::for_pending(&state, "access:test:3000", "digest", 3_000),
                "sig-3000",
                0,
                now,
                |_| None,
            )
            .expect("an unfenced closing channel still commits");
        assert_eq!(state.cumulative, 3_000);
        // And never under a landed seal, however live the lease. (A replay of
        // the charge already committed above stays idempotent, so this is a
        // new authorization.)
        state.pending_deliveries = vec![crate::core::store::PendingDelivery {
            delivery_id: "access:test:4000".to_string(),
            ..reservation(now + 60, true)
        }];
        state.sealed = true;
        let refused = state
            .commit_authorization(
                &ReservationToken::for_pending(&state, "access:test:4000", "digest", 4_000),
                "sig-4000",
                0,
                now,
                |_| None,
            )
            .unwrap_err();
        assert!(refused.to_string().contains("sealed"), "{refused}");
        state.sealed = false;
        state.close_requested_at = None;

        // A dead opening setup is likewise not waited for.
        state.pending_deliveries.clear();
        state.pending_setup = Some(PendingSetup {
            payer_signature: "sig".to_string(),
            deposit: 5_000,
            opens_channel: true,
            expires_at: now - 1,
        });
        assert_eq!(
            grace_seal_plan(&state, 0, true, now),
            GraceSealPlan::SealFrozen
        );
    }

    #[test]
    fn payment_headers_must_name_this_scheme() {
        let (handler, _) = handler(Arc::new(MemoryChannelStore::new()));
        let mut requirements = handler.requirements("0.001").unwrap();
        requirements.scheme = "exact".to_string();
        let payload = BatchPayload::Deposit {
            channel_config: BatchChannelConfig {
                payer: PAY_TO.to_string(),
                payer_authorizer: PAY_TO.to_string(),
                receiver: PAY_TO.to_string(),
                receiver_authorizer: None,
                token: requirements.asset.clone(),
                withdraw_delay: 3600,
                salt: "1".to_string(),
                open_slot: 1,
                voucher_signer: None,
            },
            voucher: Some(BatchVoucher {
                channel_id: PAY_TO.to_string(),
                max_claimable_amount: "1".to_string(),
                expires_at: 0,
                signature: "sig".to_string(),
            }),
            deposit: BatchDeposit {
                amount: "1".to_string(),
                transaction: "b64".to_string(),
            },
            authorization: None,
        };
        let err = handler
            .parse_payment(&header(&requirements, payload))
            .unwrap_err();
        assert!(matches!(err, Error::InvalidPayloadType(scheme) if scheme == "exact"));
    }

    #[test]
    fn settlement_headers_round_trip_the_payment_response() {
        let (handler, _) = handler(Arc::new(MemoryChannelStore::new()));
        let response = BatchSettlementResponse {
            success: true,
            error_reason: None,
            payer: Some(PAY_TO.to_string()),
            transaction: String::new(),
            network: handler.network(),
            amount: String::new(),
            extra: Some(BatchSettlementExtra {
                commitment_id: Some("chan:5000".to_string()),
                charged_amount: Some("1000".to_string()),
                channel_state: None,
                voucher: None,
            }),
        };
        let (name, value) = handler.settlement_header(&response).unwrap();
        assert_eq!(name, PAYMENT_RESPONSE_HEADER);
        let bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, value).unwrap();
        let back: BatchSettlementResponse = serde_json::from_slice(&bytes).unwrap();
        assert!(back.success);
        assert_eq!(
            back.extra.unwrap().commitment_id.as_deref(),
            Some("chan:5000")
        );
    }

    #[tokio::test]
    async fn a_corrective_challenge_proves_what_it_claims_to_have_charged() {
        let store = Arc::new(MemoryChannelStore::new());
        let (handler, fee_payer) = handler(store.clone());
        let requirements = handler.requirements("0.001").unwrap();
        let (key, config, channel) = client(&fee_payer, &requirements);
        let held = voucher(&key, &channel, 3_000);
        let mut state = seeded(&channel, &config, 5_000, 3_000);
        state.highest_voucher_signature = Some(held.signature.clone());
        state.highest_voucher_expires_at = Some(VOUCHER_EXPIRES_AT);
        store
            .put_channel(&pc::pubkey_string(&channel), state)
            .await
            .unwrap();

        let envelope = handler
            .corrective_challenge("0.001", &pc::pubkey_string(&channel), None)
            .await
            .expect("corrective challenge builds");
        assert_eq!(
            envelope.error.as_deref(),
            Some(codes::INVALID_CUMULATIVE_AMOUNT_MISMATCH)
        );
        let extra = &envelope.accepts[0].extra;
        let snapshot = extra.channel_state.as_ref().expect("snapshot present");
        assert_eq!(snapshot.charged_cumulative_amount.as_deref(), Some("3000"));
        // The proof is the client's own signature at that amount, so the client
        // can verify the server is not inflating the base it will sign from.
        let proof = extra.voucher_state.as_ref().expect("proof present");
        assert_eq!(proof.signed_max_claimable, "3000");
        assert_eq!(proof.signature, held.signature);
        crate::x402::protocol::schemes::batch_settlement::check_corrective_voucher_state(
            proof,
            &pc::pubkey_string(&channel),
            &config.payer_authorizer,
            3_000,
        )
        .expect("the client accepts the proof");
    }
}
