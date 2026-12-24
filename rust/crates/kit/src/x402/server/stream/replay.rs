//! Replaying paid units to the wallet that paid for them.
//!
//! [`ReplayLedger`] remembers, per stream, how many chunks were paid and until
//! when they may be had again. A client resumes a stream by naming it and
//! proving, with a `sign-in-with-x` signature over a fresh challenge, that it
//! holds the paying wallet: a receipt alone is only a string that anyone may
//! have copied.
//!
//! A stream has one connection at a time. [`ReplayLease`] is that connection's
//! hold on the entry, released on every way out of the stream by its `Drop`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use url::Url;

use crate::x402::protocol::stream::{
    OfferedRequirements, ReplayGrant, ReplayWindow, ResumeTarget, StreamId, CHUNK_NUMBER_MAX,
};
use crate::x402::siwx::{
    parse_siwx_header, validate_siwx_message, verify_siwx_payload, SiwxExtension,
    SiwxExtensionInfo, SiwxMessageValidationOptions, SupportedChain,
};
use crate::x402::Error;

/// Streams one ledger remembers. Each entry is about a kilobyte, so this is
/// some ten megabytes. A stream past it still plays; it is not replayable, and
/// its receipts say so by granting nothing.
pub const REPLAYABLE_STREAMS_MAX: usize = 10_000;

/// Longest a wallet proof is good for, from the challenge it signs (the
/// `sign-in-with-x` default).
const PROOF_AGE_MAX: Duration = Duration::from_secs(5 * 60);

/// Largest `SIGN-IN-WITH-X` header decoded. A proof is about 600 bytes.
const PROOF_HEADER_BYTES_MAX: usize = 8 * 1024;

/// Proofs one stream accepts within [`PROOF_AGE_MAX`]: each is remembered that
/// long so it works once, and a listener does not resume more often.
const PROOFS_PER_STREAM_MAX: usize = 64;

/// Random bytes in a challenge's nonce.
const NONCE_BYTES: usize = 16;

/// Sign-In With Solana message version.
const SIWS_VERSION: &str = "1";

/// Why a stream is not resumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeRefusal {
    /// The proof is not from the wallet that paid, or was used before.
    Unauthorized,
    /// Unknown stream, or its replay window has passed.
    Gone,
    /// The stream still has a connection.
    Conflict,
    /// The position is past what was paid for.
    OutOfRange,
}

/// A wallet that signed a current challenge for this resource. Only
/// [`ReplayLedger::authenticate`] constructs one, and resuming consumes it.
#[derive(Debug)]
pub struct WalletProof {
    address: String,
    chain_id: String,
    nonce: String,
}

fn rfc3339(unix_seconds: u64) -> Result<String, Error> {
    let seconds = i64::try_from(unix_seconds).map_err(|e| Error::Other(e.to_string()))?;
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|e| Error::Other(e.to_string()))?
        .format(&Rfc3339)
        .map_err(|e| Error::Other(e.to_string()))
}

/// Tells the time, in Unix seconds. One clock dates challenges, proofs and
/// replay windows, so they agree, and tests can move it.
pub(crate) type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

fn system_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is past 1970")
        .as_secs()
}

/// What a stream is bound to at open.
#[derive(Debug, Clone)]
pub struct Purchase {
    /// The paying wallet.
    pub payer: String,
    /// The requirements chunk 1 was paid against.
    pub accepted: OfferedRequirements,
    /// The resource URL.
    pub resource: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Connection {
    Open,
    None,
}

struct Entry {
    purchase: Purchase,
    chunks: u64,
    /// Unix seconds; not looked at while a connection is open.
    expires_at: u64,
    connection: Connection,
    /// Nonces used to resume this stream, with when each stops being valid.
    used_nonces: Vec<(String, u64)>,
}

/// The paid chunks of one route's streams, in memory: like the stream
/// registry, correct for one replica or for sticky routing.
pub struct ReplayLedger {
    window: ReplayWindow,
    units_per_chunk: u64,
    clock: Clock,
    entries: Mutex<HashMap<StreamId, Entry>>,
}

/// A stream about to be resumed.
pub struct Resumable {
    /// What it was bound to at open.
    pub purchase: Purchase,
    /// The last chunk paid.
    pub chunk: u64,
    /// This connection's hold on the stream.
    pub lease: ReplayLease,
}

impl ReplayLedger {
    /// A ledger for streams of `units_per_chunk`, replayable for `window`.
    pub fn new(window: ReplayWindow, units_per_chunk: u64) -> Arc<Self> {
        Self::with_clock(window, units_per_chunk, Arc::new(system_clock))
    }

    pub(crate) fn with_clock(
        window: ReplayWindow,
        units_per_chunk: u64,
        clock: Clock,
    ) -> Arc<Self> {
        assert!(units_per_chunk > 0, "StreamConfig rejects empty chunks");
        Arc::new(Self {
            window,
            units_per_chunk,
            clock,
            entries: Mutex::new(HashMap::new()),
        })
    }

    /// The `extensions` value of a 402 whose stream can be resumed: a fresh
    /// `sign-in-with-x` challenge for `resource`.
    pub fn challenge(&self, resource: &str, network: &str) -> Result<Value, Error> {
        let url = Url::parse(resource)
            .map_err(|e| Error::Other(format!("resource {resource:?}: {e}")))?;
        let domain = url
            .host_str()
            .ok_or_else(|| Error::Other("a resource without a host".into()))?;
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|e| Error::Other(format!("nonce entropy: {e}")))?;
        let now = (self.clock)();
        let info = SiwxExtensionInfo {
            domain: domain.to_string(),
            uri: resource.to_string(),
            statement: None,
            version: SIWS_VERSION.to_string(),
            nonce: nonce.iter().map(|byte| format!("{byte:02x}")).collect(),
            issued_at: rfc3339(now)?,
            expiration_time: Some(rfc3339(now + PROOF_AGE_MAX.as_secs())?),
            not_before: None,
            request_id: None,
            resources: None,
        };
        SiwxExtension::new(info, vec![SupportedChain::solana(network)]).as_extensions_value()
    }

    /// Verify a `SIGN-IN-WITH-X` header against the resource it was sent to.
    pub fn authenticate(&self, header: &str, resource: &str) -> Result<WalletProof, Error> {
        if header.len() > PROOF_HEADER_BYTES_MAX {
            return Err(Error::Other("wallet proof too large".into()));
        }
        let payload = parse_siwx_header(header)?;
        let options = SiwxMessageValidationOptions {
            now: UNIX_EPOCH + Duration::from_secs((self.clock)()),
            max_age: PROOF_AGE_MAX,
            expected_nonce: None,
        };
        validate_siwx_message(&payload, resource, &options)?;
        if !verify_siwx_payload(&payload)? {
            return Err(Error::Other("siwx_invalid_signature".into()));
        }
        Ok(WalletProof {
            address: payload.address,
            chain_id: payload.chain_id,
            nonce: payload.nonce,
        })
    }

    /// Start recording a new stream. `None` when the ledger is full.
    pub(super) fn begin(
        self: &Arc<Self>,
        id: &StreamId,
        purchase: Purchase,
    ) -> Option<ReplayLease> {
        let now = (self.clock)();
        let mut entries = self.lock();
        if entries.len() >= REPLAYABLE_STREAMS_MAX {
            entries.retain(|_, entry| entry.is_kept(now));
        }
        if entries.len() >= REPLAYABLE_STREAMS_MAX {
            tracing::warn!("replay ledger full; this stream will not be replayable");
            return None;
        }
        let entry = Entry {
            purchase,
            chunks: 0,
            expires_at: 0,
            connection: Connection::Open,
            used_nonces: Vec::new(),
        };
        let previous = entries.insert(id.clone(), entry);
        assert!(previous.is_none(), "stream id collision");
        Some(self.lease(id))
    }

    /// Take a paid stream up again. Checks and the hold on the stream are one
    /// step: two connections never both resume it.
    pub fn resume(
        self: &Arc<Self>,
        target: &ResumeTarget,
        resource: &str,
        proof: WalletProof,
    ) -> Result<Resumable, ResumeRefusal> {
        let now = (self.clock)();
        let mut entries = self.lock();
        entries.retain(|_, entry| entry.is_kept(now));
        let entry = entries.get_mut(&target.id).ok_or(ResumeRefusal::Gone)?;
        if entry.purchase.resource.as_deref() != Some(resource) {
            return Err(ResumeRefusal::Gone);
        }
        if entry.purchase.payer != proof.address
            || entry.purchase.accepted.network != proof.chain_id
        {
            return Err(ResumeRefusal::Unauthorized);
        }
        entry.use_nonce(proof.nonce, now)?;
        if entry.connection == Connection::Open {
            return Err(ResumeRefusal::Conflict);
        }
        assert!(entry.chunks > 0, "an unpaid stream is not kept");
        if target.from > entry.chunks * self.units_per_chunk {
            return Err(ResumeRefusal::OutOfRange);
        }
        entry.connection = Connection::Open;
        Ok(Resumable {
            purchase: entry.purchase.clone(),
            chunk: entry.chunks,
            lease: self.lease(&target.id),
        })
    }

    fn lease(self: &Arc<Self>, id: &StreamId) -> ReplayLease {
        ReplayLease {
            ledger: self.clone(),
            id: id.clone(),
            has_bought: false,
        }
    }

    /// When a replay window starting now ends.
    fn window_end(&self) -> u64 {
        (self.clock)() + self.window.seconds()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<StreamId, Entry>> {
        // Every transition is a handful of assignments that cannot panic half
        // way, so a poisoned map is still sound.
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Entry {
    fn is_kept(&self, now: u64) -> bool {
        self.connection == Connection::Open || now < self.expires_at
    }

    /// Accept `nonce` once.
    fn use_nonce(&mut self, nonce: String, now: u64) -> Result<(), ResumeRefusal> {
        self.used_nonces.retain(|(_, until)| now <= *until);
        let is_used = self.used_nonces.iter().any(|(used, _)| *used == nonce);
        if is_used || self.used_nonces.len() >= PROOFS_PER_STREAM_MAX {
            return Err(ResumeRefusal::Unauthorized);
        }
        self.used_nonces
            .push((nonce, now + PROOF_AGE_MAX.as_secs()));
        Ok(())
    }
}

/// One connection's hold on a replayable stream.
pub struct ReplayLease {
    ledger: Arc<ReplayLedger>,
    id: StreamId,
    has_bought: bool,
}

impl ReplayLease {
    /// The next chunk was paid. Returns the replay to put on its receipt.
    pub(super) fn record_chunk(&mut self) -> ReplayGrant {
        self.has_bought = true;
        let expires_at = self.ledger.window_end();
        let mut entries = self.ledger.lock();
        let entry = entries.get_mut(&self.id).expect("a held entry is kept");
        entry.chunks += 1;
        assert!(entry.chunks <= CHUNK_NUMBER_MAX);
        entry.expires_at = expires_at;
        self.grant(entry)
    }

    /// The replay granted so far.
    pub(super) fn current(&self) -> ReplayGrant {
        let entries = self.ledger.lock();
        self.grant(entries.get(&self.id).expect("a held entry is kept"))
    }

    fn grant(&self, entry: &Entry) -> ReplayGrant {
        ReplayGrant {
            id: self.id.clone(),
            units: entry.chunks * self.ledger.units_per_chunk,
            expires_at: entry.expires_at,
        }
    }
}

/// The connection is over. The window runs from here when it bought anything,
/// so a listener who paused has all of it; a replay on its own extends nothing.
impl Drop for ReplayLease {
    fn drop(&mut self) {
        let window_end = self.ledger.window_end();
        let mut entries = self.ledger.lock();
        let Some(entry) = entries.get_mut(&self.id) else {
            return;
        };
        entry.connection = Connection::None;
        if self.has_bought {
            entry.expires_at = window_end;
        }
        if entry.chunks == 0 {
            entries.remove(&self.id);
        }
    }
}

#[cfg(test)]
#[path = "replay_tests.rs"]
pub(crate) mod tests;
