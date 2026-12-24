//! Server side of x402 metered streaming (`specs/transports-v2/streaming.md`).
//!
//! A stream is a sequence of ordinary x402 payments, one per chunk of output:
//!
//! - [`ChunkScheme`] adapts one payment scheme to chunk payments (verify a
//!   refill, settle a closed chunk, cancel an unused one). [`BatchChunkScheme`]
//!   implements it for client-signed `batch-settlement` vouchers.
//! - [`StreamRegistry`] holds every open stream's state and claims `(id,
//!   chunk)` atomically, so two refills for one chunk never both verify.
//! - [`MeteredStream`] is the per-stream state machine the producer drives:
//!   it counts units, closes and settles chunks, offers refills, pauses at a
//!   chunk boundary until the refill is granted, and writes the SSE frames.
//! - [`handle_refill`] validates and processes one refill request in the
//!   spec's order, without ever invoking the application.
//! - [`ReplayLedger`] lets the paying wallet have paid units again, free, and
//!   carry on from there (a proposal, not yet in the x402 specification).
//!
//! Only the `authorization` payment flow is implemented: verify a chunk on
//! refill, deliver it, settle when it closes. `upfront` and `escrow` schemes
//! are refused when a stream is opened.

mod batch;
mod controller;
mod refill;
mod registry;
mod replay;
mod scheme;
#[cfg(test)]
mod test_support;
#[cfg(test)]
pub(crate) use replay::tests as replay_tests;

pub use batch::BatchChunkScheme;
pub use controller::{MeteredStream, SendStatus, StreamOpen, StreamReopen};
pub use refill::{handle_refill, RefillRequest};
pub use registry::{
    ClaimResult, InMemoryStreamRegistry, Registration, RegistryState, Resolution, Snapshot,
    StreamRegistry, MAX_OPEN_STREAMS,
};
pub use replay::{
    Purchase, ReplayLease, ReplayLedger, Resumable, ResumeRefusal, WalletProof,
    REPLAYABLE_STREAMS_MAX,
};
pub use scheme::{ChunkRejection, ChunkScheme, ChunkSettlement, PaymentInspection, VerifiedChunk};

use std::time::Duration;

use crate::x402::protocol::stream::{
    OpenStreamOffer, ReplayWindow, StreamOffer, UNITS_PER_CHUNK_MAX,
};
use crate::x402::Error;

/// Seconds a paused stream waits for a refill by default (the TypeScript
/// reference's default).
pub const DEFAULT_REFILL_TIMEOUT: Duration = Duration::from_secs(60);

/// Interval between `: keepalive` comments while paused (the TypeScript
/// reference's default; proxies commonly drop idle connections after 30 s+).
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Paused streams one payer may hold at once (the TypeScript reference's
/// default), so one payer cannot pin unbounded server state.
pub const DEFAULT_MAX_PAUSED_PER_PAYER: u32 = 10;

/// Longest refill timeout a route may configure: past this a paused stream is
/// indistinguishable from a leaked one.
pub const REFILL_TIMEOUT_MAX: Duration = Duration::from_secs(600);

/// How a route meters and sells its stream. Built only through
/// [`StreamConfig::new`], which enforces the spec's field rules.
#[derive(Debug, Clone)]
pub struct StreamConfig {
    unit: Option<String>,
    units_per_chunk: u64,
    max_chunks: Option<u64>,
    refill_at: Option<u64>,
    refill_timeout: Duration,
    keepalive_interval: Duration,
    max_paused_per_payer: u32,
    replay: Option<ReplayWindow>,
}

impl StreamConfig {
    /// A stream of `units_per_chunk` units per chunk. `refill_at` enables
    /// prefetch: the current chunk settles and the next is offered once that
    /// many of its units are delivered.
    pub fn new(
        unit: Option<String>,
        units_per_chunk: u64,
        max_chunks: Option<u64>,
        refill_at: Option<u64>,
    ) -> Result<Self, Error> {
        if units_per_chunk == 0 || units_per_chunk > UNITS_PER_CHUNK_MAX {
            return Err(Error::Other("unitsPerChunk out of range".into()));
        }
        // The same validation a client applies to the advertised offer.
        let config = Self {
            unit,
            units_per_chunk,
            max_chunks,
            // A single-chunk stream has nothing to prefetch.
            refill_at: refill_at.filter(|_| max_chunks != Some(1)),
            refill_timeout: DEFAULT_REFILL_TIMEOUT,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            max_paused_per_payer: DEFAULT_MAX_PAUSED_PER_PAYER,
            replay: None,
        };
        config.open_offer()?;
        Ok(config)
    }

    /// Override how long a paused stream waits for its refill.
    pub fn with_refill_timeout(mut self, timeout: Duration) -> Result<Self, Error> {
        if timeout.is_zero() || timeout > REFILL_TIMEOUT_MAX {
            return Err(Error::Other("refill timeout out of range".into()));
        }
        self.refill_timeout = timeout;
        Ok(self)
    }

    /// Override the keepalive interval while paused.
    pub fn with_keepalive_interval(mut self, interval: Duration) -> Result<Self, Error> {
        if interval.is_zero() || interval > REFILL_TIMEOUT_MAX {
            return Err(Error::Other("keepalive interval out of range".into()));
        }
        self.keepalive_interval = interval;
        Ok(self)
    }

    /// Let the paying wallet have paid units again for `window` after the
    /// connection that bought them ends.
    ///
    /// The producer must then start at [`MeteredStream::first_unit`], and send
    /// the same bytes for the same unit every time: for output that is made up
    /// as it goes, that means keeping it.
    pub fn with_replay(mut self, window: ReplayWindow) -> Self {
        self.replay = Some(window);
        self
    }

    /// The replay window, when replay is on.
    pub fn replay(&self) -> Option<ReplayWindow> {
        self.replay
    }

    /// The `extra.stream` advertised on the open offer.
    pub fn open_offer(&self) -> Result<StreamOffer, Error> {
        let offer = OpenStreamOffer::new(
            self.unit.clone(),
            Some(self.units_per_chunk),
            self.max_chunks,
            self.refill_at,
        )?;
        Ok(StreamOffer::Open(offer.with_replay(self.replay)))
    }

    /// Units per chunk.
    pub fn units_per_chunk(&self) -> u64 {
        self.units_per_chunk
    }

    fn can_sell(&self, chunk: u64) -> bool {
        self.max_chunks.is_none_or(|max| chunk <= max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_enforces_the_offer_rules() {
        assert!(StreamConfig::new(None, 0, None, None).is_err());
        assert!(StreamConfig::new(Some("".into()), 4, None, None).is_err());
        assert!(
            StreamConfig::new(None, 4, None, Some(1)).is_err(),
            "below ceil(4/2)"
        );
        assert!(
            StreamConfig::new(None, 4, None, Some(5)).is_err(),
            "above unitsPerChunk"
        );
        assert!(StreamConfig::new(None, 4, Some(0), None).is_err());
        let config = StreamConfig::new(Some("second".into()), 4, None, Some(2)).unwrap();
        assert_eq!(config.refill_at, Some(2));
        // maxChunks 1 drops refillAt from the offer: nothing can be prefetched.
        let single = StreamConfig::new(None, 4, Some(1), Some(2)).unwrap();
        let StreamOffer::Open(open) = single.open_offer().unwrap() else {
            panic!("open offer expected");
        };
        assert_eq!(open.refill_at(), None);
        assert!(config.clone().with_refill_timeout(Duration::ZERO).is_err());
        assert!(config.with_refill_timeout(REFILL_TIMEOUT_MAX).is_ok());
    }
}
