//! The per-stream state machine (streaming.md, "Concepts", "Refill timing",
//! "Failure Handling and Disconnects").
//!
//! [`MeteredStream`] is owned by the producer task. Every SSE frame of the
//! stream is written from here, data and control alike, so their order on the
//! wire is the order of the calls: a chunk's `payment-response` always
//! precedes the next chunk's `payment-required`.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::registry::{Registration, Resolution, StreamRegistry};
use super::replay::{Purchase, ReplayLease, ReplayLedger, Resumable};
use super::scheme::{ChunkScheme, ChunkSettlement, VerifiedChunk};
use super::StreamConfig;
use crate::core::sse::{encode_event, SSE_KEEPALIVE_FRAME};
use crate::x402::protocol::stream::{
    EndReason, OfferedRequirements, PaymentFlow, PaymentResponseFrame, PinnedTerms, RefillTarget,
    StreamEnd, StreamId, StreamOffer, StreamResume, CONTROL_EVENT_PREFIX,
    EVENT_APPLICATION_DEFAULT, EVENT_PAYMENT_REQUIRED, EVENT_PAYMENT_RESPONSE, EVENT_STREAM_END,
    EVENT_STREAM_RESUME, MAX_REFILL_ATTEMPTS_PER_CHUNK,
};
use crate::x402::Error;

/// Frames buffered between the controller and the HTTP body. Small, so a
/// slow reader applies backpressure to the producer within a few frames
/// instead of letting it run ahead of what was paid.
pub const SINK_CAPACITY_FRAMES: usize = 16;

/// Most of a chunk's authorization window it may stay open before the server
/// closes and settles it early: the window minus this margin, or minus 20%
/// when that is smaller (the TypeScript reference's margins).
const CHUNK_SETTLE_MARGIN: Duration = Duration::from_secs(15);

/// Everything needed to open a stream whose first chunk is already verified.
pub struct StreamOpen<S: ChunkScheme> {
    /// The route's scheme.
    pub scheme: Arc<S>,
    /// Shared with the refill path.
    pub registry: Arc<dyn StreamRegistry<S::Grant>>,
    /// The route's metering.
    pub config: StreamConfig,
    /// Chunk 1's verified payment.
    pub first_chunk: VerifiedChunk<S::Grant>,
    /// The requirements chunk 1 was paid against; its terms are pinned.
    pub accepted: OfferedRequirements,
    /// Resource URL echoed in refill offers.
    pub resource: Option<String>,
    /// Where paid chunks are recorded, when the route replays them.
    pub replay: Option<Arc<ReplayLedger>>,
}

/// Everything needed to take a paid stream up again.
pub struct StreamReopen<S: ChunkScheme> {
    /// The route's scheme.
    pub scheme: Arc<S>,
    /// Shared with the refill path.
    pub registry: Arc<dyn StreamRegistry<S::Grant>>,
    /// The route's metering.
    pub config: StreamConfig,
    /// The stream, as the replay ledger released it.
    pub resumable: Resumable,
    /// Units the client already has.
    pub from: u64,
}

/// Whether a send was delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendStatus {
    /// Delivered (or paid for and queued).
    Delivered,
    /// The stream ended; stop producing.
    Ended(StreamEnd),
}

/// One open metered stream.
///
/// Dropping it without [`end`](Self::end) (an early return, a panic) still
/// settles the units already delivered and ends the stream with `error`, on
/// a spawned task: a payment that must happen never depends on the producer
/// reaching its last line.
pub struct MeteredStream<S: ChunkScheme> {
    id: StreamId,
    payer: String,
    first_unit: u64,
    units_paid: u64,
    core: Option<Core<S>>,
}

impl<S: ChunkScheme> MeteredStream<S> {
    /// Register the stream and return it with the receiver of its encoded
    /// SSE frames, which the transport streams to the client.
    pub async fn open(open: StreamOpen<S>) -> Result<(Self, mpsc::Receiver<String>), Error> {
        if open.scheme.payment_flow() != PaymentFlow::Authorization {
            return Err(Error::Other(
                "metered streaming supports the authorization flow only".into(),
            ));
        }
        let id = StreamId::mint()?;
        let payer = open.first_chunk.payer.clone();
        let registration = Registration {
            id: id.clone(),
            payer: payer.clone(),
            pinned: PinnedTerms::of(&open.accepted)?,
            resource: open.resource.clone(),
            chunk: 1,
        };
        open.registry.register(registration).await?;
        let purchase = Purchase {
            payer: payer.clone(),
            accepted: open.accepted.clone(),
            resource: open.resource.clone(),
        };
        let replay = open.replay.and_then(|ledger| ledger.begin(&id, purchase));
        let (sink, frames) = mpsc::channel(SINK_CAPACITY_FRAMES);
        let core = Core {
            chunk_deadline: chunk_deadline(open.accepted.max_timeout_seconds),
            id: id.clone(),
            scheme: open.scheme,
            registry: open.registry,
            config: open.config,
            resource: open.resource,
            sink,
            chunk: 1,
            units_in_chunk: 0,
            units_to_replay: 0,
            replay,
            payment: ChunkPayment::Reserved(open.first_chunk.grant),
            chunk_opened_at: Instant::now(),
            pending: None,
            ledger: Ledger::default(),
        };
        Ok((
            Self {
                id,
                payer,
                first_unit: 0,
                units_paid: 0,
                core: Some(core),
            },
            frames,
        ))
    }

    /// Take a paid stream up again: the units from `from` to the last paid one
    /// are free, then chunks are sold as before, under the same id and terms.
    /// The producer starts at [`Self::first_unit`]; there is nothing to
    /// [`prepare`](Self::prepare).
    pub async fn resume(reopen: StreamReopen<S>) -> Result<(Self, mpsc::Receiver<String>), Error> {
        let Resumable {
            purchase,
            chunk,
            lease,
        } = reopen.resumable;
        let grant = lease.current();
        let units_to_replay = grant
            .units
            .checked_sub(reopen.from)
            .ok_or_else(|| Error::Other("resume position is past the paid units".into()))?;
        let id = grant.id.clone();
        let registration = Registration {
            id: id.clone(),
            payer: purchase.payer.clone(),
            pinned: PinnedTerms::of(&purchase.accepted)?,
            resource: purchase.resource.clone(),
            chunk,
        };
        reopen.registry.register(registration).await?;
        let (sink, frames) = mpsc::channel(SINK_CAPACITY_FRAMES);
        let units_paid = grant.units;
        let resume = StreamResume {
            chunk,
            from: reopen.from,
            replay: grant,
        };
        let core = Core {
            chunk_deadline: chunk_deadline(purchase.accepted.max_timeout_seconds),
            id: id.clone(),
            scheme: reopen.scheme,
            registry: reopen.registry,
            // The last paid chunk is behind this connection: the first unit
            // past the replay belongs to the next one.
            units_in_chunk: reopen.config.units_per_chunk(),
            config: reopen.config,
            resource: purchase.resource,
            sink,
            chunk,
            units_to_replay,
            replay: Some(lease),
            payment: ChunkPayment::Settled,
            chunk_opened_at: Instant::now(),
            pending: None,
            ledger: Ledger::default(),
        };
        // The receiver is held right here and the channel is empty.
        core.write_control(EVENT_STREAM_RESUME, &resume)
            .await
            .map_err(|reason| Error::Other(format!("stream not resumed: {reason:?}")))?;
        let stream = Self {
            id,
            payer: purchase.payer,
            first_unit: reopen.from,
            units_paid,
            core: Some(core),
        };
        Ok((stream, frames))
    }

    /// Units the client already has: where the producer starts. 0 on a stream
    /// that was not resumed.
    pub fn first_unit(&self) -> u64 {
        self.first_unit
    }

    /// Units already paid for when this connection opened, counted from the
    /// stream's first: those before it are sent free.
    pub fn units_paid(&self) -> u64 {
        self.units_paid
    }

    /// The stream's id.
    pub fn id(&self) -> &StreamId {
        &self.id
    }

    /// The account whose verified payment opened the stream.
    pub fn payer(&self) -> &str {
        &self.payer
    }

    /// Finish the slow part of the first payment (confirming its deposit)
    /// before producing anything, sending keepalives meanwhile. The transport
    /// calls this before the producer starts, so an audience waits once,
    /// up front, instead of losing the stream a second into it.
    ///
    /// Optional for a caller driving the stream itself: without it the same
    /// work happens when chunk 1 settles.
    pub async fn prepare(&mut self) -> Result<SendStatus, Error> {
        let Some(core) = self.core.as_mut() else {
            return Err(Error::Other("prepare after the stream ended".into()));
        };
        match core.prepare().await {
            Ok(()) => Ok(SendStatus::Delivered),
            Err(reason) => {
                let core = self.core.take().expect("core present while streaming");
                Ok(SendStatus::Ended(core.terminate(reason).await))
            }
        }
    }

    /// Deliver binary data worth `units`, base64-encoded in a `message` event
    /// (http.md, "SSE Framing").
    pub async fn send_bytes(&mut self, bytes: &[u8], units: u64) -> Result<SendStatus, Error> {
        let data = base64::engine::general_purpose::STANDARD.encode(bytes);
        self.send_event(EVENT_APPLICATION_DEFAULT, &data, units)
            .await
    }

    /// Deliver one application event worth `units`. A send whose units cross
    /// a chunk boundary is delivered once every chunk it spans is paid.
    pub async fn send_event(
        &mut self,
        event: &str,
        data: &str,
        units: u64,
    ) -> Result<SendStatus, Error> {
        if event.starts_with(CONTROL_EVENT_PREFIX) {
            return Err(Error::Other(format!(
                "application events must not use the reserved {CONTROL_EVENT_PREFIX} prefix"
            )));
        }
        let frame = encode_event(event, data)?;
        let Some(core) = self.core.as_mut() else {
            return Err(Error::Other("send after the stream ended".into()));
        };
        match core.deliver(frame, units).await {
            Ok(()) => Ok(SendStatus::Delivered),
            Err(reason) => {
                let core = self.core.take().expect("core present while streaming");
                Ok(SendStatus::Ended(core.terminate(reason).await))
            }
        }
    }

    /// Whether the client went away.
    pub fn is_client_closed(&self) -> bool {
        self.core.as_ref().is_none_or(|core| core.sink.is_closed())
    }

    /// Settle the final chunk and end the stream with `complete`.
    pub async fn end(mut self) -> StreamEnd {
        let core = self.core.take().expect("a stream ends once");
        let reason = if core.sink.is_closed() {
            EndReason::ClientClosed
        } else {
            EndReason::Complete
        };
        core.terminate(reason).await
    }
}

impl<S: ChunkScheme> Drop for MeteredStream<S> {
    fn drop(&mut self) {
        let Some(core) = self.core.take() else {
            return;
        };
        let reason = if core.sink.is_closed() {
            EndReason::ClientClosed
        } else {
            EndReason::Error
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    core.terminate(reason).await;
                });
            }
            Err(_) => tracing::error!(
                stream = %self.id,
                "metered stream dropped outside a runtime; its last chunk is not settled"
            ),
        }
    }
}

/// What the current chunk's payment is.
enum ChunkPayment<G> {
    /// Verified and reserved; settle it when the chunk closes.
    Reserved(G),
    /// Already settled (prefetch or deadline); nothing left to do.
    Settled,
}

/// The next chunk's refill, offered and not yet consumed.
struct PendingRefill<G> {
    chunk: u64,
    resolutions: mpsc::Receiver<Resolution<G>>,
    /// The refill's terminal result once it arrived.
    outcome: Option<RefillOutcome<G>>,
}

enum RefillOutcome<G> {
    Granted(VerifiedChunk<G>),
    Ended(EndReason),
}

#[derive(Default)]
struct Ledger {
    chunks_purchased: u64,
    units_delivered: u64,
    total_charged: u64,
}

struct Core<S: ChunkScheme> {
    id: StreamId,
    scheme: Arc<S>,
    registry: Arc<dyn StreamRegistry<S::Grant>>,
    config: StreamConfig,
    resource: Option<String>,
    sink: mpsc::Sender<String>,
    chunk_deadline: Duration,
    chunk: u64,
    units_in_chunk: u64,
    /// Paid units still to be sent again, free, before anything is sold.
    units_to_replay: u64,
    /// Records paid chunks. Released only once the registry entry is closed.
    replay: Option<ReplayLease>,
    payment: ChunkPayment<S::Grant>,
    chunk_opened_at: Instant,
    pending: Option<PendingRefill<S::Grant>>,
    ledger: Ledger,
}

impl<S: ChunkScheme> Core<S> {
    /// Prepare chunk 1's payment. A client that leaves meanwhile does not
    /// interrupt it: a deposit already broadcast must still be recorded.
    async fn prepare(&mut self) -> Result<(), EndReason> {
        // A resumed stream has no first payment to wait for.
        let ChunkPayment::Reserved(grant) = &mut self.payment else {
            return self.check_client();
        };
        assert_eq!(
            (self.chunk, self.units_in_chunk),
            (1, 0),
            "a stream is prepared before it delivers"
        );
        let mut keepalive = tokio::time::interval(self.config.keepalive_interval);
        keepalive.tick().await;
        let prepared = {
            let mut preparing = self.scheme.prepare(grant);
            loop {
                tokio::select! {
                    prepared = &mut preparing => break prepared,
                    // Never waits: a full or closed sink must not hold up the
                    // deposit, and `check_client` below sees a closed one.
                    _ = keepalive.tick() => {
                        let _skipped = self.sink.try_send(SSE_KEEPALIVE_FRAME.to_string());
                    }
                }
            }
        };
        if let Err(response) = prepared {
            // The deposit may still land, so its reservation is left as is:
            // releasing it would forget an escrow that did.
            self.payment = ChunkPayment::Settled;
            let frame = PaymentResponseFrame {
                chunk: self.chunk,
                units_charged: 0,
                settlement_response: response,
                replay: None,
            };
            self.write_control(EVENT_PAYMENT_RESPONSE, &frame).await?;
            return Err(EndReason::PaymentUnresolved);
        }
        // Delivery starts now; a slow confirmation must not eat into the
        // window the first chunk has to be delivered in.
        self.chunk_opened_at = Instant::now();
        self.check_client()
    }

    /// Account and write one frame, paying for every chunk boundary it
    /// crosses first. `Err` carries the reason the stream must end.
    async fn deliver(&mut self, frame: String, units: u64) -> Result<(), EndReason> {
        let units_per_chunk = self.config.units_per_chunk();
        let replayed = units.min(self.units_to_replay);
        let mut remaining = units - replayed;
        if replayed > 0 && remaining == 0 {
            return self.deliver_replayed(frame, units).await;
        }
        self.units_to_replay -= replayed;
        // Each pass either finishes or completes one chunk, so a send spans at
        // most this many boundaries (plus one chunk closed at its deadline).
        let passes_max = units / units_per_chunk + 3;
        for _ in 0..passes_max {
            self.check_client()?;
            self.drain_resolutions().await?;
            self.close_chunk_at_deadline().await?;
            let room = units_per_chunk - self.units_in_chunk;
            if remaining <= room {
                self.write(frame).await?;
                self.units_in_chunk += remaining;
                self.ledger.units_delivered = self.ledger.units_delivered.saturating_add(units);
                return self.maybe_prefetch().await;
            }
            remaining -= room;
            self.units_in_chunk = units_per_chunk;
            self.advance().await?;
        }
        unreachable!("a send of {units} units crossed more than {passes_max} boundaries")
    }

    /// Send units that were paid for on an earlier connection.
    async fn deliver_replayed(&mut self, frame: String, units: u64) -> Result<(), EndReason> {
        self.check_client()?;
        self.drain_resolutions().await?;
        self.write(frame).await?;
        self.units_to_replay -= units;
        self.ledger.units_delivered = self.ledger.units_delivered.saturating_add(units);
        // The end of the last paid chunk is replayed: offer the next one as
        // early as the first time round.
        let units_per_chunk = self.config.units_per_chunk();
        let is_due = self
            .config
            .refill_at
            .is_some_and(|refill_at| self.units_to_replay <= units_per_chunk - refill_at);
        if is_due {
            self.maybe_prefetch().await?;
        }
        Ok(())
    }

    fn check_client(&self) -> Result<(), EndReason> {
        if self.sink.is_closed() {
            return Err(EndReason::ClientClosed);
        }
        Ok(())
    }

    /// Settle-after chunks must settle before their authorization expires
    /// (streaming.md, "Single-shot delivery and timeouts"): a chunk open too
    /// long is closed and settled now, and the next send buys the next one.
    async fn close_chunk_at_deadline(&mut self) -> Result<(), EndReason> {
        let is_reserved = matches!(self.payment, ChunkPayment::Reserved(_));
        if is_reserved && self.chunk_opened_at.elapsed() >= self.chunk_deadline {
            self.settle_current().await?;
            self.units_in_chunk = self.config.units_per_chunk();
        }
        Ok(())
    }

    /// With `refillAt` set, settle the current chunk early and offer the next
    /// once `refillAt` of its units are delivered, so the refill round trip
    /// overlaps the chunk's remaining units.
    async fn maybe_prefetch(&mut self) -> Result<(), EndReason> {
        let Some(refill_at) = self.config.refill_at else {
            return Ok(());
        };
        let next = self.chunk + 1;
        let is_due = self.units_in_chunk >= refill_at;
        let is_offered = self.pending.is_some();
        if !is_due || is_offered || !self.config.can_sell(next) {
            return Ok(());
        }
        if matches!(self.payment, ChunkPayment::Reserved(_)) {
            self.settle_current().await?;
        }
        self.pending = Some(self.offer(next).await?);
        Ok(())
    }

    /// Close the full current chunk and wait for the next one's refill.
    async fn advance(&mut self) -> Result<(), EndReason> {
        if matches!(self.payment, ChunkPayment::Reserved(_)) {
            self.settle_current().await?;
        }
        let next = self.chunk + 1;
        if !self.config.can_sell(next) {
            return Err(EndReason::MaxChunks);
        }
        let pending = match self.pending.take() {
            Some(pending) => pending,
            None => self.offer(next).await?,
        };
        assert_eq!(
            pending.chunk, next,
            "the pending refill is always the next chunk"
        );
        let granted = self.await_refill(pending).await?;
        self.chunk = next;
        self.units_in_chunk = 0;
        self.payment = ChunkPayment::Reserved(granted.grant);
        self.chunk_opened_at = Instant::now();
        Ok(())
    }

    /// Settle the reserved current chunk in full and emit its receipt.
    async fn settle_current(&mut self) -> Result<(), EndReason> {
        let ChunkPayment::Reserved(grant) =
            std::mem::replace(&mut self.payment, ChunkPayment::Settled)
        else {
            unreachable!("settle_current on a chunk that is already settled");
        };
        let units_per_chunk = self.config.units_per_chunk();
        let mut replay = None;
        let (receipt, units_charged, result) = match self.scheme.settle(grant).await {
            ChunkSettlement::Settled { response, charged } => {
                self.ledger.chunks_purchased += 1;
                self.ledger.total_charged = self.ledger.total_charged.saturating_add(charged);
                replay = self.replay.as_mut().map(ReplayLease::record_chunk);
                (response, units_per_chunk, Ok(()))
            }
            ChunkSettlement::Failed { response } => (response, 0, Err(EndReason::PaymentFailed)),
            ChunkSettlement::Unresolved { response } => {
                (response, 0, Err(EndReason::PaymentUnresolved))
            }
        };
        let frame = PaymentResponseFrame {
            chunk: self.chunk,
            units_charged,
            settlement_response: receipt,
            replay,
        };
        self.write_control(EVENT_PAYMENT_RESPONSE, &frame).await?;
        result
    }

    /// Offer `chunk`: register the pause, then emit `payment-required`.
    async fn offer(&mut self, chunk: u64) -> Result<PendingRefill<S::Grant>, EndReason> {
        let target = RefillTarget::new(self.id.clone(), chunk).map_err(|e| internal(&e))?;
        let offer = self
            .scheme
            .offer(&StreamOffer::Refill(target), self.resource.as_deref(), None)
            .await
            .map_err(|e| internal(&e))?;
        let resolutions = self
            .registry
            .pause_for_refill(
                &self.id,
                chunk,
                offer.clone(),
                self.config.max_paused_per_payer,
            )
            .await
            .ok_or(EndReason::Error)?;
        self.write_control(EVENT_PAYMENT_REQUIRED, &offer).await?;
        Ok(PendingRefill {
            chunk,
            resolutions,
            outcome: None,
        })
    }

    /// Apply resolutions that arrived while still streaming: write re-offers
    /// now, keep a terminal result for the boundary.
    async fn drain_resolutions(&mut self) -> Result<(), EndReason> {
        let Some(pending) = self.pending.as_mut() else {
            return Ok(());
        };
        let mut frames = Vec::new();
        for _ in 0..MAX_REFILL_ATTEMPTS_PER_CHUNK + 1 {
            let Ok(resolution) = pending.resolutions.try_recv() else {
                break;
            };
            if let Some(frame) = Self::apply_resolution(pending, resolution) {
                frames.push(frame);
            }
        }
        for frame in frames {
            self.write(frame).await?;
        }
        Ok(())
    }

    /// Record one resolution, returning the frame it requires.
    fn apply_resolution(
        pending: &mut PendingRefill<S::Grant>,
        resolution: Resolution<S::Grant>,
    ) -> Option<String> {
        match resolution {
            Resolution::Reoffer(offer) => control_frame(EVENT_PAYMENT_REQUIRED, &offer).ok(),
            Resolution::Granted(verified) => {
                pending.outcome = Some(RefillOutcome::Granted(verified));
                None
            }
            Resolution::Failed => {
                pending.outcome = Some(RefillOutcome::Ended(EndReason::PaymentFailed));
                None
            }
            Resolution::Unresolved(receipt) => {
                pending.outcome = Some(RefillOutcome::Ended(EndReason::PaymentUnresolved));
                let frame = PaymentResponseFrame {
                    chunk: pending.chunk,
                    units_charged: 0,
                    settlement_response: receipt,
                    replay: None,
                };
                control_frame(EVENT_PAYMENT_RESPONSE, &frame).ok()
            }
        }
    }

    /// Pause at a chunk boundary until the refill resolves, keeping the
    /// connection alive and the refill timer running while it is unclaimed.
    async fn await_refill(
        &mut self,
        mut pending: PendingRefill<S::Grant>,
    ) -> Result<VerifiedChunk<S::Grant>, EndReason> {
        let mut keepalive = tokio::time::interval(self.config.keepalive_interval);
        keepalive.tick().await;
        let mut deadline = Instant::now() + self.config.refill_timeout;
        // A claimed refill stops the timer; each extension covers one claim.
        let mut extensions_left = MAX_REFILL_ATTEMPTS_PER_CHUNK;
        loop {
            if let Some(outcome) = pending.outcome.take() {
                return self.conclude(pending, outcome);
            }
            tokio::select! {
                resolution = pending.resolutions.recv() => {
                    let resolution = resolution.ok_or(EndReason::Error)?;
                    if let Some(frame) = Self::apply_resolution(&mut pending, resolution) {
                        self.write(frame).await?;
                    }
                }
                _ = keepalive.tick() => self.write(SSE_KEEPALIVE_FRAME.to_string()).await?,
                _ = tokio::time::sleep_until(deadline) => {
                    if self.registry.expire_refill(&self.id, pending.chunk).await {
                        self.pending = Some(pending);
                        return Err(EndReason::PaymentTimeout);
                    }
                    if extensions_left == 0 {
                        self.pending = Some(pending);
                        return Err(EndReason::PaymentTimeout);
                    }
                    extensions_left -= 1;
                    deadline = Instant::now() + self.config.refill_timeout;
                }
                _ = self.sink.closed() => {
                    self.pending = Some(pending);
                    return Err(EndReason::ClientClosed);
                }
            }
        }
    }

    fn conclude(
        &mut self,
        pending: PendingRefill<S::Grant>,
        outcome: RefillOutcome<S::Grant>,
    ) -> Result<VerifiedChunk<S::Grant>, EndReason> {
        drop(pending);
        match outcome {
            RefillOutcome::Granted(verified) => Ok(verified),
            RefillOutcome::Ended(reason) => Err(reason),
        }
    }

    /// End the stream: settle what was delivered on the current chunk (or
    /// cancel it if nothing was), cancel an unused prefetched refill, close
    /// the registry entry, and emit `stream-end`.
    async fn terminate(mut self, reason: EndReason) -> StreamEnd {
        let mut reason = reason;
        if let ChunkPayment::Reserved(_) = self.payment {
            if self.units_in_chunk == 0 {
                if let ChunkPayment::Reserved(grant) =
                    std::mem::replace(&mut self.payment, ChunkPayment::Settled)
                {
                    self.scheme.cancel(grant).await;
                }
            } else if let Err(failure) = self.settle_current().await {
                reason = worse_reason(reason, failure);
            }
        }
        self.cancel_pending().await;
        // An expired or failed refill already closed it; closing twice is a no-op.
        let _prior = self.registry.close(&self.id).await;
        // Before the client hears of the end, so it can resume right away.
        drop(self.replay.take());
        let summary = StreamEnd {
            chunks_purchased: self.ledger.chunks_purchased,
            units_delivered: self.ledger.units_delivered,
            total_charged: self.ledger.total_charged.to_string(),
            reason,
        };
        // The client may be gone; the summary is still the return value.
        let _sent = self.write_control(EVENT_STREAM_END, &summary).await;
        summary
    }

    /// A refill verified for a chunk that never starts is cancelled at zero
    /// charge (streaming.md, "Refill timing"). Closing the receiver first
    /// means a grant arriving later comes back to its refill handler, which
    /// cancels it there.
    async fn cancel_pending(&mut self) {
        let Some(mut pending) = self.pending.take() else {
            return;
        };
        pending.resolutions.close();
        if let Some(RefillOutcome::Granted(verified)) = pending.outcome.take() {
            self.scheme.cancel(verified.grant).await;
        }
        for _ in 0..MAX_REFILL_ATTEMPTS_PER_CHUNK + 1 {
            let Ok(resolution) = pending.resolutions.try_recv() else {
                break;
            };
            if let Resolution::Granted(verified) = resolution {
                self.scheme.cancel(verified.grant).await;
            }
        }
    }

    async fn write_control<T: Serialize>(&self, event: &str, payload: &T) -> Result<(), EndReason> {
        let frame = control_frame(event, payload).map_err(|e| internal(&e))?;
        self.write(frame).await
    }

    async fn write(&self, frame: String) -> Result<(), EndReason> {
        self.sink
            .send(frame)
            .await
            .map_err(|_| EndReason::ClientClosed)
    }
}

fn control_frame<T: Serialize>(event: &str, payload: &T) -> Result<String, Error> {
    let data = serde_json::to_string(payload)
        .map_err(|e| Error::Other(format!("control frame serialization failed: {e}")))?;
    Ok(encode_event(event, &data)?)
}

fn internal(error: &Error) -> EndReason {
    tracing::error!(error = %error, "metered stream failed");
    EndReason::Error
}

/// A settlement failure at the end outranks how the stream was ending: the
/// client must learn its last chunk did not settle.
fn worse_reason(ending: EndReason, settlement: EndReason) -> EndReason {
    match settlement {
        EndReason::PaymentFailed | EndReason::PaymentUnresolved => settlement,
        _ => ending,
    }
}

fn chunk_deadline(max_timeout_seconds: u64) -> Duration {
    let window = Duration::from_secs(max_timeout_seconds.max(1));
    let margin = CHUNK_SETTLE_MARGIN.min(window / 5);
    window - margin
}

#[cfg(test)]
#[path = "controller_tests.rs"]
mod tests;
