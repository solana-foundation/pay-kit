//! Client side of x402 metered streaming over HTTP + SSE (x402
//! `streaming.md` and `http.md`, "Metered Streaming").
//!
//! [`StreamClient::run`] opens a metered stream, writes the application bytes
//! to a sink, and pays every refill offer on the way:
//!
//! 1. the unpaid request's `402` must offer `extra.stream` (chunk 1);
//! 2. the paid open carries `PAYMENT-STREAM: v1`;
//! 3. each `x402-payment-response` is applied before the next
//!    `x402-payment-required` is paid, so a cumulative-voucher scheme signs
//!    from the watermark the server confirmed;
//! 4. every offer is checked by a [`RefillGuard`]: pinned terms, one stream
//!    id, chunk order, two attempts per chunk, and the caller's spend caps;
//! 5. a refill is one `POST` with an empty body to the original URL, with
//!    redirects disabled, never retried;
//! 6. `x402-stream-end` returns the summary.
//!
//! [`StreamClient::resume`] takes up a stream that was already paid for in
//! part, proving the paying wallet with a `sign-in-with-x` signature. This is a
//! proposal, not yet in the x402 specification.

use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use solana_keychain::SolanaSigner;
use url::Url;

use crate::core::sse::SseDecoder;
use crate::x402::protocol::stream::{
    OfferedRequirements, PaymentRequiredFrame, PaymentResponseFrame, PinnedTerms, RefillOutcome,
    ResumeTarget, StreamEnd, StreamFrame, StreamId, StreamOffer, StreamResume,
    MAX_REFILL_ATTEMPTS_PER_CHUNK, PAYMENT_STREAM_HEADER, PAYMENT_STREAM_RESUME_HEADER,
    PAYMENT_STREAM_VERSION,
};
use crate::x402::siwx::{create_siwx_header, SiwxExtension};
use crate::x402::{
    Error, PAYMENT_REQUIRED_HEADER, PAYMENT_SIGNATURE_HEADER, SIGN_IN_WITH_X_HEADER,
    X402_VERSION_V2,
};

pub use batch::BatchStreamPayer;

#[path = "stream_batch.rs"]
mod batch;

/// Longest the client waits for any bytes on an open stream. A paused server
/// sends a keepalive every 15 s by default; eight missed ones is a dead peer.
pub const STREAM_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Longest an open request may wait for its response headers, and a refill
/// for its whole response, before it counts as failed. The open's body is a
/// live stream, so it is bounded by `STREAM_READ_IDLE_TIMEOUT` instead.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Largest `PAYMENT-REQUIRED` header the client decodes, base64 included.
const PAYMENT_REQUIRED_HEADER_BYTES_MAX: usize = 64 * 1024;

/// Client spend limits for one stream.
#[derive(Debug, Clone, Copy, Default)]
pub struct StreamLimits {
    /// Most chunks to pay for, chunk 1 included.
    pub max_chunks: Option<u64>,
    /// Most atomic units to authorize across all chunks.
    pub max_total: Option<u64>,
}

/// How application `data:` fields encode their payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataEncoding {
    /// Binary payloads, base64 in each event (http.md, "SSE Framing").
    Base64,
    /// Text payloads, written as received with a newline after each event.
    Utf8,
}

/// Why the client stopped a stream (the TypeScript reference's reasons).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortReason {
    /// A refill offer changed a pinned term.
    PinnedTermsChanged,
    /// A refill offer is malformed or out of order.
    InvalidOffer,
    /// One chunk was offered more often than the attempt cap allows.
    TooManyAttempts,
    /// The next chunk would exceed [`StreamLimits::max_chunks`].
    MaxChunks,
    /// The next chunk would exceed [`StreamLimits::max_total`].
    MaxTotal,
    /// A control message could not be parsed.
    MalformedControl,
}

/// A failed or aborted stream.
#[derive(Debug, thiserror::Error)]
pub enum StreamError {
    /// The client stopped the stream; dropping the connection tells the
    /// server `client_closed`.
    #[error("stream aborted ({reason:?}): {detail}")]
    Aborted {
        /// Why.
        reason: AbortReason,
        /// Detail.
        detail: String,
    },
    /// The resource did not offer, or did not open, a metered stream.
    #[error("stream did not open: {0}")]
    Open(String),
    /// The server no longer replays this stream (410): its window passed, or
    /// it never knew the stream.
    #[error("the paid stream can no longer be replayed")]
    ReplayGone,
    /// The stream to resume still has a connection (409). A connection that
    /// just closed counts until the server notices.
    #[error("the paid stream is still playing on another connection")]
    ReplayBusy,
    /// The connection failed or ended without `stream-end`.
    #[error("stream transport failed: {0}")]
    Transport(String),
    /// Building or applying a payment failed.
    #[error("stream payment failed: {0}")]
    Payment(#[from] Error),
    /// Writing to the sink failed.
    #[error("stream sink failed: {0}")]
    Sink(#[from] std::io::Error),
}

fn abort(reason: AbortReason, detail: impl Into<String>) -> StreamError {
    StreamError::Aborted {
        reason,
        detail: detail.into(),
    }
}

/// What a finished stream cost and delivered.
#[derive(Debug, Clone, Default)]
pub struct StreamSummary {
    /// Where the stream was taken up, when it was resumed.
    pub resumed: Option<StreamResume>,
    /// The server's terminal summary.
    pub end: Option<StreamEnd>,
    /// Payments sent, chunk 1 included.
    pub payments_sent: u64,
    /// Receipts applied.
    pub receipts_applied: u64,
    /// Outcome of each refill request, in order.
    pub refill_outcomes: Vec<Option<RefillOutcome>>,
    /// Application bytes written to the sink.
    pub bytes_written: u64,
}

/// One payment scheme, seen as a buyer of chunks.
#[async_trait]
pub trait StreamPayer: Send {
    /// Choose an entry of the open offer and pay chunk 1. Returns the
    /// `PAYMENT-SIGNATURE` value and the requirement it echoes.
    async fn pay_open(
        &mut self,
        offer: &PaymentRequiredFrame,
    ) -> Result<(String, OfferedRequirements), Error>;

    /// Pay `chunk` against a refill offer the guard accepted.
    async fn pay_refill(
        &mut self,
        chunk: u64,
        offer: &PaymentRequiredFrame,
    ) -> Result<String, Error>;

    /// Apply the receipt for a chunk this payer paid.
    fn apply_receipt(&mut self, receipt: &PaymentResponseFrame) -> Result<(), Error>;

    /// The server re-offered `chunk`: its last payment was rejected and moves
    /// nothing.
    fn abandon(&mut self, chunk: u64);
}

/// Pays and consumes metered streams.
pub struct StreamClient {
    http: reqwest::Client,
    limits: StreamLimits,
    encoding: DataEncoding,
    request_timeout: Duration,
}

impl StreamClient {
    /// A client that never follows redirects: refills go to the original URL
    /// and nowhere else (streaming.md, "Security Considerations").
    pub fn new(limits: StreamLimits, encoding: DataEncoding) -> Result<Self, Error> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| Error::Http(e.to_string()))?;
        Ok(Self {
            http,
            limits,
            encoding,
            request_timeout: REQUEST_TIMEOUT,
        })
    }

    /// Replace `REQUEST_TIMEOUT` for this client's requests.
    pub fn with_request_timeout(mut self, request_timeout: Duration) -> Self {
        assert!(
            !request_timeout.is_zero(),
            "a request timeout must be positive"
        );
        self.request_timeout = request_timeout;
        self
    }

    /// Open the metered stream at `url`, write its application bytes to
    /// `sink`, and pay every refill. Returns once `stream-end` arrives.
    pub async fn run<P, W>(
        &self,
        url: &str,
        payer: &mut P,
        sink: &mut W,
    ) -> Result<StreamSummary, StreamError>
    where
        P: StreamPayer,
        W: AsyncWrite + Unpin,
    {
        let offer = self.fetch_open_offer(url).await?;
        self.run_from_offer(url, &offer, payer, sink).await
    }

    /// [`Self::run`] for a caller that already holds the 402's `offer`, for
    /// example to have it approved: asking for it again would only add a
    /// round trip. The offer's blockhash expires about a minute after it was
    /// issued, so an older one must be fetched again.
    pub async fn run_from_offer<P, W>(
        &self,
        url: &str,
        offer: &PaymentRequiredFrame,
        payer: &mut P,
        sink: &mut W,
    ) -> Result<StreamSummary, StreamError>
    where
        P: StreamPayer,
        W: AsyncWrite + Unpin,
    {
        require_metered(offer)?;
        let (payment, accepted) = payer.pay_open(offer).await?;
        let pinned = PinnedTerms::of(&accepted)?;
        let response = self.open(url, &payment).await?;
        let mut session = Session {
            client: self,
            url,
            payer,
            sink,
            guard: GuardState::Ready(RefillGuard::new(pinned, self.limits)),
            summary: StreamSummary {
                payments_sent: 1,
                ..StreamSummary::default()
            },
        };
        session.consume(response).await?;
        Ok(session.summary)
    }

    /// Take up a paid stream at `target`: the server sends the paid units past
    /// it free, then offers the next chunk, which `payer` pays as before. The
    /// limits count only what this call pays.
    ///
    /// `offer` is a current 402 for `url`: it carries the challenge `wallet`,
    /// the wallet that paid, signs, and the terms every refill must keep.
    pub async fn resume<P, W>(
        &self,
        url: &str,
        offer: &PaymentRequiredFrame,
        target: &ResumeTarget,
        wallet: &dyn SolanaSigner,
        payer: &mut P,
        sink: &mut W,
    ) -> Result<StreamSummary, StreamError>
    where
        P: StreamPayer,
        W: AsyncWrite + Unpin,
    {
        let terms = open_entry(offer)?;
        let pinned = PinnedTerms::of(terms)?;
        let proof = prove_wallet(url, offer, &terms.network, wallet).await?;
        let send = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .header(PAYMENT_STREAM_HEADER, PAYMENT_STREAM_VERSION)
            .header(PAYMENT_STREAM_RESUME_HEADER, target.to_string())
            .header(SIGN_IN_WITH_X_HEADER, proof)
            .send();
        let response = self.headers(send).await?;
        match response.status() {
            reqwest::StatusCode::GONE => return Err(StreamError::ReplayGone),
            reqwest::StatusCode::CONFLICT => return Err(StreamError::ReplayBusy),
            _ => {}
        }
        let response = event_stream(response)?;
        let mut session = Session {
            client: self,
            url,
            payer,
            sink,
            guard: GuardState::Resuming {
                pinned,
                target: target.clone(),
            },
            summary: StreamSummary::default(),
        };
        session.consume(response).await?;
        Ok(session.summary)
    }

    async fn fetch_open_offer(&self, url: &str) -> Result<PaymentRequiredFrame, StreamError> {
        let response = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .timeout(self.request_timeout)
            .send()
            .await
            .map_err(|e| StreamError::Transport(e.to_string()))?;
        if response.status() != reqwest::StatusCode::PAYMENT_REQUIRED {
            return Err(StreamError::Open(format!(
                "expected 402, got {}",
                response.status()
            )));
        }
        let offer = decode_payment_required(response.headers())?;
        require_metered(&offer)?;
        Ok(offer)
    }

    async fn open(&self, url: &str, payment: &str) -> Result<reqwest::Response, StreamError> {
        // Only the wait for headers is bounded here: a per-request reqwest
        // timeout would also cover the body, which is the whole stream, and
        // cut every stream longer than the timeout.
        let send = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .header(PAYMENT_SIGNATURE_HEADER, payment)
            .header(PAYMENT_STREAM_HEADER, PAYMENT_STREAM_VERSION)
            .send();
        event_stream(self.headers(send).await?)
    }

    /// Wait for the headers of a paid or resumed open.
    async fn headers(
        &self,
        send: impl std::future::Future<Output = reqwest::Result<reqwest::Response>>,
    ) -> Result<reqwest::Response, StreamError> {
        tokio::time::timeout(self.request_timeout, send)
            .await
            .map_err(|_| {
                StreamError::Transport("no response headers before the request timeout".into())
            })?
            .map_err(|e| StreamError::Transport(e.to_string()))
    }

    /// One refill: an empty-body POST to the original URL, never retried.
    /// The status is informational; the stream carries the outcome.
    async fn send_refill(&self, url: &str, payment: &str) -> Option<RefillOutcome> {
        let sent = self
            .http
            .post(url)
            .header(PAYMENT_SIGNATURE_HEADER, payment)
            .timeout(self.request_timeout)
            .send()
            .await;
        match sent {
            Ok(response) => RefillOutcome::from_http_status(response.status().as_u16()),
            Err(error) => {
                tracing::warn!(error = %error, "refill request failed; the stream decides");
                None
            }
        }
    }
}

/// Refuse anything but a stream.
fn event_stream(response: reqwest::Response) -> Result<reqwest::Response, StreamError> {
    let is_event_stream = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    if response.status() == reqwest::StatusCode::OK && is_event_stream {
        return Ok(response);
    }
    let reason = decode_payment_required(response.headers())
        .ok()
        .and_then(|offer| offer.error)
        .unwrap_or_default();
    Err(StreamError::Open(format!(
        "paid open answered {} {reason}",
        response.status()
    )))
}

/// Refuse an offer that opens no metered stream. That is detected from
/// `extra.stream`, never the media type.
fn require_metered(offer: &PaymentRequiredFrame) -> Result<(), StreamError> {
    open_entry(offer).map(|_| ())
}

/// The first entry that opens a metered stream.
fn open_entry(offer: &PaymentRequiredFrame) -> Result<&OfferedRequirements, StreamError> {
    offer
        .accepts
        .iter()
        .find(|requirements| {
            matches!(
                StreamOffer::from_extra(&requirements.extra),
                Ok(Some(StreamOffer::Open(_)))
            )
        })
        .ok_or_else(|| StreamError::Open("the 402 offers no metered stream".into()))
}

/// Sign the 402's `sign-in-with-x` challenge with the paying wallet.
///
/// The server chooses what is signed, so only the shape a resume needs is: a
/// challenge for this very host, on the stream's own network, with nothing
/// free-form in it. A server cannot have a sign-in to another site signed.
async fn prove_wallet(
    url: &str,
    offer: &PaymentRequiredFrame,
    network: &str,
    wallet: &dyn SolanaSigner,
) -> Result<String, StreamError> {
    let extensions = offer
        .extensions
        .as_ref()
        .unwrap_or(&serde_json::Value::Null);
    let challenge = SiwxExtension::from_extensions_value(extensions)?
        .ok_or_else(|| StreamError::Open("the 402 carries no sign-in challenge".into()))?;
    let asked = Url::parse(url).map_err(|e| StreamError::Open(format!("{url}: {e}")))?;
    let signed =
        Url::parse(&challenge.uri).map_err(|e| StreamError::Open(format!("challenge uri: {e}")))?;
    // Behind a proxy a server may misjudge its own scheme, never its host.
    let is_same_host = asked.host_str() == Some(challenge.domain.as_str())
        && asked.host_str() == signed.host_str()
        && asked.port() == signed.port();
    let is_plain = challenge.statement.is_none()
        && challenge.resources.is_none()
        && challenge.request_id.is_none()
        && challenge.nonce.bytes().all(|b| b.is_ascii_alphanumeric())
        && !challenge.uri.contains(char::is_whitespace);
    if !is_same_host || !is_plain {
        return Err(StreamError::Open(
            "the sign-in challenge is not for this stream".into(),
        ));
    }
    let chain = challenge
        .supported_chains
        .iter()
        .find(|chain| chain.chain_id == network)
        .ok_or_else(|| StreamError::Open("the sign-in challenge is for another network".into()))?;
    Ok(create_siwx_header(&challenge, chain, wallet).await?)
}

/// The refill checks of a connection.
enum GuardState {
    /// The server has yet to say which chunk was paid last; nothing may be
    /// offered, or delivered, before it does.
    Resuming {
        pinned: PinnedTerms,
        target: ResumeTarget,
    },
    Ready(RefillGuard),
}

struct Session<'a, P, W> {
    client: &'a StreamClient,
    url: &'a str,
    payer: &'a mut P,
    sink: &'a mut W,
    guard: GuardState,
    summary: StreamSummary,
}

impl<P: StreamPayer, W: AsyncWrite + Unpin> Session<'_, P, W> {
    async fn consume(&mut self, mut response: reqwest::Response) -> Result<(), StreamError> {
        let mut decoder = SseDecoder::new();
        loop {
            let chunk = tokio::time::timeout(STREAM_READ_IDLE_TIMEOUT, response.chunk())
                .await
                .map_err(|_| StreamError::Transport("stream went idle".into()))?
                .map_err(|e| StreamError::Transport(e.to_string()))?;
            let Some(bytes) = chunk else {
                return Err(StreamError::Transport(
                    "stream closed without stream-end".into(),
                ));
            };
            let events = decoder
                .push_chunk(&bytes)
                .map_err(|e| abort(AbortReason::MalformedControl, e.to_string()))?;
            let mut frames = Vec::with_capacity(events.len());
            for event in events {
                let frame = StreamFrame::classify(event.event.as_deref(), &event.data)
                    .map_err(|e| abort(AbortReason::MalformedControl, e.to_string()))?;
                frames.push(frame);
            }
            if self.handle_batch(frames).await? {
                self.sink.flush().await?;
                return Ok(());
            }
        }
    }

    /// Handle the frames of one network read. Returns whether the stream
    /// ended. An offer in the same read as `stream-end` is never paid
    /// (streaming.md, "Refill timing").
    async fn handle_batch(&mut self, frames: Vec<StreamFrame>) -> Result<bool, StreamError> {
        let ends_in_batch = frames
            .iter()
            .any(|frame| matches!(frame, StreamFrame::StreamEnd(_)));
        for frame in frames {
            match frame {
                StreamFrame::Application { data, .. } => {
                    self.ready_guard()?;
                    self.write(&data).await?;
                }
                StreamFrame::Resume(resume) => self.resumed(resume)?,
                StreamFrame::PaymentRequired(offer) if !ends_in_batch => self.refill(offer).await?,
                StreamFrame::PaymentRequired(_) | StreamFrame::UnknownControl => {}
                StreamFrame::PaymentResponse(receipt) => {
                    self.payer.apply_receipt(&receipt)?;
                    self.summary.receipts_applied += 1;
                }
                StreamFrame::StreamEnd(end) => {
                    self.summary.end = Some(end);
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn ready_guard(&mut self) -> Result<&mut RefillGuard, StreamError> {
        match &mut self.guard {
            GuardState::Ready(guard) => Ok(guard),
            GuardState::Resuming { .. } => Err(abort(
                AbortReason::MalformedControl,
                "a resumed stream did not say where it resumes",
            )),
        }
    }

    fn resumed(&mut self, resume: StreamResume) -> Result<(), StreamError> {
        let GuardState::Resuming { pinned, target } = &self.guard else {
            return Err(abort(AbortReason::MalformedControl, "resumed twice"));
        };
        if resume.replay.id != target.id || resume.from != target.from || resume.chunk == 0 {
            return Err(abort(
                AbortReason::MalformedControl,
                "the server resumed another stream or position",
            ));
        }
        let guard =
            RefillGuard::resumed(pinned.clone(), self.client.limits, &target.id, resume.chunk);
        self.guard = GuardState::Ready(guard);
        self.summary.resumed = Some(resume);
        Ok(())
    }

    async fn write(&mut self, data: &str) -> Result<(), StreamError> {
        match self.client.encoding {
            DataEncoding::Base64 => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .map_err(|e| StreamError::Transport(format!("data is not base64: {e}")))?;
                self.sink.write_all(&bytes).await?;
                self.summary.bytes_written += bytes.len() as u64;
            }
            DataEncoding::Utf8 => {
                self.sink.write_all(data.as_bytes()).await?;
                self.sink.write_all(b"\n").await?;
                self.summary.bytes_written += data.len() as u64 + 1;
            }
        }
        Ok(())
    }

    async fn refill(&mut self, offer: PaymentRequiredFrame) -> Result<(), StreamError> {
        let accepted = self.ready_guard()?.accept(&offer)?;
        if accepted.is_reoffer {
            self.payer.abandon(accepted.chunk);
        }
        let payment = self.payer.pay_refill(accepted.chunk, &offer).await?;
        self.summary.payments_sent += 1;
        let outcome = self.client.send_refill(self.url, &payment).await;
        self.summary.refill_outcomes.push(outcome);
        Ok(())
    }
}

/// An offer the guard accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedOffer {
    /// The chunk to pay.
    pub chunk: u64,
    /// Whether this re-offers a chunk already paid once.
    pub is_reoffer: bool,
}

/// Client-side checks on refill offers (streaming.md, "Pinned Terms").
#[derive(Debug)]
pub struct RefillGuard {
    pinned: PinnedTerms,
    limits: StreamLimits,
    stream_id: Option<StreamId>,
    offered_chunk: u64,
    attempts: u32,
    /// Chunks paid on earlier connections, which the limits do not count.
    chunks_before: u64,
}

impl RefillGuard {
    /// A guard for a stream whose chunk 1 was paid against `pinned`.
    pub fn new(pinned: PinnedTerms, limits: StreamLimits) -> Self {
        Self {
            pinned,
            limits,
            stream_id: None,
            offered_chunk: 1,
            attempts: 1,
            chunks_before: 0,
        }
    }

    /// A guard for stream `id`, resumed after `chunk` was paid.
    pub fn resumed(pinned: PinnedTerms, limits: StreamLimits, id: &StreamId, chunk: u64) -> Self {
        assert!(chunk >= 1, "only a paid stream is resumed");
        Self {
            pinned,
            limits,
            stream_id: Some(id.clone()),
            offered_chunk: chunk,
            // The paid chunk is never offered again.
            attempts: MAX_REFILL_ATTEMPTS_PER_CHUNK,
            chunks_before: chunk,
        }
    }

    /// Validate an offer and record it.
    pub fn accept(&mut self, offer: &PaymentRequiredFrame) -> Result<AcceptedOffer, StreamError> {
        let (id, chunk) = self.read_target(offer)?;
        if chunk == self.offered_chunk + 1 {
            self.check_limits(chunk)?;
            self.stream_id = Some(id);
            self.offered_chunk = chunk;
            self.attempts = 1;
            return Ok(AcceptedOffer {
                chunk,
                is_reoffer: false,
            });
        }
        if chunk != self.offered_chunk || chunk < 2 {
            return Err(abort(
                AbortReason::InvalidOffer,
                format!("unexpected chunk {chunk}"),
            ));
        }
        if self.attempts >= MAX_REFILL_ATTEMPTS_PER_CHUNK {
            return Err(abort(
                AbortReason::TooManyAttempts,
                format!("chunk {chunk} offered more than {MAX_REFILL_ATTEMPTS_PER_CHUNK} times"),
            ));
        }
        self.attempts += 1;
        Ok(AcceptedOffer {
            chunk,
            is_reoffer: true,
        })
    }

    /// The stream id and chunk every entry of the offer agrees on.
    fn read_target(&self, offer: &PaymentRequiredFrame) -> Result<(StreamId, u64), StreamError> {
        if offer.x402_version != X402_VERSION_V2 || offer.accepts.is_empty() {
            return Err(abort(AbortReason::InvalidOffer, "not an x402 v2 offer"));
        }
        let mut target: Option<(StreamId, u64)> = None;
        for requirements in &offer.accepts {
            if !self.pinned.matches(requirements) {
                return Err(abort(
                    AbortReason::PinnedTermsChanged,
                    "refill changed scheme, network, asset, payTo, amount, paymentFlow or assetTransferMethod",
                ));
            }
            let Ok(Some(StreamOffer::Refill(refill))) =
                StreamOffer::from_extra(&requirements.extra)
            else {
                return Err(abort(
                    AbortReason::InvalidOffer,
                    "entry without a refill extra.stream",
                ));
            };
            let entry = (refill.id().clone(), refill.chunk());
            if target.as_ref().is_some_and(|first| *first != entry) {
                return Err(abort(
                    AbortReason::InvalidOffer,
                    "entries disagree on extra.stream",
                ));
            }
            target = Some(entry);
        }
        let (id, chunk) = target.expect("accepts is not empty");
        if self.stream_id.as_ref().is_some_and(|known| *known != id) {
            return Err(abort(
                AbortReason::InvalidOffer,
                "offer names another stream",
            ));
        }
        Ok((id, chunk))
    }

    fn check_limits(&self, chunk: u64) -> Result<(), StreamError> {
        let bought = chunk - self.chunks_before;
        if self.limits.max_chunks.is_some_and(|max| bought > max) {
            return Err(abort(
                AbortReason::MaxChunks,
                format!("chunk {chunk} is over the limit"),
            ));
        }
        if let Some(max_total) = self.limits.max_total {
            let amount: u64 = self
                .pinned
                .amount()
                .parse()
                .map_err(|_| abort(AbortReason::InvalidOffer, "amount is not atomic units"))?;
            let total = amount.checked_mul(bought);
            if total.is_none_or(|total| total > max_total) {
                return Err(abort(
                    AbortReason::MaxTotal,
                    format!("chunk {chunk} would exceed {max_total}"),
                ));
            }
        }
        Ok(())
    }
}

fn decode_payment_required(
    headers: &reqwest::header::HeaderMap,
) -> Result<PaymentRequiredFrame, StreamError> {
    let value = headers
        .get(PAYMENT_REQUIRED_HEADER)
        .ok_or_else(|| StreamError::Open("402 without PAYMENT-REQUIRED".into()))?;
    if value.len() > PAYMENT_REQUIRED_HEADER_BYTES_MAX {
        return Err(StreamError::Open("PAYMENT-REQUIRED too large".into()));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.as_bytes())
        .map_err(|e| StreamError::Open(format!("PAYMENT-REQUIRED is not base64: {e}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| StreamError::Open(format!("PAYMENT-REQUIRED shape: {e}")))
}

#[cfg(test)]
#[path = "stream_tests.rs"]
mod tests;
