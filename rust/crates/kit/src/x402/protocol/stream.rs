//! Wire types of x402 metered streaming (`specs/transports-v2/streaming.md`
//! and its HTTP binding in `http.md`, x402 PR #4759).
//!
//! A metered stream is one streaming response paid as a sequence of ordinary
//! x402 payments, one per fixed-size chunk. Everything a peer sends is parsed
//! into the types here at the boundary, so the server and client state
//! machines only ever see validated values: a [`StreamId`] has the spec's
//! format, a [`StreamOffer`] is either a valid open offer or a valid refill
//! target, and a control frame is one of the three known messages.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::x402::Error;

/// Request header a client sends on the paid open request to opt in.
pub const PAYMENT_STREAM_HEADER: &str = "PAYMENT-STREAM";

/// [`PAYMENT_STREAM_HEADER`] value for this version of the HTTP binding.
pub const PAYMENT_STREAM_VERSION: &str = "v1";

/// Event-name prefix reserved for protocol control messages.
pub const CONTROL_EVENT_PREFIX: &str = "x402-";

/// SSE event name of the `payment-required` control message.
pub const EVENT_PAYMENT_REQUIRED: &str = "x402-payment-required";

/// SSE event name of the `payment-response` control message.
pub const EVENT_PAYMENT_RESPONSE: &str = "x402-payment-response";

/// SSE event name of the `stream-end` control message.
pub const EVENT_STREAM_END: &str = "x402-stream-end";

/// SSE event name of the `stream-resume` control message (replay proposal).
pub const EVENT_STREAM_RESUME: &str = "x402-stream-resume";

/// Request header naming the stream to resume and the unit to resume from
/// (replay proposal), as [`ResumeTarget`] formats it.
pub const PAYMENT_STREAM_RESUME_HEADER: &str = "PAYMENT-STREAM-RESUME";

/// `PaymentRequired.error` for a resume without a valid wallet proof.
pub const REPLAY_UNAUTHORIZED: &str = "replay_unauthorized";

/// Longest replay window either side accepts: a year. Past it a window is a
/// typo, and the bound keeps `now + window` far from overflow.
pub const REPLAY_WINDOW_SECONDS_MAX: u64 = 366 * 24 * 60 * 60;

/// SSE event name application frames default to.
pub const EVENT_APPLICATION_DEFAULT: &str = "message";

/// `PaymentRequired.error` for a paid open request that lacked the opt-in.
pub const STREAMING_NOT_SUPPORTED: &str = "streaming_not_supported";

/// Key `extra.stream` is reserved under in `PaymentRequirements.extra`.
pub const STREAM_EXTRA_KEY: &str = "stream";

/// Payments a client may send for one chunk: the first offer plus one
/// re-offer (streaming.md, "Failure Handling": "capped at 2 attempts per
/// chunk").
pub const MAX_REFILL_ATTEMPTS_PER_CHUNK: u32 = 2;

/// Shortest stream id the spec allows (`[A-Za-z0-9_-]`, 22–128 chars).
pub const STREAM_ID_LENGTH_MIN: usize = 22;

/// Longest stream id the spec allows.
pub const STREAM_ID_LENGTH_MAX: usize = 128;

/// Random bytes in a minted stream id: the spec's floor of 128 bits.
const STREAM_ID_ENTROPY_BYTES: usize = 16;
const _: () = assert!(STREAM_ID_ENTROPY_BYTES * 8 >= 128, "spec floor is 128 bits");

/// Prefix of minted ids, matching the TypeScript reference (`ms_<32 hex>`).
const STREAM_ID_PREFIX: &str = "ms_";

/// Largest chunk number either side accepts. A stream of `u32::MAX` chunks is
/// already absurd; the bound keeps every `chunk * amount` product far from
/// `u64` overflow for any realistic price.
pub const CHUNK_NUMBER_MAX: u64 = u32::MAX as u64;

/// Largest `unitsPerChunk` a server may advertise, for the same reason.
pub const UNITS_PER_CHUNK_MAX: u64 = u32::MAX as u64;

// ── Stream id ──

/// `extra.stream.id`: a server-minted opaque token with at least 128 bits of
/// entropy. Only [`StreamId::mint`] and [`StreamId::parse`] construct one.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StreamId(String);

impl StreamId {
    /// Mint a fresh id from the operating system's random source.
    pub fn mint() -> Result<Self, Error> {
        let mut entropy = [0u8; STREAM_ID_ENTROPY_BYTES];
        getrandom::fill(&mut entropy)
            .map_err(|e| Error::Other(format!("stream id entropy unavailable: {e}")))?;
        let mut id = String::with_capacity(STREAM_ID_PREFIX.len() + 2 * entropy.len());
        id.push_str(STREAM_ID_PREFIX);
        for byte in entropy {
            id.push_str(&format!("{byte:02x}"));
        }
        let id = Self::parse(&id)?;
        assert!(id.0.len() >= STREAM_ID_LENGTH_MIN);
        Ok(id)
    }

    /// Validate an id received on the wire.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let length_ok = (STREAM_ID_LENGTH_MIN..=STREAM_ID_LENGTH_MAX).contains(&value.len());
        let charset_ok = value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
        if length_ok && charset_ok {
            return Ok(Self(value.to_string()));
        }
        Err(Error::Other(format!("invalid extra.stream.id: {value:?}")))
    }

    /// The id as sent on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for StreamId {
    type Error = Error;
    fn try_from(value: String) -> Result<Self, Error> {
        Self::parse(&value)
    }
}

impl From<StreamId> for String {
    fn from(id: StreamId) -> String {
        id.0
    }
}

impl fmt::Debug for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StreamId({})", self.0)
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

// ── extra.stream ──

/// Metering metadata of an open offer (`extra.stream` with `chunk: 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenStreamOffer {
    unit: Option<String>,
    units_per_chunk: Option<u64>,
    max_chunks: Option<u64>,
    refill_at: Option<u64>,
    replay: Option<ReplayWindow>,
}

/// `extra.stream.replay`: for at least how long the server sends paid units
/// again, free, to the wallet that paid for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ReplayWindowWire", into = "ReplayWindowWire")]
pub struct ReplayWindow {
    seconds: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReplayWindowWire {
    window_seconds: u64,
}

impl ReplayWindow {
    /// A window of `1..=REPLAY_WINDOW_SECONDS_MAX` seconds.
    pub fn new(seconds: u64) -> Result<Self, Error> {
        if !(1..=REPLAY_WINDOW_SECONDS_MAX).contains(&seconds) {
            return Err(stream_err("extra.stream.replay.windowSeconds out of range"));
        }
        Ok(Self { seconds })
    }

    /// The window's length.
    pub fn seconds(self) -> u64 {
        self.seconds
    }
}

impl TryFrom<ReplayWindowWire> for ReplayWindow {
    type Error = Error;
    fn try_from(wire: ReplayWindowWire) -> Result<Self, Error> {
        Self::new(wire.window_seconds)
    }
}

impl From<ReplayWindow> for ReplayWindowWire {
    fn from(window: ReplayWindow) -> Self {
        Self {
            window_seconds: window.seconds,
        }
    }
}

impl OpenStreamOffer {
    /// Validate an open offer against the spec's field rules.
    pub fn new(
        unit: Option<String>,
        units_per_chunk: Option<u64>,
        max_chunks: Option<u64>,
        refill_at: Option<u64>,
    ) -> Result<Self, Error> {
        if unit.as_deref() == Some("") {
            return Err(stream_err("extra.stream.unit must not be empty"));
        }
        if let Some(units) = units_per_chunk {
            if units == 0 || units > UNITS_PER_CHUNK_MAX {
                return Err(stream_err("extra.stream.unitsPerChunk out of range"));
            }
        }
        if let Some(chunks) = max_chunks {
            if chunks == 0 || chunks > CHUNK_NUMBER_MAX {
                return Err(stream_err("extra.stream.maxChunks out of range"));
            }
        }
        if let Some(refill_at) = refill_at {
            check_refill_at(refill_at, units_per_chunk)?;
        }
        Ok(Self {
            unit,
            units_per_chunk,
            max_chunks,
            refill_at,
            replay: None,
        })
    }

    /// Advertise that paid units can be replayed.
    pub fn with_replay(mut self, replay: Option<ReplayWindow>) -> Self {
        self.replay = replay;
        self
    }

    /// The replay window, when the server offers one.
    pub fn replay(&self) -> Option<ReplayWindow> {
        self.replay
    }

    /// Advisory unit name (`"second"`, `"token"`, ...).
    pub fn unit(&self) -> Option<&str> {
        self.unit.as_deref()
    }

    /// Units per chunk, when advertised.
    pub fn units_per_chunk(&self) -> Option<u64> {
        self.units_per_chunk
    }

    /// The server's chunk limit, when bounded.
    pub fn max_chunks(&self) -> Option<u64> {
        self.max_chunks
    }

    /// Prefetch threshold within each chunk, when enabled.
    pub fn refill_at(&self) -> Option<u64> {
        self.refill_at
    }
}

/// `ceil(unitsPerChunk / 2) <= refillAt <= unitsPerChunk`, and `refillAt`
/// requires `unitsPerChunk` (streaming.md, `extra.stream` table).
fn check_refill_at(refill_at: u64, units_per_chunk: Option<u64>) -> Result<(), Error> {
    let Some(units) = units_per_chunk else {
        return Err(stream_err("extra.stream.refillAt requires unitsPerChunk"));
    };
    let minimum = units.div_ceil(2);
    if refill_at < minimum || refill_at > units {
        return Err(stream_err(format!(
            "extra.stream.refillAt {refill_at} outside {minimum}..={units}"
        )));
    }
    Ok(())
}

/// The chunk a refill buys (`extra.stream` with `id` and `chunk >= 2`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RefillTarget {
    id: StreamId,
    chunk: u64,
}

impl RefillTarget {
    /// Validate a refill target.
    pub fn new(id: StreamId, chunk: u64) -> Result<Self, Error> {
        if !(2..=CHUNK_NUMBER_MAX).contains(&chunk) {
            return Err(stream_err(format!("refill chunk {chunk} out of range")));
        }
        Ok(Self { id, chunk })
    }

    /// The stream this refill belongs to.
    pub fn id(&self) -> &StreamId {
        &self.id
    }

    /// The 1-based chunk number being bought (`>= 2`).
    pub fn chunk(&self) -> u64 {
        self.chunk
    }
}

/// A validated `accepts[].extra.stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StreamExtraWire", into = "StreamExtraWire")]
pub enum StreamOffer {
    /// Chunk 1, offered in the initial 402.
    Open(OpenStreamOffer),
    /// Chunk `>= 2` of an open stream.
    Refill(RefillTarget),
}

impl StreamOffer {
    /// The chunk number this offer buys.
    pub fn chunk(&self) -> u64 {
        match self {
            Self::Open(_) => 1,
            Self::Refill(target) => target.chunk,
        }
    }

    /// Read `extra.stream` from a requirement's `extra` object, if present.
    pub fn from_extra(extra: &Map<String, Value>) -> Result<Option<Self>, Error> {
        let Some(value) = extra.get(STREAM_EXTRA_KEY) else {
            return Ok(None);
        };
        serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|e| stream_err(format!("invalid extra.stream: {e}")))
    }

    /// Set `extra.stream` on a requirement's `extra` object.
    pub fn write_to_extra(&self, extra: &mut Map<String, Value>) -> Result<(), Error> {
        let value = serde_json::to_value(self)
            .map_err(|e| Error::Other(format!("extra.stream serialization failed: {e}")))?;
        extra.insert(STREAM_EXTRA_KEY.to_string(), value);
        Ok(())
    }
}

/// The flat JSON shape `extra.stream` takes on the wire. Never escapes this
/// module: [`StreamOffer`] is the validated form.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StreamExtraWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    chunk: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    units_per_chunk: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_chunks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refill_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replay: Option<ReplayWindow>,
}

impl TryFrom<StreamExtraWire> for StreamOffer {
    type Error = Error;

    fn try_from(wire: StreamExtraWire) -> Result<Self, Error> {
        let Some(id) = wire.id else {
            if wire.chunk != 1 {
                return Err(stream_err("an open offer must have chunk 1"));
            }
            let open = OpenStreamOffer::new(
                wire.unit,
                wire.units_per_chunk,
                wire.max_chunks,
                wire.refill_at,
            )?
            .with_replay(wire.replay);
            return Ok(Self::Open(open));
        };
        // A refill carries only `id` and `chunk`: metering metadata is fixed at
        // open, so a refill that restates it is malformed rather than ignored.
        let has_metadata = wire.unit.is_some()
            || wire.units_per_chunk.is_some()
            || wire.max_chunks.is_some()
            || wire.refill_at.is_some()
            || wire.replay.is_some();
        if has_metadata {
            return Err(stream_err(
                "a refill extra.stream carries only id and chunk",
            ));
        }
        Ok(Self::Refill(RefillTarget::new(
            StreamId::parse(&id)?,
            wire.chunk,
        )?))
    }
}

impl From<StreamOffer> for StreamExtraWire {
    fn from(offer: StreamOffer) -> Self {
        match offer {
            StreamOffer::Open(open) => Self {
                id: None,
                chunk: 1,
                unit: open.unit,
                units_per_chunk: open.units_per_chunk,
                max_chunks: open.max_chunks,
                refill_at: open.refill_at,
                replay: open.replay,
            },
            StreamOffer::Refill(target) => Self {
                id: Some(target.id.0),
                chunk: target.chunk,
                unit: None,
                units_per_chunk: None,
                max_chunks: None,
                refill_at: None,
                replay: None,
            },
        }
    }
}

// ── Pinned terms ──

/// Payment flow of a requirement (x402 v2 §6.1): `extra.paymentFlow`, absent
/// meaning `authorization`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PaymentFlow {
    /// Verify, deliver, settle when the chunk closes.
    Authorization,
    /// Settle, then deliver.
    Upfront,
    /// Lock the maximum, deliver, settle the actual amount.
    Escrow,
}

impl PaymentFlow {
    /// Read `extra.paymentFlow`.
    pub fn from_extra(extra: &Map<String, Value>) -> Result<Self, Error> {
        match extra.get("paymentFlow") {
            None => Ok(Self::Authorization),
            Some(value) => serde_json::from_value(value.clone())
                .map_err(|_| stream_err(format!("unknown extra.paymentFlow {value}"))),
        }
    }
}

/// The scheme-agnostic part of one `accepts[]` entry: what streaming reads
/// and pins. Scheme-specific `extra` fields ride along untouched.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfferedRequirements {
    /// Payment scheme (`"batch-settlement"`, `"exact"`, ...).
    pub scheme: String,
    /// CAIP-2 network.
    pub network: String,
    /// Maximum price of one chunk, in atomic units.
    pub amount: String,
    /// Asset address.
    pub asset: String,
    /// Recipient.
    pub pay_to: String,
    /// Completion window in seconds.
    pub max_timeout_seconds: u64,
    /// Scheme `extra`, including `stream`.
    #[serde(default)]
    pub extra: Map<String, Value>,
}

/// Terms every refill offer must preserve from the open (streaming.md,
/// "Pinned Terms").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedTerms {
    scheme: String,
    network: String,
    asset: String,
    pay_to: String,
    amount: String,
    payment_flow: PaymentFlow,
    asset_transfer_method: Option<String>,
}

impl PinnedTerms {
    /// Pin the terms of the requirement chunk 1 was paid against.
    pub fn of(requirements: &OfferedRequirements) -> Result<Self, Error> {
        let asset_transfer_method = match requirements.extra.get("assetTransferMethod") {
            None => None,
            Some(Value::String(method)) => Some(method.clone()),
            Some(other) => return Err(stream_err(format!("invalid assetTransferMethod {other}"))),
        };
        Ok(Self {
            scheme: requirements.scheme.clone(),
            network: requirements.network.clone(),
            asset: requirements.asset.clone(),
            pay_to: requirements.pay_to.clone(),
            amount: requirements.amount.clone(),
            payment_flow: PaymentFlow::from_extra(&requirements.extra)?,
            asset_transfer_method,
        })
    }

    /// Whether `requirements` preserves every pinned field.
    pub fn matches(&self, requirements: &OfferedRequirements) -> bool {
        Self::of(requirements).is_ok_and(|other| other == *self)
    }

    /// The pinned per-chunk price, in atomic units.
    pub fn amount(&self) -> &str {
        &self.amount
    }

    /// The pinned payment flow.
    pub fn payment_flow(&self) -> PaymentFlow {
        self.payment_flow
    }
}

// ── Control messages ──

/// Payload of `payment-required`: a `PaymentRequired` whose every entry
/// carries a refill `extra.stream`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequiredFrame {
    /// x402 protocol version; streaming is v2 only.
    pub x402_version: u64,
    /// Resource info, echoed opaquely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<Value>,
    /// Offers for the next chunk.
    pub accepts: Vec<OfferedRequirements>,
    /// Why a previous attempt was rejected, on a re-offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Protocol extensions, such as the `sign-in-with-x` challenge a resume
    /// answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

/// Payload of `payment-response`: the receipt for one chunk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentResponseFrame {
    /// The chunk the receipt is for.
    pub chunk: u64,
    /// Units billed for the chunk.
    pub units_charged: u64,
    /// The scheme's `SettlementResponse`, carrying at least `success`.
    pub settlement_response: Value,
    /// What the payer can have replayed from now on (replay proposal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayGrant>,
}

/// The replay a receipt grants: the units paid for so far on a stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayGrant {
    /// The stream to resume.
    pub id: StreamId,
    /// Units paid for, from the first.
    pub units: u64,
    /// Unix seconds until which the server replays them, at least.
    pub expires_at: u64,
}

/// Payload of `stream-resume`, the first message of a resumed stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamResume {
    /// The last chunk paid for; the next offer is for the one after it.
    pub chunk: u64,
    /// Units delivered before this connection's first one.
    pub from: u64,
    /// The replay granted by the payments so far.
    pub replay: ReplayGrant,
}

/// Where a client wants a stream resumed: `<id>;from=<units>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeTarget {
    /// The stream.
    pub id: StreamId,
    /// Units to skip; 0 replays from the start.
    pub from: u64,
}

impl ResumeTarget {
    /// Parse a [`PAYMENT_STREAM_RESUME_HEADER`] value.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let (id, from) = value
            .split_once(";from=")
            .ok_or_else(|| stream_err("a resume names <id>;from=<units>"))?;
        // `parse` alone would take a leading `+`.
        if !is_atomic_amount(from) {
            return Err(stream_err("resume position is not a number"));
        }
        Ok(Self {
            id: StreamId::parse(id)?,
            from: from
                .parse()
                .map_err(|_| stream_err("resume position out of range"))?,
        })
    }
}

impl fmt::Display for ResumeTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{};from={}", self.id, self.from)
    }
}

impl PaymentResponseFrame {
    /// `settlementResponse.success`; validated at parse.
    pub fn is_success(&self) -> bool {
        self.settlement_response
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }
}

/// Why a stream ended (streaming.md, `stream-end.reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// Generation finished normally.
    Complete,
    /// The refill timer expired before a valid refill arrived.
    PaymentTimeout,
    /// A refill was rejected with no re-offer, or settlement failed.
    PaymentFailed,
    /// Settlement outcome unknown.
    PaymentUnresolved,
    /// The server's chunk limit was reached.
    MaxChunks,
    /// The client disconnected.
    ClientClosed,
    /// An application or server error ended the stream.
    Error,
    /// A reason this client does not know. Clients must tolerate protocol
    /// growth; a server never emits it.
    #[serde(other)]
    Unknown,
}

/// Payload of `stream-end`: the terminal summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamEnd {
    /// Chunks the payer was charged for.
    pub chunks_purchased: u64,
    /// Units delivered.
    pub units_delivered: u64,
    /// Total charged, in atomic units (a decimal string).
    pub total_charged: String,
    /// Why the stream ended.
    pub reason: EndReason,
}

/// One SSE event, classified.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamFrame {
    /// Application data, under its own event name.
    Application {
        /// Event name (`message` unless the application chose another).
        event: String,
        /// Event data.
        data: String,
    },
    /// Refill offer.
    PaymentRequired(PaymentRequiredFrame),
    /// Chunk receipt.
    PaymentResponse(PaymentResponseFrame),
    /// Terminal summary.
    StreamEnd(StreamEnd),
    /// Start of a resumed stream.
    Resume(StreamResume),
    /// A future `x402-*` control message; clients ignore it.
    UnknownControl,
}

impl StreamFrame {
    /// Classify an event. A known control message with an invalid payload is
    /// an error: the client cannot follow a stream whose payment state it
    /// cannot read.
    pub fn classify(event: Option<&str>, data: &str) -> Result<Self, Error> {
        let event = event.unwrap_or(EVENT_APPLICATION_DEFAULT);
        match event {
            EVENT_PAYMENT_REQUIRED => Ok(Self::PaymentRequired(parse_control(event, data)?)),
            EVENT_PAYMENT_RESPONSE => {
                let frame: PaymentResponseFrame = parse_control(event, data)?;
                if !frame
                    .settlement_response
                    .get("success")
                    .is_some_and(Value::is_boolean)
                {
                    return Err(stream_err(
                        "payment-response settlementResponse.success missing",
                    ));
                }
                Ok(Self::PaymentResponse(frame))
            }
            EVENT_STREAM_RESUME => Ok(Self::Resume(parse_control(event, data)?)),
            EVENT_STREAM_END => {
                let end: StreamEnd = parse_control(event, data)?;
                if !is_atomic_amount(&end.total_charged) {
                    return Err(stream_err("stream-end totalCharged is not atomic units"));
                }
                Ok(Self::StreamEnd(end))
            }
            other if other.starts_with(CONTROL_EVENT_PREFIX) => Ok(Self::UnknownControl),
            other => Ok(Self::Application {
                event: other.to_string(),
                data: data.to_string(),
            }),
        }
    }
}

fn parse_control<T: serde::de::DeserializeOwned>(event: &str, data: &str) -> Result<T, Error> {
    serde_json::from_str(data)
        .map_err(|e| stream_err(format!("{event} has an invalid payload: {e}")))
}

/// A non-empty string of ASCII digits.
pub fn is_atomic_amount(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

// ── Refill outcomes ──

/// Result of one refill request (streaming.md, "Refill Validation and
/// Outcomes"), mapped to a status code by the HTTP binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefillOutcome {
    /// Accepted; the stream resumes.
    Granted,
    /// Rejected; the next control message re-offers or ends the stream.
    Rejected,
    /// Chunk already claimed or out of order; never settled.
    Conflict,
    /// Stream closed or unknown; never settled.
    Gone,
}

impl RefillOutcome {
    /// HTTP status of the outcome (http.md, "Refill Requests and Responses").
    pub fn http_status(self) -> u16 {
        match self {
            Self::Granted => 204,
            Self::Rejected => 402,
            Self::Conflict => 409,
            Self::Gone => 410,
        }
    }

    /// The outcome an HTTP refill status reports, if it is one of the four.
    pub fn from_http_status(status: u16) -> Option<Self> {
        match status {
            204 => Some(Self::Granted),
            402 => Some(Self::Rejected),
            409 => Some(Self::Conflict),
            410 => Some(Self::Gone),
            _ => None,
        }
    }
}

fn stream_err(detail: impl Into<String>) -> Error {
    Error::Other(detail.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn offer(value: Value) -> Result<StreamOffer, serde_json::Error> {
        serde_json::from_value(value)
    }

    #[test]
    fn minted_stream_ids_are_valid_and_distinct() {
        let first = StreamId::mint().unwrap();
        let second = StreamId::mint().unwrap();
        assert_ne!(first, second);
        assert_eq!(
            first.as_str().len(),
            STREAM_ID_PREFIX.len() + 2 * STREAM_ID_ENTROPY_BYTES
        );
        assert_eq!(StreamId::parse(first.as_str()).unwrap(), first);
    }

    #[test]
    fn stream_id_format_is_enforced_at_both_length_bounds() {
        let at_min = "a".repeat(STREAM_ID_LENGTH_MIN);
        let at_max = "Z".repeat(STREAM_ID_LENGTH_MAX);
        assert!(StreamId::parse(&at_min).is_ok());
        assert!(StreamId::parse(&at_max).is_ok());
        assert!(StreamId::parse(&at_min[1..]).is_err());
        assert!(StreamId::parse(&format!("{at_max}Z")).is_err());
        assert!(StreamId::parse("ms_9f3c7e2a81b44d0e9c6f1a2b-_").is_ok());
        assert!(StreamId::parse("ms_9f3c7e2a81b44d0e9c6f1a2b.c").is_err());
        assert!(StreamId::parse("ms_9f3c7e2a81b44d0e9c6f1a2b c").is_err());
    }

    #[test]
    fn open_offer_round_trips_the_spec_example() {
        let wire = json!({"chunk": 1, "unit": "token", "unitsPerChunk": 100, "maxChunks": 50, "refillAt": 50});
        let parsed = offer(wire.clone()).unwrap();
        let StreamOffer::Open(open) = &parsed else {
            panic!("expected an open offer");
        };
        assert_eq!(open.refill_at(), Some(50));
        assert_eq!(serde_json::to_value(&parsed).unwrap(), wire);
    }

    #[test]
    fn refill_offer_round_trips_the_spec_example() {
        let wire = json!({"id": "ms_9f3c7e2a81b44d0e9c6f1a2b3c4d5e6f", "chunk": 2});
        let parsed = offer(wire.clone()).unwrap();
        assert_eq!(parsed.chunk(), 2);
        assert!(matches!(parsed, StreamOffer::Refill(_)));
        assert_eq!(serde_json::to_value(&parsed).unwrap(), wire);
    }

    #[test]
    fn a_replay_window_round_trips_and_is_bounded() {
        let wire = json!({"chunk": 1, "unitsPerChunk": 2, "replay": {"windowSeconds": 300}});
        let parsed = offer(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), wire);
        for (seconds, ok) in [
            (0, false),
            (1, true),
            (REPLAY_WINDOW_SECONDS_MAX, true),
            (REPLAY_WINDOW_SECONDS_MAX + 1, false),
        ] {
            let wire = json!({"chunk": 1, "replay": {"windowSeconds": seconds}});
            assert_eq!(offer(wire).is_ok(), ok, "{seconds}");
        }
        let id = "ms_9f3c7e2a81b44d0e9c6f1a2b3c4d5e6f";
        let refill = json!({"id": id, "chunk": 2, "replay": {"windowSeconds": 300}});
        assert!(offer(refill).is_err(), "a refill carries no metadata");
    }

    #[test]
    fn a_resume_target_round_trips_and_refuses_anything_else() {
        let value = "ms_9f3c7e2a81b44d0e9c6f1a2b3c4d5e6f;from=34";
        let target = ResumeTarget::parse(value).unwrap();
        assert_eq!((target.from, target.to_string().as_str()), (34, value));
        let id = "ms_9f3c7e2a81b44d0e9c6f1a2b3c4d5e6f";
        for bad in [
            id.to_string(),
            format!("{id};from="),
            format!("{id};from=+1"),
            format!("{id};from=-1"),
            format!("{id};from=18446744073709551616"),
            "short;from=1".to_string(),
        ] {
            assert!(ResumeTarget::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn refill_at_bounds_follow_ceil_half_to_units_per_chunk() {
        // unitsPerChunk 5: the window is ceil(5/2)=3 ..= 5.
        for (refill_at, ok) in [(2, false), (3, true), (5, true), (6, false)] {
            let wire = json!({"chunk": 1, "unitsPerChunk": 5, "refillAt": refill_at});
            assert_eq!(offer(wire).is_ok(), ok, "refillAt {refill_at}");
        }
        assert!(
            offer(json!({"chunk": 1, "refillAt": 3})).is_err(),
            "refillAt needs unitsPerChunk"
        );
    }

    #[test]
    fn malformed_offers_are_refused() {
        assert!(
            offer(json!({"chunk": 2})).is_err(),
            "open offer must be chunk 1"
        );
        assert!(offer(json!({"chunk": 1, "unitsPerChunk": 0})).is_err());
        assert!(offer(json!({"chunk": 1, "maxChunks": 0})).is_err());
        assert!(offer(json!({"chunk": 1, "unit": ""})).is_err());
        let id = "ms_9f3c7e2a81b44d0e9c6f1a2b3c4d5e6f";
        assert!(
            offer(json!({"id": id, "chunk": 1})).is_err(),
            "refills start at chunk 2"
        );
        assert!(offer(json!({"id": "short", "chunk": 2})).is_err());
        assert!(offer(json!({"id": id, "chunk": 2, "unitsPerChunk": 5})).is_err());
        assert!(offer(json!({"id": id, "chunk": CHUNK_NUMBER_MAX + 1})).is_err());
    }

    fn requirements(amount: &str, extra: Value) -> OfferedRequirements {
        serde_json::from_value(json!({
            "scheme": "batch-settlement", "network": "solana:devnet", "amount": amount,
            "asset": "mint", "payTo": "receiver", "maxTimeoutSeconds": 300, "extra": extra,
        }))
        .unwrap()
    }

    #[test]
    fn pinned_terms_detect_each_changed_field() {
        let base = requirements("1000", json!({"feePayer": "a"}));
        let pinned = PinnedTerms::of(&base).unwrap();
        assert_eq!(pinned.payment_flow(), PaymentFlow::Authorization);
        // Transient scheme fields may change; pinned ones may not.
        assert!(pinned.matches(&requirements("1000", json!({"feePayer": "b"}))));
        assert!(pinned.matches(&requirements(
            "1000",
            json!({"paymentFlow": "authorization"})
        )));
        assert!(!pinned.matches(&requirements("1001", json!({}))));
        assert!(!pinned.matches(&requirements("1000", json!({"paymentFlow": "upfront"}))));
        assert!(!pinned.matches(&requirements(
            "1000",
            json!({"assetTransferMethod": "permit2"})
        )));
        for field in ["scheme", "network", "asset", "payTo"] {
            let mut changed = serde_json::to_value(&base).unwrap();
            changed[field] = json!("other");
            let changed: OfferedRequirements = serde_json::from_value(changed).unwrap();
            assert!(!pinned.matches(&changed), "{field}");
        }
    }

    #[test]
    fn control_frames_are_classified_and_validated() {
        let end = r#"{"chunksPurchased":2,"unitsDelivered":137,"totalCharged":"1370","reason":"complete"}"#;
        assert!(matches!(
            StreamFrame::classify(Some(EVENT_STREAM_END), end).unwrap(),
            StreamFrame::StreamEnd(StreamEnd {
                reason: EndReason::Complete,
                ..
            })
        ));
        let future = end.replace("complete", "future_reason");
        assert!(matches!(
            StreamFrame::classify(Some(EVENT_STREAM_END), &future).unwrap(),
            StreamFrame::StreamEnd(StreamEnd {
                reason: EndReason::Unknown,
                ..
            })
        ));
        let bad_total = end.replace("\"1370\"", "\"13.7\"");
        assert!(StreamFrame::classify(Some(EVENT_STREAM_END), &bad_total).is_err());

        let receipt = r#"{"chunk":1,"unitsCharged":100,"settlementResponse":{"success":true}}"#;
        assert!(matches!(
            StreamFrame::classify(Some(EVENT_PAYMENT_RESPONSE), receipt).unwrap(),
            StreamFrame::PaymentResponse(_)
        ));
        let no_success = r#"{"chunk":1,"unitsCharged":100,"settlementResponse":{}}"#;
        assert!(StreamFrame::classify(Some(EVENT_PAYMENT_RESPONSE), no_success).is_err());

        assert_eq!(
            StreamFrame::classify(Some("x402-future"), "{").unwrap(),
            StreamFrame::UnknownControl
        );
        assert!(matches!(
            StreamFrame::classify(None, "hi").unwrap(),
            StreamFrame::Application { event, .. } if event == "message"
        ));
    }

    /// A client echoes `accepted` from the typed batch requirement, so the
    /// type must carry `extra.stream`; dropping it would make every refill
    /// unroutable.
    #[test]
    fn batch_requirements_echo_extra_stream_unchanged() {
        use crate::x402::batch_settlement::BatchRequirements;
        let stream = json!({"id": "ms_9f3c7e2a81b44d0e9c6f1a2b3c4d5e6f", "chunk": 7});
        let wire = json!({
            "scheme": "batch-settlement", "network": "solana:devnet", "amount": "1000",
            "asset": "mint", "payTo": "receiver", "maxTimeoutSeconds": 300,
            "extra": {"feePayer": "fee", "withdrawDelay": 900, "tokenProgram": "tp", "stream": stream},
        });
        let typed: BatchRequirements = serde_json::from_value(wire).unwrap();
        let echoed = serde_json::to_value(&typed).unwrap();
        assert_eq!(echoed["extra"]["stream"], stream);
    }

    #[test]
    fn refill_outcomes_map_to_the_http_binding_statuses() {
        for (outcome, status) in [
            (RefillOutcome::Granted, 204),
            (RefillOutcome::Rejected, 402),
            (RefillOutcome::Conflict, 409),
            (RefillOutcome::Gone, 410),
        ] {
            assert_eq!(outcome.http_status(), status);
            assert_eq!(RefillOutcome::from_http_status(status), Some(outcome));
        }
        assert_eq!(RefillOutcome::from_http_status(200), None);
    }
}
