//! Metered x402 streaming for axum (x402 `http.md`, "Metered Streaming").
//!
//! [`paid_batch_stream`] mounts one path that both opens streams and accepts
//! their refills:
//!
//! - an unpaid request gets a `402` whose `accepts[].extra.stream` offers
//!   chunk 1;
//! - a paid open without `PAYMENT-STREAM: v1` gets a `402` with
//!   `streaming_not_supported`, before anything is verified;
//! - a paid open answers `200 text/event-stream` and hands a
//!   [`MeteredStream`] to the producer on its own task;
//! - a paid `POST` whose `accepted.extra.stream` names an open stream is a
//!   refill, answered with a bare status (`204`/`402`/`409`/`410`); the
//!   producer is never invoked for it;
//! - with [`StreamConfig::with_replay`], every `402` also carries a
//!   `sign-in-with-x` challenge, and a `GET` with `PAYMENT-STREAM-RESUME` and a
//!   signature over it from the paying wallet takes a paid stream up again.
//!   This is a proposal, not yet in the x402 specification.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{on, MethodFilter, MethodRouter};
use base64::Engine as _;
use tokio::sync::mpsc;

use crate::gate::{resource_url, PayKit};
use crate::x402::batch_settlement::errors as batch_codes;
use crate::x402::protocol::stream::{
    PaymentRequiredFrame, RefillOutcome, ResumeTarget, StreamOffer, PAYMENT_STREAM_HEADER,
    PAYMENT_STREAM_RESUME_HEADER, PAYMENT_STREAM_VERSION, REPLAY_UNAUTHORIZED,
    STREAMING_NOT_SUPPORTED,
};
use crate::x402::server::stream::{
    handle_refill, BatchChunkScheme, ChunkScheme, InMemoryStreamRegistry, MeteredStream,
    RefillRequest, ReplayLedger, ResumeRefusal, SendStatus, StreamConfig, StreamOpen,
    StreamRegistry, StreamReopen,
};
use crate::x402::server::BatchOutcome;
use crate::x402::{
    Error, PAYMENT_REQUIRED_HEADER, PAYMENT_SIGNATURE_HEADER, SIGN_IN_WITH_X_HEADER,
};

/// The open request, as the producer sees it.
#[derive(Debug, Clone)]
pub struct StreamRequest {
    /// Method of the open request.
    pub method: Method,
    /// URI of the open request.
    pub uri: Uri,
    /// Headers of the open request.
    pub headers: HeaderMap,
}

impl StreamRequest {
    fn of(request: Request) -> Self {
        let (parts, _body) = request.into_parts();
        Self {
            method: parts.method,
            uri: parts.uri,
            headers: parts.headers,
        }
    }
}

/// Sell a producer's output as a metered `batch-settlement` stream at
/// `price` per chunk. Requires a `fee_payer_signer` on the [`PayKit`].
///
/// The producer receives the open request and the stream, sends units with
/// [`MeteredStream::send_bytes`] / [`MeteredStream::send_event`], stops when a
/// send reports [`crate::x402::server::stream::SendStatus::Ended`], and calls
/// [`MeteredStream::end`] when done.
pub fn paid_batch_stream<P, Fut, S>(
    producer: P,
    price: &str,
    config: StreamConfig,
    pay: &PayKit,
) -> Result<MethodRouter<S>, Error>
where
    P: Fn(StreamRequest, MeteredStream<BatchChunkScheme>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
    S: Clone + Send + Sync + 'static,
{
    let replay = config
        .replay()
        .map(|window| ReplayLedger::new(window, config.units_per_chunk()));
    stream_route(producer, price, config, pay, replay)
}

/// [`paid_batch_stream`] with the ledger of paid streams given, so tests can
/// give one whose clock they move.
fn stream_route<P, Fut, S>(
    producer: P,
    price: &str,
    config: StreamConfig,
    pay: &PayKit,
    replay: Option<Arc<ReplayLedger>>,
) -> Result<MethodRouter<S>, Error>
where
    P: Fn(StreamRequest, MeteredStream<BatchChunkScheme>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
    S: Clone + Send + Sync + 'static,
{
    assert_eq!(
        replay.is_some(),
        config.replay().is_some(),
        "a route replays exactly when its offer says so"
    );
    let batch = pay.x402_batch().cloned().ok_or_else(|| {
        Error::Other("batch-settlement streams require a fee_payer_signer".into())
    })?;
    let route = Arc::new(StreamRoute {
        scheme: Arc::new(BatchChunkScheme::new(batch, price)?),
        registry: Arc::new(InMemoryStreamRegistry::new()),
        open_offer: config.open_offer()?,
        replay,
        config,
        producer: Arc::new(producer),
    });
    let handler = move |request: Request| {
        let route = route.clone();
        async move { route.serve(request).await }
    };
    Ok(on(MethodFilter::GET.or(MethodFilter::POST), handler))
}

struct StreamRoute<P> {
    scheme: Arc<BatchChunkScheme>,
    registry: Arc<dyn StreamRegistry<BatchOutcome>>,
    config: StreamConfig,
    open_offer: StreamOffer,
    /// Paid streams that can be taken up again, when the route allows it.
    replay: Option<Arc<ReplayLedger>>,
    producer: Arc<P>,
}

impl<P, Fut> StreamRoute<P>
where
    P: Fn(StreamRequest, MeteredStream<BatchChunkScheme>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    async fn serve(&self, request: Request) -> Response {
        let payment = request
            .headers()
            .get(PAYMENT_SIGNATURE_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let resource = resource_url(&request);
        let Some(payment) = payment else {
            if let (Some(ledger), Some(target)) = (&self.replay, resume_target(request.headers())) {
                return self.resume(ledger, &target, request, resource).await;
            }
            return self.challenge(resource.as_deref(), None).await;
        };
        // A refill is a paid POST naming an open stream, whatever method
        // opened it (http.md, "Refill Requests and Responses").
        if request.method() == Method::POST {
            let refill = RefillRequest {
                registry: self.registry.clone(),
                scheme: self.scheme.clone(),
                payment_header: payment.clone(),
            };
            if let Some(outcome) = handle_refill(refill).await {
                return refill_response(outcome);
            }
        }
        if !has_stream_opt_in(request.headers()) {
            let rejection = Rejection::Code(STREAMING_NOT_SUPPORTED);
            return self.challenge(resource.as_deref(), Some(rejection)).await;
        }
        self.open(request, &payment, resource).await
    }

    async fn open(&self, request: Request, payment: &str, resource: Option<String>) -> Response {
        let accepted = match self.scheme.inspect(payment) {
            Ok(inspection) => inspection.accepted,
            Err(error) => {
                let rejection = Rejection::Payment(payment, &error);
                return self.challenge(resource.as_deref(), Some(rejection)).await;
            }
        };
        // The open must echo the open offer exactly; anything else (a refill
        // target on an open, edited metering) is not what was offered.
        if StreamOffer::from_extra(&accepted.extra)
            .ok()
            .flatten()
            .as_ref()
            != Some(&self.open_offer)
        {
            let rejection = Rejection::Code(batch_codes::INVALID_PAYMENT_REQUIREMENTS);
            return self.challenge(resource.as_deref(), Some(rejection)).await;
        }
        let first_chunk = match self.scheme.verify(payment).await {
            Ok(verified) => verified,
            Err(rejection) => {
                match rejection.error() {
                    // The payment may be fine: the seller's chain access is not.
                    error @ Error::Rpc(_) => {
                        tracing::warn!(%error, "could not check a stream's first payment");
                    }
                    error => tracing::info!(%error, "stream open payment rejected"),
                }
                let rejection = Rejection::Payment(payment, rejection.error());
                return self.challenge(resource.as_deref(), Some(rejection)).await;
            }
        };
        let open = StreamOpen {
            scheme: self.scheme.clone(),
            registry: self.registry.clone(),
            config: self.config.clone(),
            first_chunk,
            accepted,
            resource,
            replay: self.replay.clone(),
        };
        let (mut stream, frames) = match MeteredStream::open(open).await {
            Ok(opened) => opened,
            Err(error) => {
                tracing::error!(error = %error, "metered stream could not open");
                return (StatusCode::INTERNAL_SERVER_ERROR, "stream could not open")
                    .into_response();
            }
        };
        let stream_request = StreamRequest::of(request);
        let producer = self.producer.clone();
        tokio::spawn(async move {
            match stream.prepare().await {
                Ok(SendStatus::Delivered) => producer(stream_request, stream).await,
                Ok(SendStatus::Ended(end)) => {
                    tracing::warn!(reason = ?end.reason, "metered stream ended before it started");
                }
                Err(error) => tracing::error!(error = %error, "metered stream not prepared"),
            }
        });
        sse_response(frames)
    }

    /// Answer a request to take up a paid stream again.
    async fn resume(
        &self,
        ledger: &Arc<ReplayLedger>,
        target: &str,
        request: Request,
        resource: Option<String>,
    ) -> Response {
        let headers = request.headers();
        let proof = headers
            .get(SIGN_IN_WITH_X_HEADER)
            .and_then(|value| value.to_str().ok());
        let (Some(url), Some(proof), true) = (&resource, proof, has_stream_opt_in(headers)) else {
            return self.refuse_resume(resource.as_deref()).await;
        };
        let Ok(target) = ResumeTarget::parse(target) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let proof = match ledger.authenticate(proof, url) {
            Ok(proof) => proof,
            Err(error) => {
                tracing::info!(%error, "stream resume proof rejected");
                return self.refuse_resume(Some(url)).await;
            }
        };
        let resumable = match ledger.resume(&target, url, proof) {
            Ok(resumable) => resumable,
            Err(ResumeRefusal::Unauthorized) => return self.refuse_resume(Some(url)).await,
            Err(ResumeRefusal::Gone) => return no_store(StatusCode::GONE),
            Err(ResumeRefusal::Conflict) => return no_store(StatusCode::CONFLICT),
            Err(ResumeRefusal::OutOfRange) => {
                return no_store(StatusCode::RANGE_NOT_SATISFIABLE);
            }
        };
        let reopen = StreamReopen {
            scheme: self.scheme.clone(),
            registry: self.registry.clone(),
            config: self.config.clone(),
            resumable,
            from: target.from,
        };
        match MeteredStream::resume(reopen).await {
            Ok((stream, frames)) => {
                tokio::spawn((self.producer)(StreamRequest::of(request), stream));
                sse_response(frames)
            }
            Err(error) => {
                tracing::error!(error = %error, "metered stream could not resume");
                no_store(StatusCode::INTERNAL_SERVER_ERROR)
            }
        }
    }

    async fn refuse_resume(&self, resource: Option<&str>) -> Response {
        self.challenge(resource, Some(Rejection::Code(REPLAY_UNAUTHORIZED)))
            .await
    }

    async fn challenge(
        &self,
        resource: Option<&str>,
        rejection: Option<Rejection<'_>>,
    ) -> Response {
        let failure = match &rejection {
            Some(Rejection::Payment(header, error)) => Some((*header, *error)),
            _ => None,
        };
        let mut frame = match self.scheme.offer(&self.open_offer, resource, failure).await {
            Ok(frame) => frame,
            Err(error) => {
                tracing::warn!(error = %error, "stream challenge unavailable");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "payment challenge temporarily unavailable",
                )
                    .into_response();
            }
        };
        if let Some(Rejection::Code(code)) = rejection {
            frame.error = Some(code.to_string());
        }
        if let (Some(ledger), Some(url)) = (&self.replay, resource) {
            frame.extensions = ledger
                .challenge(url, self.scheme.network())
                .inspect_err(|error| tracing::warn!(%error, "no resume challenge on this 402"))
                .ok();
        }
        payment_required(&frame)
    }
}

/// The stream a request asks to resume, not parsed yet.
fn resume_target(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(PAYMENT_STREAM_RESUME_HEADER)?;
    // An unreadable value is still a resume, and fails to parse as one.
    Some(String::from_utf8_lossy(value.as_bytes()).into_owned())
}

/// Why an open is answered with a challenge.
enum Rejection<'a> {
    /// A fixed protocol error code.
    Code(&'static str),
    /// A payment that failed verification, for a corrective challenge.
    Payment(&'a str, &'a Error),
}

fn has_stream_opt_in(headers: &HeaderMap) -> bool {
    headers
        .get(PAYMENT_STREAM_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim() == PAYMENT_STREAM_VERSION)
}

fn payment_required(frame: &PaymentRequiredFrame) -> Response {
    let encoded = match serde_json::to_vec(frame) {
        Ok(json) => base64::engine::general_purpose::STANDARD.encode(json),
        Err(error) => {
            tracing::error!(error = %error, "challenge serialization failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let mut response = StatusCode::PAYMENT_REQUIRED.into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&encoded) {
        headers.insert(PAYMENT_REQUIRED_HEADER, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Status only: receipts travel in the stream, and a `402` refill response
/// carries no challenge (http.md, "Refill Requests and Responses").
fn refill_response(outcome: RefillOutcome) -> Response {
    let status = StatusCode::from_u16(outcome.http_status())
        .expect("refill outcomes map to valid status codes");
    no_store(status)
}

fn no_store(status: StatusCode) -> Response {
    let mut response = status.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn sse_response(frames: mpsc::Receiver<String>) -> Response {
    let mut response = Response::new(Body::from_stream(FrameStream(frames)));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-transform"),
    );
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

/// The controller's frames as a response body. Dropping it (the client went
/// away) closes the channel, which the controller reads as `client_closed`.
struct FrameStream(mpsc::Receiver<String>);

impl futures_core::Stream for FrameStream {
    type Item = Result<String, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx).map(|frame| frame.map(Ok))
    }
}

#[cfg(test)]
#[path = "gate_stream_tests.rs"]
mod tests;
