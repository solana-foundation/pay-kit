//! Tests of the stream client: its checks on their own, then whole sessions
//! with a seller that answers from a script.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use super::*;
use crate::x402::protocol::stream::EndReason;

const ID: &str = "ms_9f3c7e2a81b44d0e9c6f1a2b3c4d5e6f";

fn requirements(amount: &str, stream: Value) -> OfferedRequirements {
    serde_json::from_value(json!({
        "scheme": "batch-settlement", "network": "solana:devnet", "amount": amount,
        "asset": "mint", "payTo": "receiver", "maxTimeoutSeconds": 300,
        "extra": {"stream": stream},
    }))
    .unwrap()
}

fn offer(id: &str, chunk: u64) -> PaymentRequiredFrame {
    PaymentRequiredFrame {
        x402_version: 2,
        resource: None,
        accepts: vec![requirements("1000", json!({"id": id, "chunk": chunk}))],
        error: None,
        extensions: None,
    }
}

fn guard(limits: StreamLimits) -> RefillGuard {
    let open = requirements("1000", json!({"chunk": 1, "unitsPerChunk": 2}));
    RefillGuard::new(PinnedTerms::of(&open).unwrap(), limits)
}

fn reason(result: Result<AcceptedOffer, StreamError>) -> AbortReason {
    match result {
        Err(StreamError::Aborted { reason, .. }) => reason,
        other => panic!("expected an abort, got {other:?}"),
    }
}

#[test]
fn chunks_must_arrive_in_order_with_at_most_two_attempts() {
    let mut guard = guard(StreamLimits::default());
    assert_eq!(
        reason(guard.accept(&offer(ID, 3))),
        AbortReason::InvalidOffer
    );
    let first = guard.accept(&offer(ID, 2)).unwrap();
    assert_eq!(
        first,
        AcceptedOffer {
            chunk: 2,
            is_reoffer: false
        }
    );
    assert!(guard.accept(&offer(ID, 2)).unwrap().is_reoffer);
    assert_eq!(
        reason(guard.accept(&offer(ID, 2))),
        AbortReason::TooManyAttempts
    );
    assert!(!guard.accept(&offer(ID, 3)).unwrap().is_reoffer);
    assert_eq!(
        reason(guard.accept(&offer(ID, 2))),
        AbortReason::InvalidOffer,
        "no going back"
    );
}

#[test]
fn the_stream_id_and_pinned_terms_cannot_change() {
    let mut guard = guard(StreamLimits::default());
    guard.accept(&offer(ID, 2)).unwrap();
    let other = "ms_00000000000000000000000000000000";
    assert_eq!(
        reason(guard.accept(&offer(other, 3))),
        AbortReason::InvalidOffer
    );
    let mut repriced = offer(ID, 3);
    repriced.accepts[0].amount = "1001".into();
    assert_eq!(
        reason(guard.accept(&repriced)),
        AbortReason::PinnedTermsChanged
    );
    let mut moved = offer(ID, 3);
    moved.accepts[0].pay_to = "attacker".into();
    assert_eq!(
        reason(guard.accept(&moved)),
        AbortReason::PinnedTermsChanged
    );
    assert!(guard.accept(&offer(ID, 3)).is_ok(), "positive control");
}

#[test]
fn entries_must_agree_and_carry_a_refill_target() {
    let mut guard = guard(StreamLimits::default());
    let mut split = offer(ID, 2);
    split.accepts.push(offer(ID, 3).accepts.remove(0));
    assert_eq!(reason(guard.accept(&split)), AbortReason::InvalidOffer);
    let mut open_again = offer(ID, 2);
    open_again.accepts[0].extra = requirements("1000", json!({"chunk": 1})).extra;
    assert_eq!(reason(guard.accept(&open_again)), AbortReason::InvalidOffer);
    let mut v1 = offer(ID, 2);
    v1.x402_version = 1;
    assert_eq!(reason(guard.accept(&v1)), AbortReason::InvalidOffer);
}

#[test]
fn spend_caps_stop_the_next_chunk() {
    let mut capped = guard(StreamLimits {
        max_chunks: Some(2),
        max_total: None,
    });
    assert!(capped.accept(&offer(ID, 2)).is_ok());
    assert_eq!(reason(capped.accept(&offer(ID, 3))), AbortReason::MaxChunks);
    let mut budget = guard(StreamLimits {
        max_chunks: None,
        max_total: Some(2_500),
    });
    assert!(budget.accept(&offer(ID, 2)).is_ok());
    assert_eq!(reason(budget.accept(&offer(ID, 3))), AbortReason::MaxTotal);
}

#[test]
fn a_resumed_guard_counts_only_new_chunks() {
    let id = StreamId::parse(ID).unwrap();
    let open = requirements("1000", json!({"chunk": 1, "unitsPerChunk": 2}));
    let limits = StreamLimits {
        max_chunks: Some(2),
        max_total: Some(2_000),
    };
    let pinned = PinnedTerms::of(&open).unwrap();
    let mut guard = RefillGuard::resumed(pinned, limits, &id, 5);
    assert_eq!(
        reason(guard.accept(&offer(ID, 5))),
        AbortReason::TooManyAttempts,
        "a paid chunk is not sold twice"
    );
    let other = "ms_00000000000000000000000000000000";
    assert_eq!(
        reason(guard.accept(&offer(other, 6))),
        AbortReason::InvalidOffer
    );
    assert!(guard.accept(&offer(ID, 6)).is_ok());
    assert!(guard.accept(&offer(ID, 7)).is_ok());
    assert_eq!(reason(guard.accept(&offer(ID, 8))), AbortReason::MaxChunks);
}

/// A server picks the text a wallet signs, so it must not get a sign-in to
/// another site, or a statement of its own, out of a resume.
#[tokio::test]
async fn only_a_plain_challenge_for_the_streams_host_is_signed() {
    const URL: &str = "http://127.0.0.1:4570/song";
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let wallet = solana_keychain::MemorySigner::from_bytes(&key.to_keypair_bytes()).unwrap();
    let challenge = |edit: &dyn Fn(&mut Value)| {
        let mut info = json!({
            "domain": "127.0.0.1", "uri": "https://127.0.0.1:4570/song", "version": "1",
            "nonce": "abc123", "issuedAt": "2026-01-01T00:00:00Z",
        });
        edit(&mut info);
        let mut frame = offer(ID, 2);
        frame.extensions = Some(json!({"sign-in-with-x": {
            "info": info,
            "supportedChains": [{"chainId": "solana:devnet", "type": "ed25519"}],
        }}));
        frame
    };
    let prove = |frame: PaymentRequiredFrame| {
        let wallet = &wallet;
        async move { prove_wallet(URL, &frame, "solana:devnet", wallet).await }
    };
    assert!(prove(challenge(&|_| {})).await.is_ok(), "positive control");
    for (field, value) in [
        ("domain", "bank.example"),
        ("uri", "https://bank.example/login"),
        ("uri", "https://127.0.0.1:9999/song"),
        ("statement", "I agree to everything"),
        ("nonce", "a\nIssued At: never"),
    ] {
        let frame = challenge(&|info| info[field] = json!(value));
        assert!(prove(frame).await.is_err(), "{field}: {value}");
    }
    let frame = challenge(&|_| {});
    let elsewhere = prove_wallet(URL, &frame, "solana:mainnet", &wallet).await;
    assert!(elsewhere.is_err(), "another network");
    assert!(prove(offer(ID, 2)).await.is_err(), "no challenge");
}

const NETWORK: &str = "solana:devnet";
const PAID: &str = "paid";

fn wallet() -> solana_keychain::MemorySigner {
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    solana_keychain::MemorySigner::from_bytes(&key.to_keypair_bytes()).unwrap()
}

/// The open offer of a stream at 1000 a chunk.
fn open_offer() -> PaymentRequiredFrame {
    let mut frame = offer(ID, 2);
    let stream = json!({"chunk": 1, "unitsPerChunk": 2});
    frame.accepts = vec![requirements("1000", stream)];
    frame
}

/// [`open_offer`] with a sign-in challenge for `url`, as a seller that replays
/// sends it.
fn resumable_offer(url: &str) -> PaymentRequiredFrame {
    let mut frame = open_offer();
    frame.extensions = Some(json!({"sign-in-with-x": {
        "info": {
            "domain": "127.0.0.1", "uri": url, "version": "1", "nonce": "abc123",
            "issuedAt": "2026-01-01T00:00:00Z",
        },
        "supportedChains": [{"chainId": NETWORK, "type": "ed25519"}],
    }}));
    frame
}

fn encoded(frame: &PaymentRequiredFrame) -> String {
    base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(frame).unwrap())
}

/// One SSE event.
fn event(name: &str, data: impl ToString) -> String {
    format!("event: {name}\ndata: {}\n\n", data.to_string())
}

fn bytes(text: &str) -> String {
    let data = base64::engine::general_purpose::STANDARD.encode(text);
    event("message", data)
}

fn refill_offer(chunk: u64) -> String {
    let frame = serde_json::to_string(&offer(ID, chunk)).unwrap();
    event("x402-payment-required", frame)
}

fn receipt(chunk: u64) -> String {
    let receipt =
        json!({"chunk": chunk, "unitsCharged": 2, "settlementResponse": {"success": true}});
    event("x402-payment-response", receipt)
}

fn stream_end(reason: &str) -> String {
    let end = json!({
        "chunksPurchased": 2, "unitsDelivered": 4, "totalCharged": "2000", "reason": reason,
    });
    event("x402-stream-end", end)
}

fn stream_resume(id: &str, chunk: u64, from: u64) -> String {
    let replay = json!({"id": id, "units": 2 * chunk, "expiresAt": 1});
    let resume = json!({"chunk": chunk, "from": from, "replay": replay});
    event("x402-stream-resume", resume)
}

/// How the seller answers a paid or resumed open.
enum Opening {
    /// Stream this at once; what follows comes with the refills. The body ends
    /// when no scripted refill is left.
    Stream(String),
    Answer(Response),
    Silence,
}

/// A request as the seller saw it.
struct Asked {
    method: Method,
    headers: HeaderMap,
    body: Bytes,
}

impl Asked {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

/// A seller that answers from a script and writes down what it was asked.
struct Script {
    unpaid: Mutex<Response>,
    opening: Mutex<Option<Opening>>,
    /// The answer to each refill, and what the stream says next.
    refills: Mutex<VecDeque<(StatusCode, String)>>,
    stream: Mutex<Option<mpsc::UnboundedSender<String>>>,
    asked: Mutex<Vec<Asked>>,
}

struct Seller {
    url: String,
    script: Arc<Script>,
}

fn challenge(frame: &PaymentRequiredFrame) -> Response {
    let mut response = StatusCode::PAYMENT_REQUIRED.into_response();
    let value = HeaderValue::from_str(&encoded(frame)).unwrap();
    response
        .headers_mut()
        .insert(PAYMENT_REQUIRED_HEADER, value);
    response
}

fn redirect(status: StatusCode) -> Response {
    let mut response = status.into_response();
    let location = HeaderValue::from_static("/elsewhere");
    response.headers_mut().insert(header::LOCATION, location);
    response
}

struct Frames(mpsc::UnboundedReceiver<String>);

impl futures_core::Stream for Frames {
    type Item = Result<String, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx).map(|frame| frame.map(Ok))
    }
}

async fn answer(
    State(script): State<Arc<Script>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let is_refill = method == Method::POST;
    let is_open = headers.contains_key(PAYMENT_SIGNATURE_HEADER)
        || headers.contains_key(PAYMENT_STREAM_RESUME_HEADER);
    script.asked.lock().unwrap().push(Asked {
        method,
        headers,
        body,
    });
    if is_refill {
        return script.refill();
    }
    if !is_open {
        let placeholder = StatusCode::GONE.into_response();
        return std::mem::replace(&mut *script.unpaid.lock().unwrap(), placeholder);
    }
    let opening = script.opening.lock().unwrap().take().expect("opened once");
    match opening {
        Opening::Stream(first) => script.start(first),
        Opening::Answer(response) => response,
        Opening::Silence => std::future::pending().await,
    }
}

impl Script {
    fn start(&self, first: String) -> Response {
        let (sender, frames) = mpsc::unbounded_channel();
        sender.send(first).unwrap();
        if !self.refills.lock().unwrap().is_empty() {
            *self.stream.lock().unwrap() = Some(sender);
        }
        let mut response = Response::new(Body::from_stream(Frames(frames)));
        let event_stream = HeaderValue::from_static("text/event-stream; charset=utf-8");
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, event_stream);
        response
    }

    fn refill(&self) -> Response {
        let mut refills = self.refills.lock().unwrap();
        let (status, next) = refills.pop_front().expect("a scripted refill");
        let mut stream = self.stream.lock().unwrap();
        stream.as_ref().unwrap().send(next).unwrap();
        if refills.is_empty() {
            *stream = None;
        }
        if status.is_redirection() {
            return redirect(status);
        }
        status.into_response()
    }
}

impl Seller {
    async fn start(opening: Opening, refills: Vec<(StatusCode, String)>) -> Self {
        let script = Arc::new(Script {
            unpaid: Mutex::new(challenge(&open_offer())),
            opening: Mutex::new(Some(opening)),
            refills: Mutex::new(refills.into()),
            stream: Mutex::new(None),
            asked: Mutex::new(Vec::new()),
        });
        let app = axum::Router::new()
            .route("/song", axum::routing::any(answer))
            .with_state(script.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/song", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self { url, script }
    }

    /// A seller whose whole stream is `events`.
    async fn streaming(events: String) -> Self {
        Self::start(Opening::Stream(events), Vec::new()).await
    }

    fn asked(&self) -> std::sync::MutexGuard<'_, Vec<Asked>> {
        self.script.asked.lock().unwrap()
    }

    async fn run(&self, payer: &mut Ledger) -> (Result<StreamSummary, StreamError>, String) {
        let mut heard = Vec::new();
        let result = client().run(&self.url, payer, &mut heard).await;
        (result, String::from_utf8(heard).unwrap())
    }

    async fn resume(&self, payer: &mut Ledger) -> (Result<StreamSummary, StreamError>, String) {
        let target = ResumeTarget {
            id: StreamId::parse(ID).unwrap(),
            from: 1,
        };
        let offer = resumable_offer(&self.url);
        let mut heard = Vec::new();
        let result = client()
            .resume(&self.url, &offer, &target, &wallet(), payer, &mut heard)
            .await;
        (result, String::from_utf8(heard).unwrap())
    }
}

fn client() -> StreamClient {
    StreamClient::new(StreamLimits::default(), DataEncoding::Base64).unwrap()
}

/// A payer that writes down what it is asked to do.
#[derive(Default)]
struct Ledger {
    log: Vec<String>,
    refuses_refills: bool,
}

#[async_trait]
impl StreamPayer for Ledger {
    async fn pay_open(
        &mut self,
        offer: &PaymentRequiredFrame,
    ) -> Result<(String, OfferedRequirements), Error> {
        self.log.push("open".into());
        Ok((PAID.into(), offer.accepts[0].clone()))
    }

    async fn pay_refill(
        &mut self,
        chunk: u64,
        _offer: &PaymentRequiredFrame,
    ) -> Result<String, Error> {
        if self.refuses_refills {
            return Err(Error::Other("the wallet is locked".into()));
        }
        self.log.push(format!("refill {chunk}"));
        Ok(format!("{PAID} {chunk}"))
    }

    fn apply_receipt(&mut self, receipt: &PaymentResponseFrame) -> Result<(), Error> {
        self.log.push(format!("receipt {}", receipt.chunk));
        Ok(())
    }

    fn abandon(&mut self, chunk: u64) {
        self.log.push(format!("abandon {chunk}"));
    }
}

fn abort_reason(result: Result<StreamSummary, StreamError>) -> AbortReason {
    match result {
        Err(StreamError::Aborted { reason, .. }) => reason,
        other => panic!("expected an abort, got {other:?}"),
    }
}

fn refused(result: Result<StreamSummary, StreamError>) -> String {
    match result {
        Err(StreamError::Open(reason)) => reason,
        other => panic!("expected a refused open, got {other:?}"),
    }
}

mod session {
    use super::*;

    #[tokio::test]
    async fn every_chunk_is_paid_on_the_streams_own_url() {
        let seller = Seller::start(
            Opening::Stream(bytes("one ") + &receipt(1) + &refill_offer(2)),
            vec![(
                StatusCode::NO_CONTENT,
                bytes("two") + &receipt(2) + &stream_end("complete"),
            )],
        )
        .await;
        let mut payer = Ledger::default();
        let (result, heard) = seller.run(&mut payer).await;
        let summary = result.unwrap();
        assert_eq!(heard, "one two");
        assert_eq!(payer.log, ["open", "receipt 1", "refill 2", "receipt 2"]);
        assert_eq!((summary.payments_sent, summary.receipts_applied), (2, 2));
        assert_eq!(summary.bytes_written, 7);
        assert_eq!(summary.refill_outcomes, [Some(RefillOutcome::Granted)]);
        assert_eq!(summary.end.unwrap().reason, EndReason::Complete);
        assert!(summary.resumed.is_none());

        let asked = seller.asked();
        let [unpaid, open, refill] = asked.as_slice() else {
            panic!("three requests, got {}", asked.len());
        };
        assert_eq!(unpaid.header(PAYMENT_SIGNATURE_HEADER), None);
        assert_eq!(open.method, Method::GET);
        assert_eq!(open.header(PAYMENT_SIGNATURE_HEADER), Some(PAID));
        assert_eq!(
            open.header(PAYMENT_STREAM_HEADER),
            Some(PAYMENT_STREAM_VERSION)
        );
        assert_eq!(refill.method, Method::POST);
        assert_eq!(refill.header(PAYMENT_SIGNATURE_HEADER), Some("paid 2"));
        assert!(refill.body.is_empty());
    }

    #[tokio::test]
    async fn a_held_offer_is_paid_without_asking_again() {
        let seller = Seller::streaming(stream_end("complete")).await;
        let mut payer = Ledger::default();
        client()
            .run_from_offer(&seller.url, &open_offer(), &mut payer, &mut Vec::new())
            .await
            .unwrap();
        assert_eq!(seller.asked().len(), 1);
    }

    #[tokio::test]
    async fn an_offer_that_opens_nothing_is_never_paid() {
        let seller = Seller::streaming(stream_end("complete")).await;
        let mut payer = Ledger::default();
        let result = client()
            .run_from_offer(&seller.url, &offer(ID, 2), &mut payer, &mut Vec::new())
            .await;
        refused(result);
        assert!(payer.log.is_empty() && seller.asked().is_empty());
    }

    #[tokio::test]
    async fn only_a_402_with_a_stream_is_paid() {
        let mut garbled = StatusCode::PAYMENT_REQUIRED.into_response();
        let value = HeaderValue::from_static("%%%");
        garbled.headers_mut().insert(PAYMENT_REQUIRED_HEADER, value);
        for (name, response) in [
            ("free", StatusCode::OK.into_response()),
            ("redirect", redirect(StatusCode::FOUND)),
            ("bare 402", StatusCode::PAYMENT_REQUIRED.into_response()),
            ("garbled 402", garbled),
            ("402 for a refill", challenge(&offer(ID, 2))),
        ] {
            let seller = Seller::streaming(stream_end("complete")).await;
            *seller.script.unpaid.lock().unwrap() = response;
            let mut payer = Ledger::default();
            let (result, _) = seller.run(&mut payer).await;
            refused(result);
            assert!(payer.log.is_empty(), "{name}");
            assert_eq!(seller.asked().len(), 1, "{name}");
        }
    }

    #[test]
    fn an_oversized_offer_is_refused_before_decoding() {
        let mut headers = reqwest::header::HeaderMap::new();
        let oversized = "A".repeat(PAYMENT_REQUIRED_HEADER_BYTES_MAX + 1);
        headers.insert(PAYMENT_REQUIRED_HEADER, oversized.parse().unwrap());
        let Err(StreamError::Open(reason)) = decode_payment_required(&headers) else {
            panic!("an oversized header was decoded");
        };
        assert!(reason.contains("too large"), "{reason}");
    }

    #[tokio::test]
    async fn a_refused_payment_says_why() {
        let mut refusal = open_offer();
        refusal.error = Some("insufficient_funds".into());
        let seller = Seller::start(Opening::Answer(challenge(&refusal)), Vec::new()).await;
        let (result, _) = seller.run(&mut Ledger::default()).await;
        let reason = refused(result);
        assert!(reason.contains("402") && reason.ends_with("insufficient_funds"));
    }

    /// 409 and 410 speak of a stream to resume. In answer to a first payment
    /// they mean nothing of the sort, and must not have it started over.
    #[tokio::test]
    async fn a_first_open_is_never_taken_for_a_replay() {
        for status in [StatusCode::GONE, StatusCode::CONFLICT, StatusCode::OK] {
            let answer = Opening::Answer(status.into_response());
            let seller = Seller::start(answer, Vec::new()).await;
            let (result, _) = seller.run(&mut Ledger::default()).await;
            assert!(refused(result).contains(status.as_str()));
        }
    }

    #[tokio::test]
    async fn a_seller_that_never_answers_is_given_up_on() {
        let seller = Seller::start(Opening::Silence, Vec::new()).await;
        let result = client()
            .with_request_timeout(Duration::from_millis(50))
            .run(&seller.url, &mut Ledger::default(), &mut Vec::new())
            .await;
        assert!(matches!(result, Err(StreamError::Transport(_))));
    }

    #[tokio::test]
    async fn a_stream_cut_short_is_an_error() {
        let seller = Seller::streaming(bytes("one")).await;
        let (result, heard) = seller.run(&mut Ledger::default()).await;
        assert!(matches!(result, Err(StreamError::Transport(_))));
        assert_eq!(heard, "one", "what came was played");
    }

    #[tokio::test]
    async fn an_offer_that_arrives_with_the_end_is_not_paid() {
        let seller = Seller::streaming(refill_offer(2) + &stream_end("complete")).await;
        let mut payer = Ledger::default();
        let (result, _) = seller.run(&mut payer).await;
        assert_eq!(result.unwrap().payments_sent, 1);
        assert_eq!(payer.log, ["open"]);
    }

    #[tokio::test]
    async fn a_chunk_offered_again_is_paid_again_once() {
        let offer = refill_offer(2);
        let seller = Seller::start(
            Opening::Stream(offer.clone()),
            vec![
                (StatusCode::PAYMENT_REQUIRED, offer.clone()),
                (StatusCode::PAYMENT_REQUIRED, offer),
            ],
        )
        .await;
        let mut payer = Ledger::default();
        let (result, _) = seller.run(&mut payer).await;
        assert_eq!(abort_reason(result), AbortReason::TooManyAttempts);
        assert_eq!(payer.log, ["open", "refill 2", "abandon 2", "refill 2"]);
    }

    #[tokio::test]
    async fn a_refill_is_not_sent_after_a_redirect() {
        let seller = Seller::start(
            Opening::Stream(refill_offer(2)),
            vec![(StatusCode::TEMPORARY_REDIRECT, stream_end("complete"))],
        )
        .await;
        let (result, _) = seller.run(&mut Ledger::default()).await;
        // The stream, not the status, says how the refill went.
        assert_eq!(result.unwrap().refill_outcomes, [None]);
        assert_eq!(seller.asked().len(), 3);
    }

    #[tokio::test]
    async fn a_wallet_that_will_not_pay_stops_the_stream() {
        let seller = Seller::streaming(refill_offer(2)).await;
        let mut payer = Ledger {
            refuses_refills: true,
            ..Ledger::default()
        };
        let (result, _) = seller.run(&mut payer).await;
        assert!(matches!(result, Err(StreamError::Payment(_))));
        assert_eq!(seller.asked().len(), 2, "no refill was sent");
    }

    #[tokio::test]
    async fn control_messages_must_parse_and_unknown_ones_are_skipped() {
        let malformed = event("x402-payment-response", "{}");
        let seller = Seller::streaming(malformed).await;
        let (result, _) = seller.run(&mut Ledger::default()).await;
        assert_eq!(abort_reason(result), AbortReason::MalformedControl);

        let unknown = event("x402-weather", "sunny") + ": keepalive\n\n";
        let seller = Seller::streaming(unknown + &stream_end("complete")).await;
        let (result, heard) = seller.run(&mut Ledger::default()).await;
        assert!(result.is_ok() && heard.is_empty());
    }

    #[tokio::test]
    async fn data_that_is_not_base64_is_refused() {
        let seller = Seller::streaming(event("message", "%%%")).await;
        let (result, heard) = seller.run(&mut Ledger::default()).await;
        assert!(matches!(result, Err(StreamError::Transport(_))));
        assert!(heard.is_empty());
    }

    #[tokio::test]
    async fn text_streams_come_one_line_per_event() {
        let seller = Seller::streaming(
            event("message", "one") + &event("message", "two") + &stream_end("complete"),
        )
        .await;
        let text = StreamClient::new(StreamLimits::default(), DataEncoding::Utf8).unwrap();
        let mut heard = Vec::new();
        let summary = text
            .run(&seller.url, &mut Ledger::default(), &mut heard)
            .await
            .unwrap();
        assert_eq!(heard, b"one\ntwo\n");
        assert_eq!(summary.bytes_written, 8);
    }

    #[tokio::test]
    async fn a_reader_that_quits_stops_the_payments() {
        let seller = Seller::streaming(bytes("one") + &refill_offer(2)).await;
        let (mut sink, reader) = tokio::io::duplex(8);
        drop(reader);
        let mut payer = Ledger::default();
        let result = client().run(&seller.url, &mut payer, &mut sink).await;
        assert!(matches!(result, Err(StreamError::Sink(_))));
        assert_eq!(payer.log, ["open"]);
    }
}

mod resuming {
    use super::*;

    #[tokio::test]
    async fn it_proves_the_wallet_pays_nothing_and_buys_the_rest() {
        let seller = Seller::start(
            Opening::Stream(stream_resume(ID, 5, 1) + &bytes("free ") + &refill_offer(6)),
            vec![(
                StatusCode::NO_CONTENT,
                bytes("new") + &receipt(6) + &stream_end("complete"),
            )],
        )
        .await;
        let mut payer = Ledger::default();
        let (result, heard) = seller.resume(&mut payer).await;
        let summary = result.unwrap();
        assert_eq!(heard, "free new");
        assert_eq!(payer.log, ["refill 6", "receipt 6"]);
        assert_eq!(summary.payments_sent, 1);
        let resumed = summary.resumed.unwrap();
        assert_eq!((resumed.chunk, resumed.from), (5, 1));

        let asked = seller.asked();
        let open = &asked[0];
        assert_eq!(open.method, Method::GET);
        assert_eq!(open.header(PAYMENT_SIGNATURE_HEADER), None);
        let target = format!("{ID};from=1");
        assert_eq!(
            open.header(PAYMENT_STREAM_RESUME_HEADER),
            Some(target.as_str())
        );
        let proof = open.header(SIGN_IN_WITH_X_HEADER).expect("a proof");
        let proof = crate::x402::siwx::parse_siwx_header(proof).unwrap();
        assert!(crate::x402::siwx::verify_siwx_payload(&proof).unwrap());
        assert_eq!(proof.address, wallet().pubkey().to_string());
    }

    #[tokio::test]
    async fn the_seller_must_first_say_where_it_resumes() {
        for early in [bytes("one"), refill_offer(2)] {
            let seller = Seller::streaming(early + &stream_resume(ID, 5, 1)).await;
            let mut payer = Ledger::default();
            let (result, heard) = seller.resume(&mut payer).await;
            assert_eq!(abort_reason(result), AbortReason::MalformedControl);
            assert!(heard.is_empty() && payer.log.is_empty());
        }
    }

    #[tokio::test]
    async fn another_stream_or_position_is_refused() {
        const OTHER: &str = "ms_00000000000000000000000000000000";
        for wrong in [
            stream_resume(OTHER, 5, 1),
            stream_resume(ID, 5, 0),
            stream_resume(ID, 5, 1) + &stream_resume(ID, 5, 1),
        ] {
            let seller = Seller::streaming(wrong + &bytes("one")).await;
            let (result, heard) = seller.resume(&mut Ledger::default()).await;
            assert_eq!(abort_reason(result), AbortReason::MalformedControl);
            assert!(heard.is_empty());
        }
    }

    #[tokio::test]
    async fn a_paid_chunk_is_not_bought_again() {
        let seller = Seller::streaming(stream_resume(ID, 5, 1) + &refill_offer(5)).await;
        let mut payer = Ledger::default();
        let (result, _) = seller.resume(&mut payer).await;
        assert_eq!(abort_reason(result), AbortReason::TooManyAttempts);
        assert!(payer.log.is_empty());
    }

    #[tokio::test]
    async fn a_stream_not_resumed_cannot_claim_to_be() {
        let seller = Seller::streaming(stream_resume(ID, 5, 1)).await;
        let (result, _) = seller.run(&mut Ledger::default()).await;
        assert_eq!(abort_reason(result), AbortReason::MalformedControl);
    }

    #[tokio::test]
    async fn each_refusal_has_its_own_error() {
        let answer = |status: StatusCode| Opening::Answer(status.into_response());
        let gone = Seller::start(answer(StatusCode::GONE), Vec::new()).await;
        let (result, _) = gone.resume(&mut Ledger::default()).await;
        assert!(matches!(result, Err(StreamError::ReplayGone)));
        let busy = Seller::start(answer(StatusCode::CONFLICT), Vec::new()).await;
        let (result, _) = busy.resume(&mut Ledger::default()).await;
        assert!(matches!(result, Err(StreamError::ReplayBusy)));
        let beyond = Seller::start(answer(StatusCode::RANGE_NOT_SATISFIABLE), Vec::new()).await;
        let (result, _) = beyond.resume(&mut Ledger::default()).await;
        assert!(refused(result).contains("416"));
    }

    #[tokio::test]
    async fn without_a_challenge_nothing_is_sent() {
        let seller = Seller::streaming(stream_end("complete")).await;
        let target = ResumeTarget {
            id: StreamId::parse(ID).unwrap(),
            from: 0,
        };
        let result = client()
            .resume(
                &seller.url,
                &open_offer(),
                &target,
                &wallet(),
                &mut Ledger::default(),
                &mut Vec::new(),
            )
            .await;
        refused(result);
        assert!(seller.asked().is_empty());
    }
}
