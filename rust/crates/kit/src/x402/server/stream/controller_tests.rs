//! State-machine tests for [`MeteredStream`] against a fake scheme.

use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::json;

use super::*;
use crate::core::sse::SseDecoder;
use crate::x402::protocol::stream::{
    PaymentRequiredFrame, RefillOutcome, StreamFrame, EVENT_PAYMENT_REQUIRED,
};
use crate::x402::server::stream::registry::tests::requirements;
use crate::x402::server::stream::registry::InMemoryStreamRegistry;
use crate::x402::server::stream::{
    handle_refill, ChunkRejection, PaymentInspection, RefillRequest,
};

const PRICE: &str = "1000";
const PAYER: &str = "payer";

/// Records what the controller asked the scheme to do.
#[derive(Default)]
struct FakeScheme {
    log: Mutex<Vec<String>>,
    verifies: Mutex<u32>,
    /// Holds `prepare` until released; `Some(false)` makes it fail.
    prepared: Mutex<Option<tokio::sync::oneshot::Receiver<bool>>>,
}

impl FakeScheme {
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn record(&self, entry: String) {
        self.log.lock().unwrap().push(entry);
    }
}

/// A fake payment header: JSON naming the accepted offer, the payer and
/// whether verification passes.
fn header(accepted: &OfferedRequirements, payer: &str, valid: bool) -> String {
    json!({"accepted": accepted, "payer": payer, "valid": valid}).to_string()
}

#[async_trait]
impl ChunkScheme for FakeScheme {
    type Grant = u64;

    fn payment_flow(&self) -> PaymentFlow {
        PaymentFlow::Authorization
    }

    fn inspect(&self, header: &str) -> Result<PaymentInspection, Error> {
        let value: serde_json::Value =
            serde_json::from_str(header).map_err(|e| Error::Other(e.to_string()))?;
        Ok(PaymentInspection {
            accepted: serde_json::from_value(value["accepted"].clone())
                .map_err(|e| Error::Other(e.to_string()))?,
            claimed_payer: None,
        })
    }

    async fn offer(
        &self,
        stream: &StreamOffer,
        _resource: Option<&str>,
        failure: Option<(&str, &Error)>,
    ) -> Result<PaymentRequiredFrame, Error> {
        let mut accepted = requirements(PRICE);
        stream.write_to_extra(&mut accepted.extra)?;
        Ok(PaymentRequiredFrame {
            x402_version: 2,
            resource: None,
            accepts: vec![accepted],
            error: failure.map(|(_, error)| error.to_string()),
            extensions: None,
        })
    }

    async fn verify(&self, header: &str) -> Result<VerifiedChunk<u64>, ChunkRejection> {
        *self.verifies.lock().unwrap() += 1;
        let value: serde_json::Value = serde_json::from_str(header).unwrap();
        let chunk = value["accepted"]["extra"]["stream"]["chunk"]
            .as_u64()
            .unwrap();
        if value["valid"] == json!(false) {
            return Err(ChunkRejection::Retryable(Error::Other(
                "bad voucher".into(),
            )));
        }
        self.record(format!("verify {chunk}"));
        Ok(VerifiedChunk {
            grant: chunk,
            payer: value["payer"].as_str().unwrap().to_string(),
        })
    }

    async fn prepare(&self, grant: &mut u64) -> Result<(), serde_json::Value> {
        let gate = self.prepared.lock().unwrap().take();
        if let Some(gate) = gate {
            if !gate.await.unwrap() {
                return Err(json!({"success": false}));
            }
        }
        self.record(format!("prepare {grant}"));
        Ok(())
    }

    async fn settle(&self, grant: u64) -> ChunkSettlement {
        self.record(format!("settle {grant}"));
        ChunkSettlement::Settled {
            response: json!({"success": true, "chunk": grant}),
            charged: 1000,
        }
    }

    async fn cancel(&self, grant: u64) {
        self.record(format!("cancel {grant}"));
    }
}

struct Harness {
    scheme: Arc<FakeScheme>,
    registry: Arc<dyn StreamRegistry<u64>>,
    frames: mpsc::Receiver<String>,
    decoder: SseDecoder,
}

async fn open(config: StreamConfig) -> (MeteredStream<FakeScheme>, Harness) {
    open_recorded(config, None).await
}

async fn open_recorded(
    config: StreamConfig,
    replay: Option<Arc<ReplayLedger>>,
) -> (MeteredStream<FakeScheme>, Harness) {
    let scheme = Arc::new(FakeScheme::default());
    let registry: Arc<dyn StreamRegistry<u64>> = Arc::new(InMemoryStreamRegistry::new());
    let (stream, frames) = MeteredStream::open(StreamOpen {
        scheme: scheme.clone(),
        registry: registry.clone(),
        config,
        first_chunk: VerifiedChunk {
            grant: 1,
            payer: PAYER.into(),
        },
        accepted: requirements(PRICE),
        resource: None,
        replay,
    })
    .await
    .unwrap();
    assert_eq!(stream.payer(), PAYER);
    let harness = Harness {
        scheme,
        registry,
        frames,
        decoder: SseDecoder::new(),
    };
    (stream, harness)
}

impl Harness {
    /// The next classified frame, skipping keepalives.
    async fn next(&mut self) -> StreamFrame {
        loop {
            let raw = tokio::time::timeout(Duration::from_secs(5), self.frames.recv())
                .await
                .expect("a frame within 5 s")
                .expect("stream still open");
            let mut events = self.decoder.push_chunk(raw.as_bytes()).unwrap();
            if let Some(event) = events.pop() {
                assert!(events.is_empty(), "one event per frame");
                return StreamFrame::classify(event.event.as_deref(), &event.data).unwrap();
            }
        }
    }

    async fn expect_offer(&mut self) -> OfferedRequirements {
        match self.next().await {
            StreamFrame::PaymentRequired(mut frame) => frame.accepts.remove(0),
            other => panic!("expected payment-required, got {other:?}"),
        }
    }

    async fn expect_receipt(&mut self, chunk: u64) {
        match self.next().await {
            StreamFrame::PaymentResponse(receipt) => {
                assert_eq!(receipt.chunk, chunk);
                assert!(receipt.is_success());
            }
            other => panic!("expected payment-response for {chunk}, got {other:?}"),
        }
    }

    async fn expect_data(&mut self) {
        assert!(matches!(self.next().await, StreamFrame::Application { .. }));
    }

    async fn expect_end(&mut self) -> StreamEnd {
        match self.next().await {
            StreamFrame::StreamEnd(end) => end,
            other => panic!("expected stream-end, got {other:?}"),
        }
    }

    async fn refill(&self, header: String) -> Option<RefillOutcome> {
        handle_refill(RefillRequest {
            registry: self.registry.clone(),
            scheme: self.scheme.clone(),
            payment_header: header,
        })
        .await
    }
}

fn config(units_per_chunk: u64, refill_at: Option<u64>) -> StreamConfig {
    StreamConfig::new(Some("second".into()), units_per_chunk, None, refill_at).unwrap()
}

/// Send `count` one-unit frames on a task, ending the stream afterwards.
fn produce(
    mut stream: MeteredStream<FakeScheme>,
    count: u64,
) -> tokio::task::JoinHandle<Vec<SendStatus>> {
    tokio::spawn(async move {
        let mut statuses = Vec::new();
        for _ in 0..count {
            let status = stream.send_bytes(b"x", 1).await.unwrap();
            let ended = matches!(status, SendStatus::Ended(_));
            statuses.push(status);
            if ended {
                return statuses;
            }
        }
        statuses.push(SendStatus::Ended(stream.end().await));
        statuses
    })
}

#[tokio::test]
async fn chunks_close_at_the_boundary_and_a_partial_final_chunk_settles_in_full() {
    let (stream, mut h) = open(config(2, None)).await;
    let producer = produce(stream, 3);
    h.expect_data().await;
    h.expect_data().await;
    // Unit 3 does not fit chunk 1: chunk 1 settles, then chunk 2 is offered,
    // in that order, before unit 3 is delivered.
    h.expect_receipt(1).await;
    let offer = h.expect_offer().await;
    assert_eq!(h.scheme.log(), vec!["settle 1"]);
    assert_eq!(
        h.refill(header(&offer, PAYER, true)).await,
        Some(RefillOutcome::Granted)
    );
    h.expect_data().await;
    h.expect_receipt(2).await;
    let end = h.expect_end().await;
    assert_eq!(end.reason, EndReason::Complete);
    assert_eq!((end.chunks_purchased, end.units_delivered), (2, 3));
    assert_eq!(
        end.total_charged, "2000",
        "client-signed chunks bill in full"
    );
    assert_eq!(h.scheme.log(), vec!["settle 1", "verify 2", "settle 2"]);
    assert!(producer
        .await
        .unwrap()
        .iter()
        .all(|s| matches!(s, SendStatus::Delivered | SendStatus::Ended(_))));
    // A refill after the end is gone.
    assert_eq!(
        h.refill(header(&offer, PAYER, true)).await,
        Some(RefillOutcome::Gone)
    );
}

#[tokio::test]
async fn refill_at_prefetches_and_an_unused_prefetched_chunk_is_cancelled() {
    let (mut stream, mut h) = open(config(4, Some(2))).await;
    let (granted_tx, granted_rx) = tokio::sync::oneshot::channel::<()>();
    let producer = tokio::spawn(async move {
        for _ in 0..2 {
            assert_eq!(
                stream.send_bytes(b"x", 1).await.unwrap(),
                SendStatus::Delivered
            );
        }
        granted_rx.await.unwrap();
        assert_eq!(
            stream.send_bytes(b"x", 1).await.unwrap(),
            SendStatus::Delivered
        );
        stream.end().await
    });
    h.expect_data().await;
    h.expect_data().await;
    // refillAt 2 of 4: chunk 1 settles early and chunk 2 is offered while
    // chunk 1 still has units to deliver.
    h.expect_receipt(1).await;
    let offer = h.expect_offer().await;
    assert_eq!(
        h.refill(header(&offer, PAYER, true)).await,
        Some(RefillOutcome::Granted)
    );
    granted_tx.send(()).unwrap();
    h.expect_data().await;
    let end = h.expect_end().await;
    assert_eq!(producer.await.unwrap(), end);
    assert_eq!(end.reason, EndReason::Complete);
    assert_eq!(end.total_charged, "1000", "chunk 2 never started");
    assert_eq!(h.scheme.log(), vec!["settle 1", "verify 2", "cancel 2"]);
}

#[tokio::test]
async fn a_refill_for_a_stream_that_ended_is_gone() {
    let (stream, mut h) = open(config(4, Some(2))).await;
    let producer = produce(stream, 3);
    for _ in 0..2 {
        h.expect_data().await;
    }
    h.expect_receipt(1).await;
    let offer = h.expect_offer().await;
    h.expect_data().await;
    assert_eq!(h.expect_end().await.reason, EndReason::Complete);
    producer.await.unwrap();
    assert_eq!(
        h.refill(header(&offer, PAYER, true)).await,
        Some(RefillOutcome::Gone)
    );
    assert_eq!(h.scheme.log(), vec!["settle 1"], "never verified");
}

#[tokio::test]
async fn an_unanswered_refill_times_out() {
    let config = config(1, None)
        .with_refill_timeout(Duration::from_millis(50))
        .unwrap()
        .with_keepalive_interval(Duration::from_millis(10))
        .unwrap();
    let (stream, mut h) = open(config).await;
    let producer = produce(stream, 2);
    h.expect_data().await;
    h.expect_receipt(1).await;
    let offer = h.expect_offer().await;
    let end = h.expect_end().await;
    assert_eq!(end.reason, EndReason::PaymentTimeout);
    assert!(matches!(
        producer.await.unwrap().last(),
        Some(SendStatus::Ended(_))
    ));
    assert_eq!(
        h.refill(header(&offer, PAYER, true)).await,
        Some(RefillOutcome::Gone)
    );
    assert_eq!(
        *h.scheme.verifies.lock().unwrap(),
        0,
        "a gone refill is never verified"
    );
}

#[tokio::test]
async fn refill_validation_order_gives_gone_rejected_conflict() {
    let (stream, mut h) = open(config(1, None)).await;
    let producer = produce(stream, 3);
    h.expect_data().await;
    h.expect_receipt(1).await;
    let offer = h.expect_offer().await;

    let mut unknown = offer.clone();
    let other = RefillTarget::new(StreamId::mint().unwrap(), 2).unwrap();
    StreamOffer::Refill(other)
        .write_to_extra(&mut unknown.extra)
        .unwrap();
    assert_eq!(
        h.refill(header(&unknown, PAYER, true)).await,
        Some(RefillOutcome::Gone)
    );

    let mut wrong_chunk = offer.clone();
    let StreamOffer::Refill(target) = StreamOffer::from_extra(&offer.extra).unwrap().unwrap()
    else {
        panic!("refill offer expected");
    };
    let chunk_3 = RefillTarget::new(target.id().clone(), 3).unwrap();
    StreamOffer::Refill(chunk_3)
        .write_to_extra(&mut wrong_chunk.extra)
        .unwrap();
    assert_eq!(
        h.refill(header(&wrong_chunk, PAYER, true)).await,
        Some(RefillOutcome::Conflict)
    );

    let mut repriced = offer.clone();
    repriced.amount = "999".into();
    assert_eq!(
        h.refill(header(&repriced, PAYER, true)).await,
        Some(RefillOutcome::Rejected)
    );
    assert_eq!(
        *h.scheme.verifies.lock().unwrap(),
        0,
        "rejected before verify"
    );

    // A verified payment from another payer is cancelled and costs no attempt.
    assert_eq!(
        h.refill(header(&offer, "intruder", true)).await,
        Some(RefillOutcome::Rejected)
    );
    assert_eq!(h.scheme.log(), vec!["settle 1", "verify 2", "cancel 2"]);

    assert_eq!(
        h.refill(header(&offer, PAYER, true)).await,
        Some(RefillOutcome::Granted)
    );
    // The chunk is taken: a duplicate refill conflicts and is never settled.
    assert_eq!(
        h.refill(header(&offer, PAYER, true)).await,
        Some(RefillOutcome::Conflict)
    );
    h.expect_data().await;
    h.expect_receipt(2).await;
    let next = h.expect_offer().await;
    assert_eq!(
        h.refill(header(&next, PAYER, true)).await,
        Some(RefillOutcome::Granted)
    );
    h.expect_data().await;
    h.expect_receipt(3).await;
    assert_eq!(h.expect_end().await.reason, EndReason::Complete);
    producer.await.unwrap();
}

#[tokio::test]
async fn a_rejected_refill_is_reoffered_once_then_fails_the_stream() {
    let (stream, mut h) = open(config(1, None)).await;
    let producer = produce(stream, 2);
    h.expect_data().await;
    h.expect_receipt(1).await;
    let offer = h.expect_offer().await;
    assert_eq!(
        h.refill(header(&offer, PAYER, false)).await,
        Some(RefillOutcome::Rejected)
    );
    // The re-offer is for the same chunk and says why.
    let reoffer = h.expect_offer().await;
    assert_eq!(reoffer.extra["stream"], offer.extra["stream"]);
    assert_eq!(
        h.refill(header(&reoffer, PAYER, false)).await,
        Some(RefillOutcome::Rejected)
    );
    let end = h.expect_end().await;
    assert_eq!(end.reason, EndReason::PaymentFailed);
    assert_eq!(end.total_charged, "1000");
    producer.await.unwrap();
}

#[tokio::test]
async fn a_disconnected_client_ends_the_stream_and_settles_delivered_units() {
    let (mut stream, h) = open(config(4, None)).await;
    assert_eq!(
        stream.send_bytes(b"x", 1).await.unwrap(),
        SendStatus::Delivered
    );
    drop(h.frames);
    let status = stream.send_bytes(b"x", 1).await.unwrap();
    let SendStatus::Ended(end) = status else {
        panic!("expected the stream to end");
    };
    assert_eq!(end.reason, EndReason::ClientClosed);
    assert_eq!(
        h.scheme.log(),
        vec!["settle 1"],
        "delivered units are settled"
    );
}

#[tokio::test]
async fn dropping_the_stream_still_settles_and_ends_it() {
    let (mut stream, mut h) = open(config(4, None)).await;
    assert_eq!(
        stream.send_bytes(b"x", 1).await.unwrap(),
        SendStatus::Delivered
    );
    drop(stream);
    h.expect_data().await;
    h.expect_receipt(1).await;
    assert_eq!(h.expect_end().await.reason, EndReason::Error);
    assert_eq!(h.scheme.log(), vec!["settle 1"]);
}

#[tokio::test]
async fn ending_before_any_unit_cancels_chunk_one() {
    let (stream, mut h) = open(config(4, None)).await;
    let end = stream.end().await;
    assert_eq!((end.chunks_purchased, end.total_charged.as_str()), (0, "0"));
    assert_eq!(h.expect_end().await, end);
    assert_eq!(h.scheme.log(), vec!["cancel 1"]);
}

#[tokio::test]
async fn reserved_event_names_are_refused() {
    let (mut stream, _h) = open(config(4, None)).await;
    assert!(stream
        .send_event(EVENT_PAYMENT_REQUIRED, "{}", 1)
        .await
        .is_err());
    assert!(stream.send_event("x402-anything", "{}", 1).await.is_err());
}

#[test]
fn chunk_deadline_leaves_a_margin_inside_the_window() {
    assert_eq!(chunk_deadline(300), Duration::from_secs(285));
    assert_eq!(chunk_deadline(10), Duration::from_secs(8));
}

#[tokio::test]
async fn preparing_keeps_the_client_alive_and_charges_nothing() {
    let config = config(2, Some(1))
        .with_keepalive_interval(Duration::from_millis(5))
        .unwrap();
    let (mut stream, mut harness) = open(config).await;
    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.scheme.prepared.lock().unwrap() = Some(gate);
    let preparing = tokio::spawn(async move {
        let status = stream.prepare().await.unwrap();
        (stream, status)
    });

    let first = tokio::time::timeout(Duration::from_secs(5), harness.frames.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first, SSE_KEEPALIVE_FRAME,
        "nothing else before the deposit"
    );
    assert!(harness.scheme.log().is_empty());

    release.send(true).unwrap();
    let (stream, status) = preparing.await.unwrap();
    assert_eq!(status, SendStatus::Delivered);
    assert_eq!(harness.scheme.log(), ["prepare 1"]);
    let producing = produce(stream, 1);
    harness.expect_data().await;
    producing.await.unwrap();
}

#[tokio::test]
async fn a_client_leaving_while_preparing_still_gets_its_deposit_recorded() {
    let (mut stream, harness) = open(config(2, Some(1))).await;
    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.scheme.prepared.lock().unwrap() = Some(gate);
    let scheme = harness.scheme.clone();
    drop(harness);
    let preparing = tokio::spawn(async move { stream.prepare().await.unwrap() });
    release.send(true).unwrap();

    let SendStatus::Ended(end) = preparing.await.unwrap() else {
        panic!("the client is gone");
    };
    assert_eq!(end.reason, EndReason::ClientClosed);
    assert_eq!((end.chunks_purchased, end.units_delivered), (0, 0));
    // Prepared to the end, then released at zero charge.
    assert_eq!(scheme.log(), ["prepare 1", "cancel 1"]);
}

#[tokio::test]
async fn a_deposit_that_does_not_confirm_ends_the_stream_unresolved() {
    let (mut stream, mut harness) = open(config(2, Some(1))).await;
    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.scheme.prepared.lock().unwrap() = Some(gate);
    release.send(false).unwrap();

    let SendStatus::Ended(end) = stream.prepare().await.unwrap() else {
        panic!("an unconfirmed deposit ends the stream");
    };
    assert_eq!(end.reason, EndReason::PaymentUnresolved);
    match harness.next().await {
        StreamFrame::PaymentResponse(receipt) => assert!(!receipt.is_success()),
        other => panic!("expected a failed receipt, got {other:?}"),
    }
    assert_eq!(
        harness.expect_end().await.reason,
        EndReason::PaymentUnresolved
    );
    // The deposit may still land: neither charged nor released.
    assert!(harness.scheme.log().is_empty());
}
