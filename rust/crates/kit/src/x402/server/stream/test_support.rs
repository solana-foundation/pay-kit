//! A scripted [`ChunkScheme`] and a stream opened on it, for the tests of the
//! controller and of the refill path.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::sync::{mpsc, oneshot};

use super::registry::tests::requirements;
use super::replay::tests::{resume_as, RESOURCE};
use super::{
    handle_refill, ChunkRejection, ChunkScheme, ChunkSettlement, InMemoryStreamRegistry,
    MeteredStream, PaymentInspection, RefillRequest, ReplayLedger, SendStatus, StreamConfig,
    StreamOpen, StreamRegistry, StreamReopen, VerifiedChunk,
};
use crate::core::sse::SseDecoder;
use crate::x402::protocol::stream::{
    OfferedRequirements, PaymentFlow, PaymentRequiredFrame, PaymentResponseFrame, RefillOutcome,
    ResumeTarget, StreamEnd, StreamFrame, StreamId, StreamOffer,
};
use crate::x402::Error;

pub(super) const PRICE: &str = "1000";
pub(super) const PAYER: &str = "payer";

/// How long a test waits for a frame that must come. Longer than any pause a
/// test on a stopped clock sits out.
const FRAME_TIMEOUT: Duration = Duration::from_secs(120);

/// What verifying a payment header comes to; carried in the header itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum Verdict {
    Valid,
    /// Rejected, and worth offering again.
    Retryable,
    /// Rejected for good.
    Final,
    /// The scheme itself breaks.
    Panics,
}

/// Records what the controller asked the scheme to do.
#[derive(Default)]
pub(super) struct FakeScheme {
    log: Mutex<Vec<String>>,
    pub(super) verifies: Mutex<u32>,
    /// Holds `prepare` until released; `false` makes it fail.
    pub(super) prepared: Mutex<Option<oneshot::Receiver<bool>>>,
    /// Holds the next `verify` until released.
    pub(super) verifying: Mutex<Option<oneshot::Receiver<()>>>,
    /// Outcomes of the coming settlements; past them, every one succeeds.
    pub(super) settlements: Mutex<VecDeque<ChunkSettlement>>,
    pub(super) refuses_offers: AtomicBool,
    pub(super) flow: Mutex<Option<PaymentFlow>>,
}

impl FakeScheme {
    pub(super) fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    pub(super) fn record(&self, entry: String) {
        self.log.lock().unwrap().push(entry);
    }
}

/// A fake payment header: JSON naming the accepted offer, the payer and what
/// verifying it comes to.
pub(super) fn header(accepted: &OfferedRequirements, payer: &str, verdict: Verdict) -> String {
    json!({"accepted": accepted, "payer": payer, "verdict": verdict}).to_string()
}

/// The same, claiming its payer before verification, as real payloads do.
pub(super) fn claiming(accepted: &OfferedRequirements, payer: &str) -> String {
    json!({"accepted": accepted, "payer": payer, "claims": payer, "verdict": Verdict::Valid})
        .to_string()
}

#[async_trait]
impl ChunkScheme for FakeScheme {
    type Grant = u64;

    fn payment_flow(&self) -> PaymentFlow {
        let flow = *self.flow.lock().unwrap();
        flow.unwrap_or(PaymentFlow::Authorization)
    }

    fn inspect(&self, header: &str) -> Result<PaymentInspection, Error> {
        let value: serde_json::Value =
            serde_json::from_str(header).map_err(|e| Error::Other(e.to_string()))?;
        Ok(PaymentInspection {
            accepted: serde_json::from_value(value["accepted"].clone())
                .map_err(|e| Error::Other(e.to_string()))?,
            claimed_payer: value["claims"].as_str().map(str::to_string),
        })
    }

    async fn offer(
        &self,
        stream: &StreamOffer,
        _resource: Option<&str>,
        failure: Option<(&str, &Error)>,
    ) -> Result<PaymentRequiredFrame, Error> {
        if self.refuses_offers.load(Ordering::SeqCst) {
            return Err(Error::Other("no offer today".into()));
        }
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
        let gate = self.verifying.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.await.expect("the test releases the verification");
        }
        let value: serde_json::Value = serde_json::from_str(header).unwrap();
        let chunk = value["accepted"]["extra"]["stream"]["chunk"]
            .as_u64()
            .unwrap();
        let bad_voucher = || Error::Other("bad voucher".into());
        match serde_json::from_value(value["verdict"].clone()).unwrap() {
            Verdict::Valid => {}
            Verdict::Retryable => return Err(ChunkRejection::Retryable(bad_voucher())),
            Verdict::Final => return Err(ChunkRejection::Final(bad_voucher())),
            Verdict::Panics => panic!("the scheme broke while verifying (a test asked for it)"),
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
        if let Some(settlement) = self.settlements.lock().unwrap().pop_front() {
            return settlement;
        }
        ChunkSettlement::Settled {
            response: json!({"success": true, "chunk": grant}),
            charged: 1000,
        }
    }

    async fn cancel(&self, grant: u64) {
        self.record(format!("cancel {grant}"));
    }
}

/// The client's end of a stream, and the server parts it shares.
pub(super) struct Harness {
    pub(super) scheme: Arc<FakeScheme>,
    pub(super) registry: Arc<dyn StreamRegistry<u64>>,
    pub(super) frames: mpsc::Receiver<String>,
    decoder: SseDecoder,
}

pub(super) async fn open(config: StreamConfig) -> (MeteredStream<FakeScheme>, Harness) {
    open_recorded(config, None).await
}

pub(super) async fn open_recorded(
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
        resource: Some(RESOURCE.into()),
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

/// Take `id` up again at `from`, as its payer, on the server of `server`.
pub(super) async fn reopen(
    ledger: &Arc<ReplayLedger>,
    server: &Harness,
    id: &StreamId,
    from: u64,
    config: StreamConfig,
) -> (MeteredStream<FakeScheme>, Harness) {
    let target = ResumeTarget {
        id: id.clone(),
        from,
    };
    let (stream, frames) = MeteredStream::resume(StreamReopen {
        scheme: server.scheme.clone(),
        registry: server.registry.clone(),
        config,
        resumable: resume_as(ledger, &target, PAYER).expect("the stream is free to resume"),
        from,
    })
    .await
    .unwrap();
    let harness = Harness {
        scheme: server.scheme.clone(),
        registry: server.registry.clone(),
        frames,
        decoder: SseDecoder::new(),
    };
    (stream, harness)
}

impl Harness {
    /// The next classified frame, skipping keepalives.
    pub(super) async fn next(&mut self) -> StreamFrame {
        // The keepalives count too: a stream left paused sends them forever.
        tokio::time::timeout(FRAME_TIMEOUT, self.next_classified())
            .await
            .expect("a frame in time")
    }

    async fn next_classified(&mut self) -> StreamFrame {
        loop {
            let raw = self.frames.recv().await.expect("stream still open");
            let mut events = self.decoder.push_chunk(raw.as_bytes()).unwrap();
            if let Some(event) = events.pop() {
                assert!(events.is_empty(), "one event per frame");
                return StreamFrame::classify(event.event.as_deref(), &event.data).unwrap();
            }
        }
    }

    pub(super) async fn expect_offer(&mut self) -> OfferedRequirements {
        match self.next().await {
            StreamFrame::PaymentRequired(mut frame) => frame.accepts.remove(0),
            other => panic!("expected payment-required, got {other:?}"),
        }
    }

    pub(super) async fn expect_receipt(&mut self, chunk: u64) -> PaymentResponseFrame {
        let receipt = self.expect_any_receipt(chunk).await;
        assert!(receipt.is_success());
        receipt
    }

    /// The receipt for `chunk`, of a success or a failure.
    pub(super) async fn expect_any_receipt(&mut self, chunk: u64) -> PaymentResponseFrame {
        match self.next().await {
            StreamFrame::PaymentResponse(receipt) => {
                assert_eq!(receipt.chunk, chunk);
                receipt
            }
            other => panic!("expected payment-response for {chunk}, got {other:?}"),
        }
    }

    pub(super) async fn expect_data(&mut self) {
        assert!(matches!(self.next().await, StreamFrame::Application { .. }));
    }

    pub(super) async fn expect_end(&mut self) -> StreamEnd {
        match self.next().await {
            StreamFrame::StreamEnd(end) => end,
            other => panic!("expected stream-end, got {other:?}"),
        }
    }

    /// Pay the next offer and have it granted.
    pub(super) async fn buy(&mut self) {
        let offer = self.expect_offer().await;
        let outcome = self.refill(header(&offer, PAYER, Verdict::Valid)).await;
        assert_eq!(outcome, Some(RefillOutcome::Granted));
    }

    /// Nothing is waiting to be read.
    pub(super) fn expect_silence(&mut self) {
        let waiting = self.frames.try_recv();
        assert!(
            matches!(waiting, Err(mpsc::error::TryRecvError::Empty)),
            "unexpected {waiting:?}"
        );
    }

    pub(super) async fn refill(&self, header: String) -> Option<RefillOutcome> {
        handle_refill(RefillRequest {
            registry: self.registry.clone(),
            scheme: self.scheme.clone(),
            payment_header: header,
        })
        .await
    }
}

pub(super) fn config(units_per_chunk: u64, refill_at: Option<u64>) -> StreamConfig {
    StreamConfig::new(Some("second".into()), units_per_chunk, None, refill_at).unwrap()
}

/// Send `count` one-unit frames on a task, ending the stream afterwards.
pub(super) fn produce(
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
