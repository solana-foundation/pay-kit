//! State-machine tests for [`MeteredStream`] against a scripted scheme.

use super::super::replay::tests::{ledger_at, resume_as, TestClock};
use super::super::test_support::*;
use super::*;
use crate::x402::protocol::stream::{
    RefillOutcome, ReplayGrant, ResumeTarget, StreamFrame, StreamId,
};
use crate::x402::server::stream::registry::tests::requirements;
use crate::x402::server::stream::{InMemoryStreamRegistry, ResumeRefusal};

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
        h.refill(header(&offer, PAYER, Verdict::Valid)).await,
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
        h.refill(header(&offer, PAYER, Verdict::Valid)).await,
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
        h.refill(header(&offer, PAYER, Verdict::Valid)).await,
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
        h.refill(header(&offer, PAYER, Verdict::Valid)).await,
        Some(RefillOutcome::Gone)
    );
    assert_eq!(
        *h.scheme.verifies.lock().unwrap(),
        0,
        "a gone refill is never verified"
    );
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

/// Take the settlement of the next chunk from the test.
fn settle_as(harness: &Harness, settlement: ChunkSettlement) {
    let mut settlements = harness.scheme.settlements.lock().unwrap();
    settlements.push_back(settlement);
}

fn refused_response() -> serde_json::Value {
    serde_json::json!({"success": false})
}

#[tokio::test]
async fn a_failed_settlement_ends_the_stream_uncharged() {
    let ledger = ledger_at(&TestClock::new(), 300);
    let (stream, mut h) = open_recorded(config(1, None), Some(ledger.clone())).await;
    let id = stream.id().clone();
    settle_as(
        &h,
        ChunkSettlement::Failed {
            response: refused_response(),
        },
    );
    let producer = produce(stream, 2);
    h.expect_data().await;
    let receipt = h.expect_any_receipt(1).await;
    assert!(!receipt.is_success());
    assert_eq!((receipt.units_charged, receipt.replay), (0, None));
    let end = h.expect_end().await;
    assert_eq!(end.reason, EndReason::PaymentFailed);
    assert_eq!((end.chunks_purchased, end.total_charged.as_str()), (0, "0"));
    producer.await.unwrap();
    let target = ResumeTarget { id, from: 0 };
    let replay = resume_as(&ledger, &target, PAYER);
    assert_eq!(replay.err(), Some(ResumeRefusal::Gone), "nothing was paid");
}

#[tokio::test]
async fn an_unknown_settlement_ends_the_stream_unresolved() {
    let (stream, mut h) = open(config(1, None)).await;
    settle_as(
        &h,
        ChunkSettlement::Unresolved {
            response: refused_response(),
        },
    );
    let producer = produce(stream, 2);
    h.expect_data().await;
    assert!(!h.expect_any_receipt(1).await.is_success());
    assert_eq!(h.expect_end().await.reason, EndReason::PaymentUnresolved);
    producer.await.unwrap();
}

#[tokio::test]
async fn a_last_chunk_that_does_not_settle_is_not_reported_complete() {
    let (stream, mut h) = open(config(2, None)).await;
    settle_as(
        &h,
        ChunkSettlement::Failed {
            response: refused_response(),
        },
    );
    let producer = produce(stream, 1);
    h.expect_data().await;
    h.expect_any_receipt(1).await;
    assert_eq!(h.expect_end().await.reason, EndReason::PaymentFailed);
    producer.await.unwrap();
}

#[test]
fn only_a_settlement_failure_outranks_how_a_stream_ends() {
    use EndReason::{ClientClosed, Complete, Error, PaymentFailed, PaymentUnresolved};
    for (ending, settlement, expected) in [
        (Complete, PaymentFailed, PaymentFailed),
        (ClientClosed, PaymentUnresolved, PaymentUnresolved),
        // Writing the receipt failed: the client is gone, the chunk settled.
        (Complete, ClientClosed, Complete),
        (Error, ClientClosed, Error),
    ] {
        assert_eq!(worse_reason(ending, settlement), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn a_chunk_open_too_long_settles_before_its_payment_expires() {
    let (mut stream, mut h) = open(config(4, None)).await;
    stream.send_bytes(b"x", 1).await.unwrap();
    // The payment is good for 300 s; the margin is 15.
    tokio::time::advance(Duration::from_secs(284)).await;
    stream.send_bytes(b"x", 1).await.unwrap();
    assert!(h.scheme.log().is_empty(), "still inside the window");
    tokio::time::advance(Duration::from_secs(1)).await;
    let producer = produce(stream, 1);
    h.expect_data().await;
    h.expect_data().await;
    h.expect_receipt(1).await;
    h.buy().await;
    h.expect_data().await;
    h.expect_receipt(2).await;
    assert_eq!(h.expect_end().await.units_delivered, 3);
    producer.await.unwrap();
}

#[tokio::test]
async fn the_last_chunk_on_sale_is_never_followed_by_an_offer() {
    let config = StreamConfig::new(None, 2, Some(2), Some(1)).unwrap();
    let (stream, mut h) = open(config).await;
    let producer = produce(stream, 5);
    h.expect_data().await;
    h.expect_receipt(1).await;
    h.buy().await;
    for _ in 0..3 {
        h.expect_data().await;
    }
    // Unit 5 would open chunk 3, which is not for sale.
    h.expect_receipt(2).await;
    let end = h.expect_end().await;
    assert_eq!(end.reason, EndReason::MaxChunks);
    assert_eq!((end.chunks_purchased, end.units_delivered), (2, 4));
    producer.await.unwrap();
}

#[tokio::test]
async fn a_send_over_several_chunks_waits_until_all_are_paid() {
    let (mut stream, mut h) = open(config(2, None)).await;
    let sending = tokio::spawn(async move {
        let status = stream.send_bytes(b"x", 5).await.unwrap();
        (stream, status)
    });
    h.expect_receipt(1).await;
    h.buy().await;
    h.expect_receipt(2).await;
    h.buy().await;
    h.expect_data().await;
    let (stream, status) = sending.await.unwrap();
    assert_eq!(status, SendStatus::Delivered);
    assert_eq!(stream.end().await.units_delivered, 5);
    assert_eq!(h.expect_receipt(3).await.units_charged, 2);
}

#[tokio::test]
async fn an_offer_that_cannot_be_made_ends_the_stream() {
    let (stream, mut h) = open(config(1, None)).await;
    let producer = produce(stream, 2);
    h.scheme
        .refuses_offers
        .store(true, std::sync::atomic::Ordering::SeqCst);
    h.expect_data().await;
    h.expect_receipt(1).await;
    assert_eq!(h.expect_end().await.reason, EndReason::Error);
    producer.await.unwrap();
}

#[tokio::test]
async fn a_payer_with_too_many_paused_streams_gets_no_more_offers() {
    let mut config = config(1, None);
    config.max_paused_per_payer = 0;
    let (stream, mut h) = open(config).await;
    let producer = produce(stream, 2);
    h.expect_data().await;
    h.expect_receipt(1).await;
    assert_eq!(h.expect_end().await.reason, EndReason::Error);
    producer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_pause_is_kept_alive_until_it_times_out() {
    let config = config(1, None)
        .with_refill_timeout(Duration::from_secs(100))
        .unwrap()
        .with_keepalive_interval(Duration::from_secs(30))
        .unwrap();
    let (stream, mut h) = open(config).await;
    let producer = produce(stream, 2);
    h.expect_data().await;
    h.expect_receipt(1).await;
    h.expect_offer().await;
    let started = Instant::now();
    for _ in 0..3 {
        assert_eq!(h.frames.recv().await.unwrap(), SSE_KEEPALIVE_FRAME);
    }
    assert_eq!(h.expect_end().await.reason, EndReason::PaymentTimeout);
    assert_eq!(started.elapsed().as_secs(), 100);
    producer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_refill_being_verified_outlasts_the_timeout() {
    let config = config(1, None)
        .with_refill_timeout(Duration::from_secs(10))
        .unwrap();
    let (stream, mut h) = open(config).await;
    let producer = produce(stream, 2);
    h.expect_data().await;
    h.expect_receipt(1).await;
    let offer = h.expect_offer().await;
    let (release, gate) = tokio::sync::oneshot::channel();
    *h.scheme.verifying.lock().unwrap() = Some(gate);
    let verifying = h.refill(header(&offer, PAYER, Verdict::Valid));
    let slow = async {
        tokio::time::sleep(Duration::from_secs(15)).await;
        release.send(()).unwrap();
    };
    let (outcome, ()) = tokio::join!(verifying, slow);
    assert_eq!(outcome, Some(RefillOutcome::Granted));
    h.expect_data().await;
    h.expect_receipt(2).await;
    assert_eq!(h.expect_end().await.reason, EndReason::Complete);
    producer.await.unwrap();
}

#[tokio::test]
async fn a_client_leaving_during_a_pause_ends_the_stream_at_once() {
    let (stream, mut h) = open(config(1, None)).await;
    let producer = produce(stream, 2);
    h.expect_data().await;
    h.expect_receipt(1).await;
    h.expect_offer().await;
    drop(h.frames);
    let statuses = producer.await.unwrap();
    let Some(SendStatus::Ended(end)) = statuses.last() else {
        panic!("the stream ended");
    };
    assert_eq!(end.reason, EndReason::ClientClosed);
    assert_eq!(h.scheme.log(), vec!["settle 1"]);
}

#[tokio::test]
async fn a_chunk_paid_ahead_is_cancelled_when_the_client_leaves() {
    let (mut stream, mut h) = open(config(4, Some(2))).await;
    stream.send_bytes(b"x", 2).await.unwrap();
    h.expect_data().await;
    h.expect_receipt(1).await;
    h.buy().await;
    drop(h.frames);
    let SendStatus::Ended(end) = stream.send_bytes(b"x", 1).await.unwrap() else {
        panic!("the client is gone");
    };
    assert_eq!(end.total_charged, "1000", "only the chunk that played");
    assert_eq!(h.scheme.log(), vec!["settle 1", "verify 2", "cancel 2"]);
}

#[tokio::test]
async fn only_the_authorization_flow_opens() {
    let scheme = FakeScheme::default();
    *scheme.flow.lock().unwrap() = Some(PaymentFlow::Upfront);
    let opened = MeteredStream::open(StreamOpen {
        scheme: Arc::new(scheme),
        registry: Arc::new(InMemoryStreamRegistry::new()),
        config: config(1, None),
        first_chunk: VerifiedChunk {
            grant: 1,
            payer: PAYER.into(),
        },
        accepted: requirements(PRICE),
        resource: None,
        replay: None,
    })
    .await;
    assert!(opened.is_err());
}

#[tokio::test]
async fn nothing_is_sent_after_the_end() {
    let (mut stream, h) = open(config(1, None)).await;
    drop(h.frames);
    assert!(stream.is_client_closed());
    let ended = stream.send_bytes(b"x", 1).await.unwrap();
    assert!(matches!(ended, SendStatus::Ended(_)));
    assert!(stream.send_bytes(b"x", 1).await.is_err());
    assert!(stream.prepare().await.is_err());
}

/// Taking a paid stream up again.
mod resumed {
    use super::*;

    const WINDOW: u64 = 300;

    /// A stream that played `units` and sold `chunks`, and its server.
    async fn sold(
        units: u64,
        chunks: u64,
        config: &StreamConfig,
    ) -> (Arc<ReplayLedger>, StreamId, Harness) {
        let ledger = ledger_at(&TestClock::new(), WINDOW);
        let (stream, mut h) = open_recorded(config.clone(), Some(ledger.clone())).await;
        let id = stream.id().clone();
        let producer = produce(stream, units);
        let end = loop {
            match h.next().await {
                StreamFrame::PaymentRequired(offer) => {
                    let offer = &offer.accepts[0];
                    if offer.extra["stream"]["chunk"].as_u64().unwrap() <= chunks {
                        h.refill(header(offer, PAYER, Verdict::Valid)).await;
                    }
                }
                StreamFrame::PaymentResponse(receipt) => {
                    let grant = receipt.replay.expect("each receipt grants a replay");
                    assert_eq!(grant.units, 2 * receipt.chunk);
                }
                StreamFrame::StreamEnd(end) => break end,
                _ => {}
            }
        };
        assert_eq!(end.chunks_purchased, chunks);
        producer.await.unwrap();
        h.scheme.record("--".into());
        (ledger, id, h)
    }

    /// What the scheme did for the resumed connection.
    fn log_since(h: &Harness) -> Vec<String> {
        let log = h.scheme.log();
        let split = log.iter().position(|entry| entry == "--").unwrap();
        log[split + 1..].to_vec()
    }

    async fn expect_resume(h: &mut Harness) -> StreamResume {
        match h.next().await {
            StreamFrame::Resume(resume) => resume,
            other => panic!("expected stream-resume, got {other:?}"),
        }
    }

    fn free(ledger: &Arc<ReplayLedger>, id: &StreamId) -> Result<ReplayGrant, ResumeRefusal> {
        let target = ResumeTarget {
            id: id.clone(),
            from: 0,
        };
        resume_as(ledger, &target, PAYER).map(|resumed| resumed.lease.current())
    }

    /// The client may resume as soon as it reads the end, so the stream has to
    /// be free before the end is sent, not after.
    #[tokio::test(start_paused = true)]
    async fn a_stream_is_free_before_its_client_hears_of_the_end() {
        const UNITS: u64 = 40;
        let ledger = ledger_at(&TestClock::new(), WINDOW);
        let (mut stream, h) = open_recorded(config(UNITS, None), Some(ledger.clone())).await;
        let id = stream.id().clone();
        // Leave room for chunk 1's receipt only: writing the end then waits.
        while h.frames.len() < SINK_CAPACITY_FRAMES - 1 {
            stream.send_bytes(b"x", 1).await.unwrap();
        }
        let end = stream.end();
        tokio::pin!(end);
        let ended = tokio::time::timeout(Duration::from_millis(1), &mut end).await;
        assert!(ended.is_err(), "the end is not sent yet");
        assert!(free(&ledger, &id).is_ok());
    }

    #[tokio::test]
    async fn it_first_says_where_it_starts() {
        let config = config(2, None);
        let (ledger, id, server) = sold(4, 2, &config).await;
        let (stream, mut h) = reopen(&ledger, &server, &id, 3, config).await;
        assert_eq!((stream.first_unit(), stream.units_paid()), (3, 4));
        assert_eq!((stream.id(), stream.payer()), (&id, PAYER));
        let resume = expect_resume(&mut h).await;
        assert_eq!((resume.chunk, resume.from), (2, 3));
        assert_eq!((resume.replay.id, resume.replay.units), (id, 4));
        h.expect_silence();
    }

    #[tokio::test]
    async fn paid_units_are_free_and_the_next_chunk_is_sold() {
        let config = config(2, None);
        let (ledger, id, server) = sold(4, 2, &config).await;
        let (stream, mut h) = reopen(&ledger, &server, &id, 0, config).await;
        let producer = produce(stream, 5);
        expect_resume(&mut h).await;
        for _ in 0..4 {
            h.expect_data().await;
        }
        let offer = h.expect_offer().await;
        assert_eq!(offer.extra["stream"]["chunk"], 3);
        assert_eq!(offer.extra["stream"]["id"], id.to_string());
        assert!(
            log_since(&h).is_empty(),
            "the replay itself charges nothing"
        );
        h.refill(header(&offer, PAYER, Verdict::Valid)).await;
        h.expect_data().await;
        let receipt = h.expect_receipt(3).await;
        assert_eq!(receipt.replay.unwrap().units, 6, "counted from the start");
        let end = h.expect_end().await;
        assert_eq!((end.chunks_purchased, end.units_delivered), (1, 5));
        assert_eq!(end.total_charged, "1000", "what this connection paid");
        assert_eq!(log_since(&h), ["verify 3", "settle 3"]);
        producer.await.unwrap();
    }

    #[tokio::test]
    async fn a_frame_half_free_half_new_waits_for_its_payment() {
        let config = config(2, None);
        let (ledger, id, server) = sold(2, 1, &config).await;
        let (mut stream, mut h) = reopen(&ledger, &server, &id, 1, config).await;
        let sending = tokio::spawn(async move {
            stream.send_bytes(b"xx", 2).await.unwrap();
            stream.end().await
        });
        expect_resume(&mut h).await;
        h.buy().await;
        h.expect_data().await;
        h.expect_receipt(2).await;
        assert_eq!(h.expect_end().await.units_delivered, 2);
        assert_eq!(sending.await.unwrap().chunks_purchased, 1);
    }

    #[tokio::test]
    async fn the_next_chunk_is_offered_ahead_of_the_end_of_the_free_part() {
        let config = config(2, Some(1));
        let (ledger, id, server) = sold(3, 2, &config).await;
        let (mut stream, mut h) = reopen(&ledger, &server, &id, 0, config).await;
        expect_resume(&mut h).await;
        // Four free units, two a chunk, the next offered one unit into the last.
        for _ in 0..2 {
            stream.send_bytes(b"x", 1).await.unwrap();
            h.expect_data().await;
            h.expect_silence();
        }
        stream.send_bytes(b"x", 1).await.unwrap();
        h.expect_data().await;
        let offer = h.expect_offer().await;
        assert_eq!(offer.extra["stream"]["chunk"], 3);
        // The last free unit does not wait for that payment.
        stream.send_bytes(b"x", 1).await.unwrap();
        h.expect_data().await;
        assert!(log_since(&h).is_empty());
    }

    #[tokio::test]
    async fn from_the_very_end_the_first_unit_is_sold() {
        let config = config(2, None);
        let (ledger, id, server) = sold(2, 1, &config).await;
        let (stream, mut h) = reopen(&ledger, &server, &id, 2, config).await;
        let producer = produce(stream, 1);
        expect_resume(&mut h).await;
        h.buy().await;
        h.expect_data().await;
        h.expect_receipt(2).await;
        h.expect_end().await;
        producer.await.unwrap();
    }

    #[tokio::test]
    async fn a_stream_sold_out_replays_whole_and_offers_nothing() {
        let config = StreamConfig::new(None, 2, Some(2), Some(1)).unwrap();
        let (ledger, id, server) = sold(4, 2, &config).await;
        let (stream, mut h) = reopen(&ledger, &server, &id, 0, config).await;
        let producer = produce(stream, 4);
        expect_resume(&mut h).await;
        for _ in 0..4 {
            h.expect_data().await;
        }
        let end = h.expect_end().await;
        assert_eq!(end.reason, EndReason::Complete);
        assert_eq!((end.chunks_purchased, end.units_delivered), (0, 4));
        assert_eq!(end.total_charged, "0");
        assert!(log_since(&h).is_empty());
        producer.await.unwrap();
    }

    #[tokio::test]
    async fn a_frame_worth_nothing_uses_up_no_free_unit() {
        let config = config(2, None);
        let (ledger, id, server) = sold(2, 1, &config).await;
        let (mut stream, mut h) = reopen(&ledger, &server, &id, 0, config).await;
        expect_resume(&mut h).await;
        for units in [0, 1, 0, 1] {
            let status = stream.send_bytes(b"x", units).await.unwrap();
            assert_eq!(status, SendStatus::Delivered);
            h.expect_data().await;
        }
        h.expect_silence();
        assert_eq!(stream.end().await.units_delivered, 2);
    }

    #[tokio::test]
    async fn preparing_it_does_nothing() {
        let config = config(2, None);
        let (ledger, id, server) = sold(2, 1, &config).await;
        let (mut stream, _h) = reopen(&ledger, &server, &id, 0, config).await;
        assert_eq!(stream.prepare().await.unwrap(), SendStatus::Delivered);
        // Nothing was reserved, so ending settles and cancels nothing.
        assert_eq!(stream.end().await.reason, EndReason::Complete);
        assert!(log_since(&server).is_empty());
    }

    #[tokio::test]
    async fn a_position_past_the_paid_units_opens_nothing() {
        let config = config(2, None);
        let (ledger, id, server) = sold(2, 1, &config).await;
        let target = ResumeTarget {
            id: id.clone(),
            from: 0,
        };
        let refused = MeteredStream::resume(StreamReopen {
            scheme: server.scheme.clone(),
            registry: server.registry.clone(),
            config,
            resumable: resume_as(&ledger, &target, PAYER).unwrap(),
            from: 3,
        })
        .await;
        assert!(refused.is_err());
        assert!(server.registry.snapshot(&id).await.is_none());
        assert!(free(&ledger, &id).is_ok(), "the stream is not held");
    }

    #[tokio::test]
    async fn it_can_be_resumed_again_as_soon_as_its_end_is_heard() {
        let config = config(2, None);
        let (ledger, id, server) = sold(2, 1, &config).await;
        let (stream, mut h) = reopen(&ledger, &server, &id, 0, config).await;
        assert_eq!(free(&ledger, &id), Err(ResumeRefusal::Conflict));
        let producer = produce(stream, 2);
        expect_resume(&mut h).await;
        h.expect_data().await;
        h.expect_data().await;
        h.expect_end().await;
        assert!(free(&ledger, &id).is_ok());
        producer.await.unwrap();
    }

    #[tokio::test]
    async fn a_client_leaving_half_way_pays_nothing_and_can_come_back() {
        let config = config(2, None);
        let (ledger, id, server) = sold(2, 1, &config).await;
        let (mut stream, h) = reopen(&ledger, &server, &id, 0, config).await;
        drop(h.frames);
        let SendStatus::Ended(end) = stream.send_bytes(b"x", 1).await.unwrap() else {
            panic!("the client is gone");
        };
        assert_eq!(end.reason, EndReason::ClientClosed);
        assert_eq!((end.units_delivered, end.total_charged.as_str()), (0, "0"));
        assert_eq!(free(&ledger, &id).unwrap().units, 2);
    }

    #[tokio::test]
    async fn a_producer_that_dies_lets_go_of_it() {
        let config = config(2, None);
        let (ledger, id, server) = sold(2, 1, &config).await;
        let (stream, mut h) = reopen(&ledger, &server, &id, 0, config).await;
        drop(stream);
        expect_resume(&mut h).await;
        assert_eq!(h.expect_end().await.reason, EndReason::Error);
        assert!(free(&ledger, &id).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_that_times_out_keeps_everything_paid() {
        let config = config(2, None)
            .with_refill_timeout(Duration::from_secs(10))
            .unwrap();
        let (ledger, id, server) = sold(4, 2, &config).await;
        let (stream, mut h) = reopen(&ledger, &server, &id, 4, config).await;
        let producer = produce(stream, 1);
        expect_resume(&mut h).await;
        h.expect_offer().await;
        assert_eq!(h.expect_end().await.reason, EndReason::PaymentTimeout);
        assert_eq!(free(&ledger, &id).unwrap().units, 4);
        producer.await.unwrap();
    }

    #[tokio::test]
    async fn its_refills_come_from_the_wallet_that_opened_it() {
        let config = config(2, None);
        let (ledger, id, server) = sold(2, 1, &config).await;
        let (stream, mut h) = reopen(&ledger, &server, &id, 2, config).await;
        let producer = produce(stream, 1);
        expect_resume(&mut h).await;
        let offer = h.expect_offer().await;
        let stranger = h.refill(claiming(&offer, "intruder")).await;
        assert_eq!(stranger, Some(RefillOutcome::Rejected));
        let payer = h.refill(claiming(&offer, PAYER)).await;
        assert_eq!(payer, Some(RefillOutcome::Granted));
        h.expect_data().await;
        producer.await.unwrap();
    }
}
