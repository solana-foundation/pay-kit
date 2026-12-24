//! The refill path: which refills are taken, and what becomes of the stream
//! when one is not.

use super::super::test_support::*;
use super::super::SendStatus;
use super::*;
use crate::x402::protocol::stream::{EndReason, StreamId};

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
        h.refill(header(&offer, PAYER, Verdict::Valid)).await,
        Some(RefillOutcome::Gone)
    );
    assert_eq!(h.scheme.log(), vec!["settle 1"], "never verified");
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
        h.refill(header(&unknown, PAYER, Verdict::Valid)).await,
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
        h.refill(header(&wrong_chunk, PAYER, Verdict::Valid)).await,
        Some(RefillOutcome::Conflict)
    );

    let mut repriced = offer.clone();
    repriced.amount = "999".into();
    assert_eq!(
        h.refill(header(&repriced, PAYER, Verdict::Valid)).await,
        Some(RefillOutcome::Rejected)
    );
    assert_eq!(
        *h.scheme.verifies.lock().unwrap(),
        0,
        "rejected before verify"
    );

    // A verified payment from another payer is cancelled and costs no attempt.
    assert_eq!(
        h.refill(header(&offer, "intruder", Verdict::Valid)).await,
        Some(RefillOutcome::Rejected)
    );
    assert_eq!(h.scheme.log(), vec!["settle 1", "verify 2", "cancel 2"]);

    assert_eq!(
        h.refill(header(&offer, PAYER, Verdict::Valid)).await,
        Some(RefillOutcome::Granted)
    );
    // The chunk is taken: a duplicate refill conflicts and is never settled.
    assert_eq!(
        h.refill(header(&offer, PAYER, Verdict::Valid)).await,
        Some(RefillOutcome::Conflict)
    );
    h.expect_data().await;
    h.expect_receipt(2).await;
    let next = h.expect_offer().await;
    assert_eq!(
        h.refill(header(&next, PAYER, Verdict::Valid)).await,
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
        h.refill(header(&offer, PAYER, Verdict::Retryable)).await,
        Some(RefillOutcome::Rejected)
    );
    // The re-offer is for the same chunk and says why.
    let reoffer = h.expect_offer().await;
    assert_eq!(reoffer.extra["stream"], offer.extra["stream"]);
    assert_eq!(
        h.refill(header(&reoffer, PAYER, Verdict::Retryable)).await,
        Some(RefillOutcome::Rejected)
    );
    let end = h.expect_end().await;
    assert_eq!(end.reason, EndReason::PaymentFailed);
    assert_eq!(end.total_charged, "1000");
    producer.await.unwrap();
}

/// A one-unit-a-chunk stream paused for chunk 2, and that offer.
async fn paused() -> (
    tokio::task::JoinHandle<Vec<SendStatus>>,
    Harness,
    crate::x402::protocol::stream::OfferedRequirements,
) {
    let (stream, mut h) = open(config(1, None)).await;
    let producer = produce(stream, 2);
    h.expect_data().await;
    h.expect_receipt(1).await;
    let offer = h.expect_offer().await;
    (producer, h, offer)
}

/// The stream plays on: chunk 2 can still be bought with `offer`.
async fn expect_still_on_sale(
    mut h: Harness,
    offer: &crate::x402::protocol::stream::OfferedRequirements,
) {
    let outcome = h.refill(header(offer, PAYER, Verdict::Valid)).await;
    assert_eq!(outcome, Some(RefillOutcome::Granted));
    h.expect_data().await;
}

#[tokio::test]
async fn a_payment_that_names_no_open_stream_is_not_a_refill() {
    let (_producer, h, offer) = paused().await;
    let mut plain = offer.clone();
    plain.extra.remove("stream");
    let mut open = offer.clone();
    let open_offer = config(1, None).open_offer().unwrap();
    open_offer.write_to_extra(&mut open.extra).unwrap();
    for not_a_refill in [
        "garbage".to_string(),
        header(&plain, PAYER, Verdict::Valid),
        header(&open, PAYER, Verdict::Valid),
    ] {
        assert_eq!(h.refill(not_a_refill).await, None);
    }
}

#[tokio::test]
async fn a_claimed_stranger_is_rejected_before_verification() {
    let (_producer, h, offer) = paused().await;
    let outcome = h.refill(claiming(&offer, "intruder")).await;
    assert_eq!(outcome, Some(RefillOutcome::Rejected));
    assert_eq!(*h.scheme.verifies.lock().unwrap(), 0);
    expect_still_on_sale(h, &offer).await;
}

#[tokio::test]
async fn verified_strangers_cost_the_payer_no_attempt() {
    let (_producer, h, offer) = paused().await;
    for _ in 0..=MAX_REFILL_ATTEMPTS_PER_CHUNK {
        let outcome = h.refill(header(&offer, "intruder", Verdict::Valid)).await;
        assert_eq!(outcome, Some(RefillOutcome::Rejected));
    }
    let cancelled = h.scheme.log().iter().filter(|e| *e == "cancel 2").count();
    assert_eq!(cancelled, MAX_REFILL_ATTEMPTS_PER_CHUNK as usize + 1);
    expect_still_on_sale(h, &offer).await;
}

#[tokio::test]
async fn a_final_rejection_ends_the_stream_without_another_offer() {
    let (producer, mut h, offer) = paused().await;
    let outcome = h.refill(header(&offer, PAYER, Verdict::Final)).await;
    assert_eq!(outcome, Some(RefillOutcome::Rejected));
    let end = h.expect_end().await;
    assert_eq!(end.reason, EndReason::PaymentFailed);
    assert_eq!(end.total_charged, "1000", "chunk 1 only");
    producer.await.unwrap();
}

#[tokio::test]
async fn a_rejection_that_cannot_be_offered_again_ends_the_stream() {
    let (producer, mut h, offer) = paused().await;
    h.scheme
        .refuses_offers
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let outcome = h.refill(header(&offer, PAYER, Verdict::Retryable)).await;
    assert_eq!(outcome, Some(RefillOutcome::Rejected));
    assert_eq!(h.expect_end().await.reason, EndReason::PaymentFailed);
    producer.await.unwrap();
}

#[tokio::test]
async fn a_verification_that_breaks_does_not_leave_the_stream_paused() {
    let (producer, mut h, offer) = paused().await;
    let outcome = h.refill(header(&offer, PAYER, Verdict::Panics)).await;
    assert_eq!(outcome, Some(RefillOutcome::Rejected));
    assert_eq!(h.expect_end().await.reason, EndReason::PaymentFailed);
    producer.await.unwrap();
}

#[tokio::test]
async fn a_refill_whose_sender_hangs_up_still_counts() {
    let (producer, mut h, offer) = paused().await;
    let (release, gate) = tokio::sync::oneshot::channel();
    *h.scheme.verifying.lock().unwrap() = Some(gate);
    {
        let request = h.refill(header(&offer, PAYER, Verdict::Valid));
        tokio::pin!(request);
        // Polled until it verifies, then dropped, as a server does with the
        // handler of a closed connection.
        while *h.scheme.verifies.lock().unwrap() == 0 {
            tokio::select! {
                biased;
                _ = &mut request => panic!("the verification is held"),
                () = tokio::task::yield_now() => {}
            }
        }
    }
    release.send(()).unwrap();
    h.expect_data().await;
    h.expect_receipt(2).await;
    assert_eq!(h.expect_end().await.reason, EndReason::Complete);
    producer.await.unwrap();
}

#[tokio::test]
async fn two_refills_at_once_buy_one_chunk() {
    let (_producer, h, offer) = paused().await;
    let (release, gate) = tokio::sync::oneshot::channel();
    *h.scheme.verifying.lock().unwrap() = Some(gate);
    let first = h.refill(header(&offer, PAYER, Verdict::Valid));
    let second = async {
        while *h.scheme.verifies.lock().unwrap() == 0 {
            tokio::task::yield_now().await;
        }
        let outcome = h.refill(header(&offer, PAYER, Verdict::Valid)).await;
        release.send(()).unwrap();
        outcome
    };
    let (first, second) = tokio::join!(first, second);
    assert_eq!(first, Some(RefillOutcome::Granted));
    assert_eq!(second, Some(RefillOutcome::Conflict));
    assert_eq!(*h.scheme.verifies.lock().unwrap(), 1);
}

#[tokio::test]
async fn a_payment_verified_after_the_stream_ended_is_given_back() {
    let (mut stream, mut h) = open(config(4, Some(2))).await;
    stream.send_bytes(b"x", 2).await.unwrap();
    h.expect_data().await;
    h.expect_receipt(1).await;
    let offer = h.expect_offer().await;
    let (release, gate) = tokio::sync::oneshot::channel();
    *h.scheme.verifying.lock().unwrap() = Some(gate);
    let refill = h.refill(header(&offer, PAYER, Verdict::Valid));
    let ending = async {
        while *h.scheme.verifies.lock().unwrap() == 0 {
            tokio::task::yield_now().await;
        }
        let end = stream.end().await;
        release.send(()).unwrap();
        end
    };
    let (outcome, end) = tokio::join!(refill, ending);
    assert_eq!(outcome, Some(RefillOutcome::Gone));
    assert_eq!(end.total_charged, "1000");
    assert_eq!(h.scheme.log(), ["settle 1", "verify 2", "cancel 2"]);
}
