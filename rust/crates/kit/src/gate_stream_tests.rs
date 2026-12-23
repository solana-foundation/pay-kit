//! End-to-end metered streaming: the axum route and the reqwest client over
//! a real socket, paying a seeded `batch-settlement` channel. The channel is
//! seeded in the store and the RPC is a mock, so no validator is needed.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use ed25519_dalek::Signer as _;
use serde_json::Value;

use super::*;
use crate::core::payment_channels as pc;
use crate::core::store::ChannelStore as _;
use crate::gate::tests::{batch_channel_state, exact_paykit, mock_rpc, test_signer};
use crate::x402::batch_settlement::{
    derive_channel_id, BatchChannelConfig, BatchPayload, BatchPaymentPayload, BatchVoucher,
    VOUCHER_EXPIRES_AT,
};
use crate::x402::client::batch_settlement::{resolve_terms_with_token_program, BatchChannel};
use crate::x402::client::stream::{
    BatchStreamPayer, DataEncoding, StreamClient, StreamError, StreamLimits,
};
use crate::x402::protocol::stream::{EndReason, PaymentFlow, StreamFrame};
use crate::x402::server::stream::SendStatus;

const PRICE: &str = "0.001";
const PRICE_ATOMIC: u64 = 1_000;
const DEPOSIT: u64 = 5_000;
const PAYER_SEED: [u8; 32] = [22u8; 32];

struct Fixture {
    pay: PayKit,
    channel_id: String,
    config: BatchChannelConfig,
}

/// A PayKit with a mock RPC and a channel already open for the payer.
async fn fixture() -> Fixture {
    let (rpc_url, _) = mock_rpc(false).await;
    let pay = exact_paykit(rpc_url, Some(test_signer()));
    let batch = pay.x402_batch().expect("signer enables batch").clone();
    let requirements = batch.requirements(PRICE).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&PAYER_SEED);
    let payer = bs58::encode(key.verifying_key().as_bytes()).into_string();
    let config = BatchChannelConfig {
        payer: payer.clone(),
        payer_authorizer: payer.clone(),
        receiver: requirements.pay_to.clone(),
        receiver_authorizer: requirements.extra.receiver_authorizer.clone(),
        token: requirements.asset.clone(),
        withdraw_delay: requirements.extra.withdraw_delay,
        salt: "42".to_string(),
        open_slot: 341_000_000,
        voucher_signer: None,
    };
    let channel =
        derive_channel_id(&config, &batch.fee_payer(), &pc::default_program_id()).unwrap();
    let channel_id = pc::pubkey_string(&channel);
    let mut state = batch_channel_state(&channel_id, &payer);
    state.deposit = DEPOSIT;
    state.set_binding(&batch.binding());
    state.set_grace_period(requirements.extra.withdraw_delay);
    state.record_onchain_observation(
        crate::core::store::OnchainObservation {
            slot: None,
            lifecycle: crate::core::store::ObservedLifecycle::Open,
        },
        state.onchain_checked_at,
    );
    batch.store().put_channel(&channel_id, state).await.unwrap();
    Fixture {
        pay,
        channel_id,
        config,
    }
}

fn payer_signer() -> Arc<dyn solana_keychain::TransactionSigner> {
    let key = ed25519_dalek::SigningKey::from_bytes(&PAYER_SEED);
    let mut keypair = [0u8; 64];
    keypair[..32].copy_from_slice(key.as_bytes());
    keypair[32..].copy_from_slice(key.verifying_key().as_bytes());
    Arc::new(crate::mpp::solana_keychain::MemorySigner::from_bytes(&keypair).unwrap())
}

fn stream_payer(fixture: &Fixture) -> BatchStreamPayer {
    let batch = fixture.pay.x402_batch().unwrap();
    let requirements = batch.requirements(PRICE).unwrap();
    let token_program = requirements.extra.token_program.parse().unwrap();
    let terms = resolve_terms_with_token_program(&requirements, token_program, None).unwrap();
    let channel_id = fixture.channel_id.parse().unwrap();
    let channel = BatchChannel::new(channel_id, fixture.config.clone(), 0, DEPOSIT);
    BatchStreamPayer::with_channel(payer_signer(), None, channel, terms, 0)
}

/// Serve `units` one-unit frames of `unit-<n>` bytes.
fn song_route(fixture: &Fixture, units: u64, config: StreamConfig) -> Router {
    let producer = move |_request: StreamRequest, mut stream: MeteredStream<BatchChunkScheme>| async move {
        for unit in 0..units {
            let bytes = format!("unit-{unit};");
            if let SendStatus::Ended(_) = stream.send_bytes(bytes.as_bytes(), 1).await.unwrap() {
                return;
            }
        }
        stream.end().await;
    };
    let route = paid_batch_stream(producer, PRICE, config, &fixture.pay).unwrap();
    Router::new().route("/song", route)
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}/song")
}

fn decode_challenge(response: &reqwest::Response) -> Value {
    let encoded = response.headers()[PAYMENT_REQUIRED_HEADER]
        .to_str()
        .unwrap();
    serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_pays_every_chunk_of_a_stream_end_to_end() {
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, None, Some(1)).unwrap();
    let url = serve(song_route(&fixture, 5, config)).await;
    let mut payer = stream_payer(&fixture);
    let client = StreamClient::new(StreamLimits::default(), DataEncoding::Base64).unwrap();
    let mut sink = Vec::new();

    let summary = client.run(&url, &mut payer, &mut sink).await.unwrap();

    let expected: String = (0..5).map(|unit| format!("unit-{unit};")).collect();
    assert_eq!(String::from_utf8(sink).unwrap(), expected);
    let end = summary.end.expect("stream-end");
    assert_eq!(end.reason, EndReason::Complete);
    // Five units at two per chunk: three chunks, the last one partial and
    // billed in full (client-signed vouchers authorize whole steps).
    assert_eq!((end.chunks_purchased, end.units_delivered), (3, 5));
    assert_eq!(end.total_charged, (3 * PRICE_ATOMIC).to_string());
    assert_eq!(summary.receipts_applied, 3);
    // refillAt 1 prefetches chunk 4 once unit 5 opens chunk 3. Whether the
    // client paid it before the end raced in, chunk 4 never starts: it is
    // cancelled at zero (granted) or refused (gone), and never receipted.
    assert!((3..=4).contains(&summary.payments_sent));
    let (last, earlier) = summary.refill_outcomes.split_last().unwrap();
    assert!(earlier
        .iter()
        .all(|outcome| *outcome == Some(RefillOutcome::Granted)));
    assert!(matches!(
        last,
        Some(RefillOutcome::Granted | RefillOutcome::Gone)
    ));
    // The client's watermark and the server's agree.
    let charged = payer.channel().unwrap().charged_cumulative_amount();
    assert_eq!(charged, 3 * PRICE_ATOMIC);
    let state = fixture
        .pay
        .x402_batch()
        .unwrap()
        .store()
        .get_channel(&fixture.channel_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.cumulative, 3 * PRICE_ATOMIC);
}

/// A stream that runs longer than the client's request timeout still plays to
/// the end: the timeout bounds the wait for headers, not the live body.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_outlives_the_request_timeout() {
    const UNIT_DELAY: Duration = Duration::from_millis(400);
    const UNITS: u64 = 6;
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, None, Some(1)).unwrap();
    let producer = move |_request: StreamRequest, mut stream: MeteredStream<BatchChunkScheme>| async move {
        for unit in 0..UNITS {
            tokio::time::sleep(UNIT_DELAY).await;
            let bytes = format!("unit-{unit};");
            if let SendStatus::Ended(_) = stream.send_bytes(bytes.as_bytes(), 1).await.unwrap() {
                return;
            }
        }
        stream.end().await;
    };
    let route = paid_batch_stream(producer, PRICE, config, &fixture.pay).unwrap();
    let url = serve(Router::new().route("/song", route)).await;
    let mut payer = stream_payer(&fixture);
    // The stream takes about 2.4 s; the request timeout is 1 s.
    let client = StreamClient::new(StreamLimits::default(), DataEncoding::Base64)
        .unwrap()
        .with_request_timeout(Duration::from_secs(1));
    let mut sink = Vec::new();

    let summary = client.run(&url, &mut payer, &mut sink).await.unwrap();

    let expected: String = (0..UNITS).map(|unit| format!("unit-{unit};")).collect();
    assert_eq!(String::from_utf8(sink).unwrap(), expected);
    assert_eq!(summary.end.expect("stream-end").reason, EndReason::Complete);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_client_stops_at_its_chunk_cap_and_pays_nothing_more() {
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, None, None).unwrap();
    let url = serve(song_route(&fixture, 6, config)).await;
    let mut payer = stream_payer(&fixture);
    let limits = StreamLimits {
        max_chunks: Some(2),
        max_total: None,
    };
    let client = StreamClient::new(limits, DataEncoding::Base64).unwrap();
    let mut sink = Vec::new();
    let error = client.run(&url, &mut payer, &mut sink).await.unwrap_err();
    assert!(matches!(
        error,
        StreamError::Aborted {
            reason: crate::x402::client::stream::AbortReason::MaxChunks,
            ..
        }
    ));
    assert_eq!(
        payer.channel().unwrap().charged_cumulative_amount(),
        2 * PRICE_ATOMIC
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unpaid_request_is_offered_chunk_one() {
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, Some(9), Some(1)).unwrap();
    let url = serve(song_route(&fixture, 1, config)).await;
    let response = reqwest::get(&url).await.unwrap();
    assert_eq!(response.status(), 402);
    let challenge = decode_challenge(&response);
    let stream = &challenge["accepts"][0]["extra"]["stream"];
    assert_eq!(
        *stream,
        serde_json::json!({"chunk": 1, "unit": "second", "unitsPerChunk": 2, "maxChunks": 9, "refillAt": 1})
    );
    assert_eq!(challenge["resource"]["mimeType"], "text/event-stream");
    assert_eq!(
        PaymentFlow::from_extra(challenge["accepts"][0]["extra"].as_object().unwrap()).unwrap(),
        PaymentFlow::Authorization
    );
}

/// A paid open for chunk 1 whose voucher signature is garbage.
fn forged_open(fixture: &Fixture, open_offer: &StreamOffer) -> String {
    let batch = fixture.pay.x402_batch().unwrap();
    let mut accepted = batch.requirements(PRICE).unwrap();
    accepted.extra.stream = Some(open_offer.clone());
    let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[99u8; 32]);
    let channel = fixture.channel_id.parse().unwrap();
    let message = pc::voucher_message_bytes(&channel, PRICE_ATOMIC, VOUCHER_EXPIRES_AT).unwrap();
    let payment = BatchPaymentPayload {
        x402_version: crate::x402::X402_VERSION_V2,
        accepted,
        payload: BatchPayload::Voucher {
            channel_config: fixture.config.clone(),
            voucher: BatchVoucher {
                channel_id: fixture.channel_id.clone(),
                max_claimable_amount: PRICE_ATOMIC.to_string(),
                expires_at: VOUCHER_EXPIRES_AT,
                signature: bs58::encode(wrong_key.sign(&message).to_bytes()).into_string(),
            },
        },
    };
    base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&payment).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_legacy_client_without_the_opt_in_is_refused_before_verification() {
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, None, None).unwrap();
    let open_offer = config.open_offer().unwrap();
    let url = serve(song_route(&fixture, 1, config)).await;
    let payment = forged_open(&fixture, &open_offer);
    let http = reqwest::Client::new();

    let legacy = http
        .get(&url)
        .header(PAYMENT_SIGNATURE_HEADER, &payment)
        .send()
        .await
        .unwrap();
    assert_eq!(legacy.status(), 402);
    // Rejected for the opt-in, not the (invalid) signature: verify never ran.
    assert_eq!(decode_challenge(&legacy)["error"], STREAMING_NOT_SUPPORTED);

    // Positive control: with the opt-in the same payment reaches verify.
    let opted_in = http
        .get(&url)
        .header(PAYMENT_SIGNATURE_HEADER, &payment)
        .header(PAYMENT_STREAM_HEADER, PAYMENT_STREAM_VERSION)
        .send()
        .await
        .unwrap();
    assert_eq!(opted_in.status(), 402);
    let error = decode_challenge(&opted_in)["error"].clone();
    assert_ne!(error, STREAMING_NOT_SUPPORTED);
    assert!(error.as_str().is_some_and(|code| !code.is_empty()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refill_for_an_unknown_stream_is_gone_with_a_bare_status() {
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, None, None).unwrap();
    let url = serve(song_route(&fixture, 1, config)).await;
    let target = crate::x402::protocol::stream::RefillTarget::new(
        crate::x402::protocol::stream::StreamId::mint().unwrap(),
        2,
    )
    .unwrap();
    let payment = forged_open(&fixture, &StreamOffer::Refill(target));
    let response = reqwest::Client::new()
        .post(&url)
        .header(PAYMENT_SIGNATURE_HEADER, &payment)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 410);
    assert!(response.headers().get(PAYMENT_REQUIRED_HEADER).is_none());
    assert_eq!(
        response.headers()[header::CACHE_CONTROL.as_str()],
        "no-store"
    );
    assert!(response.bytes().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_open_response_is_an_unbuffered_event_stream() {
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, None, None).unwrap();
    let url = serve(song_route(&fixture, 1, config)).await;
    let mut payer = stream_payer(&fixture);
    let offer = {
        let response = reqwest::get(&url).await.unwrap();
        serde_json::from_value(decode_challenge(&response)).unwrap()
    };
    let (payment, _accepted) =
        crate::x402::client::stream::StreamPayer::pay_open(&mut payer, &offer)
            .await
            .unwrap();
    let response = reqwest::Client::new()
        .get(&url)
        .header(PAYMENT_SIGNATURE_HEADER, payment)
        .header(PAYMENT_STREAM_HEADER, PAYMENT_STREAM_VERSION)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let headers = response.headers();
    assert_eq!(headers[header::CONTENT_TYPE.as_str()], "text/event-stream");
    assert_eq!(
        headers[header::CACHE_CONTROL.as_str()],
        "no-store, no-transform"
    );
    assert_eq!(headers["x-accel-buffering"], "no");
    // Authorization flow: chunk 1 settles in-stream, never in the headers.
    assert!(headers.get(crate::x402::PAYMENT_RESPONSE_HEADER).is_none());
    let body = response.text().await.unwrap();
    let mut decoder = crate::core::sse::SseDecoder::new();
    let events = decoder.push_chunk(body.as_bytes()).unwrap();
    let kinds: Vec<_> = events
        .iter()
        .map(|event| StreamFrame::classify(event.event.as_deref(), &event.data).unwrap())
        .collect();
    assert!(matches!(kinds[0], StreamFrame::Application { .. }));
    assert!(matches!(kinds[1], StreamFrame::PaymentResponse(_)));
    assert!(matches!(kinds[2], StreamFrame::StreamEnd(_)));
    assert!(
        events.iter().all(|event| event.id.is_none()),
        "no id: on any frame"
    );
}
