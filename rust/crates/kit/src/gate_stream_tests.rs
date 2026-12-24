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
    BatchStreamPayer, DataEncoding, StreamClient, StreamError, StreamLimits, StreamPayer,
    StreamSummary,
};
use crate::x402::protocol::stream::{
    EndReason, PaymentFlow, PaymentResponseFrame, ReplayGrant, ReplayWindow, StreamFrame,
};
use crate::x402::server::stream::replay_tests::{ledger_at, TestClock};
use crate::x402::server::stream::SendStatus;
use crate::x402::siwx::{create_siwx_header, SiwxExtension, SupportedChain};

const PRICE: &str = "0.001";
const PRICE_ATOMIC: u64 = 1_000;
const DEPOSIT: u64 = 5_000;
const PAYER_SEED: [u8; 32] = [22u8; 32];

struct Fixture {
    pay: PayKit,
    channel_id: String,
    config: BatchChannelConfig,
    /// Dates the route's challenges, proofs and replay windows.
    clock: TestClock,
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
        clock: TestClock::new(),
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
        for unit in stream.first_unit()..units {
            let bytes = format!("unit-{unit};");
            if let SendStatus::Ended(_) = stream.send_bytes(bytes.as_bytes(), 1).await.unwrap() {
                return;
            }
        }
        stream.end().await;
    };
    let replay = config
        .replay()
        .map(|window| ledger_at(&fixture.clock, window.seconds()));
    let route = stream_route(producer, PRICE, config, &fixture.pay, replay).unwrap();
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

/// Pays like the payer it wraps, and keeps the last replay a receipt granted.
struct Recorder {
    inner: BatchStreamPayer,
    grant: Option<ReplayGrant>,
}

#[async_trait::async_trait]
impl StreamPayer for Recorder {
    async fn pay_open(
        &mut self,
        offer: &PaymentRequiredFrame,
    ) -> Result<(String, crate::x402::protocol::stream::OfferedRequirements), Error> {
        self.inner.pay_open(offer).await
    }

    async fn pay_refill(
        &mut self,
        chunk: u64,
        offer: &PaymentRequiredFrame,
    ) -> Result<String, Error> {
        self.inner.pay_refill(chunk, offer).await
    }

    fn apply_receipt(&mut self, receipt: &PaymentResponseFrame) -> Result<(), Error> {
        self.grant = receipt.replay.clone();
        self.inner.apply_receipt(receipt)
    }

    fn abandon(&mut self, chunk: u64) {
        self.inner.abandon(chunk);
    }
}

fn limits(max_chunks: Option<u64>) -> StreamLimits {
    StreamLimits {
        max_chunks,
        max_total: None,
    }
}

fn units(range: std::ops::Range<u64>) -> String {
    range.map(|unit| format!("unit-{unit};")).collect()
}

fn replayable(max_chunks: Option<u64>) -> StreamConfig {
    StreamConfig::new(Some("second".into()), 2, max_chunks, Some(1))
        .unwrap()
        .with_replay(ReplayWindow::new(300).unwrap())
}

/// Buy two chunks of the song at `url`, then leave.
async fn buy_two_chunks(url: &str, fixture: &Fixture) -> Recorder {
    let mut payer = Recorder {
        inner: stream_payer(fixture),
        grant: None,
    };
    let client = StreamClient::new(limits(Some(2)), DataEncoding::Base64).unwrap();
    let left = client.run(url, &mut payer, &mut Vec::new()).await;
    assert!(matches!(left, Err(StreamError::Aborted { .. })));
    assert_eq!(payer.grant.as_ref().unwrap().units, 4);
    payer
}

/// Resume at `from`, once the server noticed the first connection is gone.
async fn resume(
    url: &str,
    grant: &ReplayGrant,
    from: u64,
    max_chunks: Option<u64>,
    payer: &mut BatchStreamPayer,
) -> (Result<StreamSummary, StreamError>, String) {
    const ATTEMPTS_MAX: u32 = 50;
    let target = ResumeTarget {
        id: grant.id.clone(),
        from,
    };
    let client = StreamClient::new(limits(max_chunks), DataEncoding::Base64).unwrap();
    let wallet = payer_signer();
    for _ in 0..ATTEMPTS_MAX {
        let offer =
            serde_json::from_value(decode_challenge(&reqwest::get(url).await.unwrap())).unwrap();
        let mut sink = Vec::new();
        let result = client
            .resume(url, &offer, &target, wallet.as_ref(), payer, &mut sink)
            .await;
        match result {
            Err(StreamError::ReplayBusy) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            result => return (result, String::from_utf8(sink).unwrap()),
        }
    }
    panic!("the first connection never closed");
}

async fn charged(fixture: &Fixture) -> u64 {
    let batch = fixture.pay.x402_batch().unwrap();
    let state = batch.store().get_channel(&fixture.channel_id).await;
    state.unwrap().unwrap().cumulative
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paid_stream_resumes_free_then_sells_the_rest() {
    let fixture = fixture().await;
    let url = serve(song_route(&fixture, 8, replayable(Some(4)))).await;
    let mut first = buy_two_chunks(&url, &fixture).await;
    let grant = first.grant.clone().unwrap();
    assert_eq!(charged(&fixture).await, 2 * PRICE_ATOMIC);

    let (result, heard) = resume(&url, &grant, 0, None, &mut first.inner).await;
    let summary = result.unwrap();

    assert_eq!(heard, units(0..8), "the whole song, from the start");
    assert_eq!(summary.resumed.unwrap().chunk, 2);
    let end = summary.end.unwrap();
    assert_eq!(end.reason, EndReason::Complete);
    assert_eq!((end.chunks_purchased, end.units_delivered), (2, 8));
    assert_eq!(end.total_charged, (2 * PRICE_ATOMIC).to_string());
    assert_eq!(charged(&fixture).await, 4 * PRICE_ATOMIC);

    // All of it is paid now: hearing the end again costs nothing.
    let (result, heard) = resume(&url, &grant, 6, Some(1), &mut first.inner).await;
    assert_eq!(heard, units(6..8));
    assert_eq!(result.unwrap().payments_sent, 0);
    assert_eq!(charged(&fixture).await, 4 * PRICE_ATOMIC);
}

/// A client that kept an old watermark (it quit before the last receipt) is
/// corrected by the server's re-offer and pays the right voucher.
#[tokio::test(flavor = "multi_thread")]
async fn a_resumed_payer_with_a_stale_watermark_is_corrected() {
    let fixture = fixture().await;
    let url = serve(song_route(&fixture, 6, replayable(Some(3)))).await;
    let grant = buy_two_chunks(&url, &fixture).await.grant.unwrap();
    let mut stale = stream_payer(&fixture);

    let (result, heard) = resume(&url, &grant, 4, None, &mut stale).await;

    assert_eq!(result.unwrap().end.unwrap().chunks_purchased, 1);
    assert_eq!(heard, units(4..6));
    assert_eq!(charged(&fixture).await, 3 * PRICE_ATOMIC);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_paying_wallet_can_resume() {
    let fixture = fixture().await;
    let url = serve(song_route(&fixture, 6, replayable(None))).await;
    let mut payer = buy_two_chunks(&url, &fixture).await;
    let grant = payer.grant.clone().unwrap();
    let offer: PaymentRequiredFrame =
        serde_json::from_value(decode_challenge(&reqwest::get(&url).await.unwrap())).unwrap();
    let target = ResumeTarget {
        id: grant.id.clone(),
        from: 0,
    };
    let client = StreamClient::new(StreamLimits::default(), DataEncoding::Base64).unwrap();
    let mut heard = Vec::new();
    let thief = test_signer();
    let stolen = client
        .resume(
            &url,
            &offer,
            &target,
            thief.as_ref(),
            &mut payer.inner,
            &mut heard,
        )
        .await;
    let Err(StreamError::Open(reason)) = stolen else {
        panic!("another wallet resumed the stream");
    };
    assert!(reason.contains(REPLAY_UNAUTHORIZED), "{reason}");
    assert!(heard.is_empty());

    // No proof at all is refused the same way, and says how to prove it.
    let bare = reqwest::Client::new()
        .get(&url)
        .header(PAYMENT_STREAM_HEADER, PAYMENT_STREAM_VERSION)
        .header(PAYMENT_STREAM_RESUME_HEADER, target.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(bare.status(), 402);
    let challenge = decode_challenge(&bare);
    assert_eq!(challenge["error"], REPLAY_UNAUTHORIZED);
    assert!(challenge["extensions"]["sign-in-with-x"]["info"]["nonce"].is_string());

    // Past what was paid, there is nothing to replay.
    let (beyond, _) = resume(&url, &grant, 5, None, &mut payer.inner).await;
    assert!(matches!(beyond, Err(StreamError::Open(reason)) if reason.contains("416")));
    // An unknown stream is gone.
    let unknown = ReplayGrant {
        id: crate::x402::protocol::stream::StreamId::mint().unwrap(),
        ..grant
    };
    let (gone, _) = resume(&url, &unknown, 0, None, &mut payer.inner).await;
    assert!(matches!(gone, Err(StreamError::ReplayGone)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_without_replay_offers_and_grants_none() {
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, Some(1), None).unwrap();
    let url = serve(song_route(&fixture, 2, config)).await;
    let challenge = decode_challenge(&reqwest::get(&url).await.unwrap());
    assert!(challenge.get("extensions").is_none());
    assert!(challenge["accepts"][0]["extra"]["stream"]
        .get("replay")
        .is_none());
    let mut payer = Recorder {
        inner: stream_payer(&fixture),
        grant: None,
    };
    let client = StreamClient::new(StreamLimits::default(), DataEncoding::Base64).unwrap();
    client.run(&url, &mut payer, &mut Vec::new()).await.unwrap();
    assert!(payer.grant.is_none());
}

/// Asks to resume by hand, for what pay-kit's own client never sends.
struct Resume<'a> {
    url: &'a str,
    target: String,
    proof: Option<String>,
    opts_in: bool,
}

impl<'a> Resume<'a> {
    /// The request of a client that does everything right.
    async fn of(url: &'a str, grant: &ReplayGrant, from: u64) -> Self {
        let target = ResumeTarget {
            id: grant.id.clone(),
            from,
        };
        Self {
            url,
            target: target.to_string(),
            proof: Some(proof_for(url).await),
            opts_in: true,
        }
    }

    /// Send it, waiting out a first connection that is still closing.
    async fn send(&self) -> reqwest::Response {
        const ATTEMPTS_MAX: u32 = 50;
        for _ in 0..ATTEMPTS_MAX {
            let mut request = reqwest::Client::new()
                .get(self.url)
                .header(PAYMENT_STREAM_RESUME_HEADER, &self.target);
            if let Some(proof) = &self.proof {
                request = request.header(SIGN_IN_WITH_X_HEADER, proof);
            }
            if self.opts_in {
                request = request.header(PAYMENT_STREAM_HEADER, PAYMENT_STREAM_VERSION);
            }
            let response = request.send().await.unwrap();
            if response.status() != StatusCode::CONFLICT {
                return response;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the stream never became free");
    }
}

/// The payer's signature over the challenge `url` sends now.
async fn proof_for(url: &str) -> String {
    let challenge = decode_challenge(&reqwest::get(url).await.unwrap());
    let extension = SiwxExtension::from_extensions_value(&challenge["extensions"])
        .unwrap()
        .expect("a sign-in challenge");
    let network = challenge["accepts"][0]["network"].as_str().unwrap();
    let chain = SupportedChain::solana(network);
    create_siwx_header(&extension, &chain, payer_signer().as_ref())
        .await
        .unwrap()
}

/// A resume refused for want of a good proof says so, and how to give one.
fn assert_unauthorized(response: &reqwest::Response) {
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    let challenge = decode_challenge(response);
    assert_eq!(challenge["error"], REPLAY_UNAUTHORIZED);
    assert!(challenge["extensions"]["sign-in-with-x"]["info"]["nonce"].is_string());
}

/// A song with two chunks sold, and what the last receipt granted.
async fn two_chunks_sold() -> (Fixture, String, ReplayGrant) {
    let fixture = fixture().await;
    let url = serve(song_route(&fixture, 6, replayable(None))).await;
    let grant = buy_two_chunks(&url, &fixture).await.grant.unwrap();
    (fixture, url, grant)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resume_is_an_unbuffered_event_stream_that_first_says_where_it_starts() {
    let (_fixture, url, grant) = two_chunks_sold().await;
    let mut response = Resume::of(&url, &grant, 1).await.send().await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    assert_eq!(
        response.headers()["cache-control"],
        "no-store, no-transform"
    );
    let first = response.chunk().await.unwrap().unwrap();
    let first = String::from_utf8_lossy(&first).into_owned();
    assert!(first.starts_with("event: x402-stream-resume"), "{first}");
    assert!(first.contains(r#""from":1"#), "{first}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_works_once_over_http() {
    let (_fixture, url, grant) = two_chunks_sold().await;
    let resume = Resume::of(&url, &grant, 0).await;
    drop(resume.send().await.error_for_status().unwrap());
    // Past the 409s of the connection that just closed, its proof is spent.
    assert_unauthorized(&resume.send().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_signed_too_long_ago_is_refused() {
    let (fixture, url, grant) = two_chunks_sold().await;
    let resume = Resume::of(&url, &grant, 0).await;
    let issued_at = fixture.clock.now();
    fixture.clock.advance(300);
    assert_unauthorized(&resume.send().await);
    fixture.clock.set(issued_at + 299);
    assert_eq!(resume.send().await.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_is_gone_after_its_window() {
    let (fixture, url, grant) = two_chunks_sold().await;
    fixture.clock.advance(299);
    let in_time = Resume::of(&url, &grant, 0).await.send().await;
    assert_eq!(in_time.status(), StatusCode::OK);
    drop(in_time);
    fixture.clock.advance(10 * 300);
    let late = Resume::of(&url, &grant, 0).await.send().await;
    assert_eq!(late.status(), StatusCode::GONE);
    assert_eq!(late.headers()["cache-control"], "no-store");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_position_is_a_bad_request() {
    let (_fixture, url, grant) = two_chunks_sold().await;
    for target in ["", "song", &format!("{};from=-1", grant.id)] {
        let mut resume = Resume::of(&url, &grant, 0).await;
        resume.target = target.to_string();
        let refused = resume.send().await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{target:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resume_needs_a_proof_and_the_stream_opt_in() {
    let (_fixture, url, grant) = two_chunks_sold().await;
    let mut silent = Resume::of(&url, &grant, 0).await;
    silent.opts_in = false;
    assert_unauthorized(&silent.send().await);
    let mut forged = Resume::of(&url, &grant, 0).await;
    forged.proof = Some("e30=".into());
    assert_unauthorized(&forged.send().await);
    // None of it used up the stream.
    let right = Resume::of(&url, &grant, 0).await.send().await;
    assert_eq!(right.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_without_replay_takes_a_resume_for_an_unpaid_request() {
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, None, None).unwrap();
    let url = serve(song_route(&fixture, 2, config)).await;
    let response = reqwest::Client::new()
        .get(&url)
        .header(PAYMENT_STREAM_RESUME_HEADER, "anything")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    assert!(decode_challenge(&response).get("error").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_must_accept_the_offer_as_it_was_made() {
    let fixture = fixture().await;
    let config = StreamConfig::new(Some("second".into()), 2, None, None).unwrap();
    let url = serve(song_route(&fixture, 1, config)).await;
    let cheaper = StreamConfig::new(Some("second".into()), 200, None, None).unwrap();
    for payment in [
        forged_open(&fixture, &cheaper.open_offer().unwrap()),
        "garbage".to_string(),
    ] {
        let response = reqwest::Client::new()
            .get(&url)
            .header(PAYMENT_SIGNATURE_HEADER, payment)
            .header(PAYMENT_STREAM_HEADER, PAYMENT_STREAM_VERSION)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
        let error = decode_challenge(&response)["error"].clone();
        assert!(error.as_str().is_some_and(|code| !code.is_empty()));
    }
    assert_eq!(charged(&fixture).await, 0);
}
