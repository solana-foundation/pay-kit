//! Tests of the `batch-settlement` payer, without a chain.

use base64::Engine as _;
use serde_json::{json, Value};

use super::*;
use crate::x402::protocol::schemes::exact::{mints, programs};

#[test]
fn only_known_stablecoins_skip_the_mint_read() {
    for (mint, program) in [
        (mints::USDC_MAINNET, programs::TOKEN_PROGRAM),
        (mints::USDC_DEVNET, programs::TOKEN_PROGRAM),
        (mints::PYUSD_MAINNET, programs::TOKEN_2022_PROGRAM),
    ] {
        let known = known_token_program(mint).unwrap().map(|p| p.to_string());
        assert_eq!(known.as_deref(), Some(program), "{mint}");
    }
    let unknown = Pubkey::new_unique().to_string();
    assert_eq!(known_token_program(&unknown).unwrap(), None);
}

const NETWORK: &str = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
const PRICE: u64 = 1_000;
const DEPOSIT: u64 = 3_000;
const SELLER: &str = "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY";
/// Nothing listens here: a test that reads the chain fails.
const NO_RPC: &str = "http://127.0.0.1:1";

fn signer() -> Arc<dyn TransactionSigner> {
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    Arc::new(solana_keychain::MemorySigner::from_bytes(&key.to_keypair_bytes()).unwrap())
}

fn offer(stream: Value) -> PaymentRequiredFrame {
    serde_json::from_value(json!({"x402Version": 2, "accepts": [{
        "scheme": "batch-settlement", "network": NETWORK, "amount": PRICE.to_string(),
        "asset": mints::USDC_DEVNET, "payTo": SELLER, "maxTimeoutSeconds": 300,
        "extra": {
            "feePayer": SELLER, "receiverAuthorizer": SELLER, "withdrawDelay": 3600,
            "tokenProgram": programs::TOKEN_PROGRAM, "stream": stream,
            "recentBlockhash": bs58::encode([5u8; 32]).into_string(), "recentSlot": 341_000_000,
        },
    }]}))
    .unwrap()
}

fn open_offer() -> PaymentRequiredFrame {
    offer(json!({"chunk": 1, "unitsPerChunk": 2}))
}

fn refill_offer(chunk: u64) -> PaymentRequiredFrame {
    offer(json!({"id": "ms_9f3c7e2a81b44d0e9c6f1a2b3c4d5e6f", "chunk": chunk}))
}

fn rpc() -> Arc<RpcClient> {
    Arc::new(RpcClient::new(NO_RPC.to_string()))
}

/// A payer with a channel that has `charged` of [`DEPOSIT`] spent.
fn payer(charged: u64) -> BatchStreamPayer {
    let payer = signer().pubkey().to_string();
    let config = serde_json::from_value(json!({
        "payer": payer, "payerAuthorizer": payer, "receiver": SELLER,
        "receiverAuthorizer": SELLER, "token": mints::USDC_DEVNET, "withdrawDelay": 3600,
        "salt": "42", "openSlot": 341_000_000,
    }))
    .unwrap();
    let id = Pubkey::new_from_array([3u8; 32]);
    let channel = BatchChannel::new(id, config, charged, DEPOSIT);
    BatchStreamPayer::resume(signer(), rpc(), channel, DEPOSIT)
}

fn payload(header: &str) -> Value {
    let json = base64::engine::general_purpose::STANDARD
        .decode(header)
        .unwrap();
    serde_json::from_slice::<Value>(&json).unwrap()["payload"].clone()
}

fn authorized(header: &str) -> u64 {
    let payload = payload(header);
    let amount = payload["voucher"]["maxClaimableAmount"].as_str().unwrap();
    amount.parse().unwrap()
}

/// The seller's receipt for `chunk`, with `charged` spent in all.
fn receipt(payer: &BatchStreamPayer, chunk: u64, charged: u64) -> PaymentResponseFrame {
    let channel = payer.channel().unwrap().channel_id().to_string();
    serde_json::from_value(json!({
        "chunk": chunk, "unitsCharged": 2,
        "settlementResponse": {
            "success": true, "transaction": "", "network": NETWORK,
            "extra": {
                "commitmentId": "c", "chargedAmount": PRICE.to_string(),
                "channelState": {
                    "channelId": channel, "balance": DEPOSIT.to_string(), "totalClaimed": "0",
                    "withdrawRequestedAt": 0, "chargedCumulativeAmount": charged.to_string(),
                },
            },
        },
    }))
    .unwrap()
}

#[tokio::test]
async fn each_voucher_adds_one_chunk_to_what_was_confirmed() {
    let mut payer = payer(0);
    let (header, accepted) = payer.pay_open(&open_offer()).await.unwrap();
    assert_eq!(authorized(&header), PRICE);
    assert_eq!(accepted.amount, PRICE.to_string());
    payer.apply_receipt(&receipt(&payer, 1, PRICE)).unwrap();
    let header = payer.pay_refill(2, &refill_offer(2)).await.unwrap();
    assert_eq!(authorized(&header), 2 * PRICE);
    let channel = payer.channel().unwrap();
    assert_eq!(
        channel.charged_cumulative_amount(),
        PRICE,
        "not before its receipt"
    );
}

#[tokio::test]
async fn a_rejected_payment_is_signed_again_at_the_same_amount() {
    let mut payer = payer(PRICE);
    let first = payer.pay_refill(2, &refill_offer(2)).await.unwrap();
    payer.abandon(2);
    let again = payer.pay_refill(2, &refill_offer(2)).await.unwrap();
    assert_eq!(
        (authorized(&first), authorized(&again)),
        (2 * PRICE, 2 * PRICE)
    );
    payer.apply_receipt(&receipt(&payer, 2, 2 * PRICE)).unwrap();
}

#[tokio::test]
async fn a_first_chunk_opens_a_channel_from_the_offers_own_hints() {
    let mut payer = BatchStreamPayer::new(signer(), rpc(), DEPOSIT);
    assert!(payer.channel().is_none());
    let (header, _) = payer.pay_open(&open_offer()).await.unwrap();
    let payload = payload(&header);
    assert_eq!(payload["type"], "deposit", "{payload}");
    assert_eq!(authorized(&header), PRICE);
    let channel = payer.channel().expect("the channel it opened");
    assert_eq!(channel.config().open_slot, 341_000_000);
    assert_eq!(channel.config().payer, signer().pubkey().to_string());
}

#[tokio::test]
async fn a_receipt_must_confirm_what_was_signed() {
    let mut payer = payer(0);
    payer.pay_open(&open_offer()).await.unwrap();
    let unpaid = payer.apply_receipt(&receipt(&payer, 2, PRICE));
    assert!(unpaid.is_err(), "a chunk never paid");
    let more = payer.apply_receipt(&receipt(&payer, 1, 2 * PRICE));
    assert!(more.is_err(), "more than was signed");
    assert_eq!(payer.channel().unwrap().charged_cumulative_amount(), 0);
    let again = payer.apply_receipt(&receipt(&payer, 1, PRICE));
    assert!(again.is_err(), "each payment has one receipt");
}

#[tokio::test]
async fn payments_without_receipts_are_bounded() {
    let mut payer = payer(0);
    for chunk in 2..2 + UNRECEIPTED_MAX as u64 {
        payer.pay_refill(chunk, &refill_offer(chunk)).await.unwrap();
    }
    let chunk = 2 + UNRECEIPTED_MAX as u64;
    assert!(payer.pay_refill(chunk, &refill_offer(chunk)).await.is_err());
    payer.abandon(2);
    assert!(payer.pay_refill(chunk, &refill_offer(chunk)).await.is_ok());
}

#[tokio::test]
async fn the_deposit_is_spent_to_the_last_unit_and_no_further() {
    let mut last = payer(DEPOSIT - PRICE);
    let header = last.pay_refill(2, &refill_offer(2)).await.unwrap();
    assert_eq!(authorized(&header), DEPOSIT);
    // One more chunk takes a top-up, which takes a blockhash.
    let mut spent = payer(DEPOSIT);
    let refused = spent.pay_refill(2, &refill_offer(2)).await;
    assert!(matches!(refused, Err(Error::Rpc(_))), "{refused:?}");
}

#[tokio::test]
async fn a_sellers_correction_is_adopted_only_with_the_payers_signature() {
    let mut stale = payer(0);
    let channel_id = *stale.channel().unwrap().channel_id();
    let voucher = crate::x402::client::batch_settlement::sign_voucher(
        signer().as_ref(),
        &channel_id,
        2 * PRICE,
    )
    .await
    .unwrap();
    let corrective = |claimed: u64| {
        let mut frame = refill_offer(3);
        let extra = &mut frame.accepts[0].extra;
        let state = json!({
            "channelId": channel_id.to_string(), "balance": DEPOSIT.to_string(),
            "totalClaimed": "0", "withdrawRequestedAt": 0,
            "chargedCumulativeAmount": claimed.to_string(),
        });
        extra.insert("channelState".into(), state);
        let proof = json!({
            "signedMaxClaimable": voucher.max_claimable_amount,
            "expiresAt": voucher.expires_at, "signature": voucher.signature,
        });
        extra.insert("voucherState".into(), proof);
        frame
    };
    let inflated = stale.pay_refill(3, &corrective(3 * PRICE)).await;
    assert!(inflated.is_err(), "never signed for that much");
    assert_eq!(stale.channel().unwrap().charged_cumulative_amount(), 0);
    let header = stale.pay_refill(3, &corrective(2 * PRICE)).await.unwrap();
    assert_eq!(authorized(&header), 3 * PRICE);

    let mut unopened = BatchStreamPayer::new(signer(), rpc(), DEPOSIT);
    let early = unopened.pay_refill(3, &corrective(2 * PRICE)).await;
    assert!(early.is_err(), "nothing to correct before a channel");
}

#[tokio::test]
async fn offers_this_payer_cannot_pay_are_refused() {
    let mut other_scheme = open_offer();
    other_scheme.accepts[0].scheme = "exact".into();
    let mut server_signed = open_offer();
    let extra = &mut server_signed.accepts[0].extra;
    extra.insert("voucherSigner".into(), json!("server"));
    let mut client_signed = open_offer();
    let extra = &mut client_signed.accepts[0].extra;
    extra.insert("voucherSigner".into(), json!("client"));
    assert!(payer(0).pay_open(&other_scheme).await.is_err());
    assert!(payer(0).pay_open(&server_signed).await.is_err());
    assert!(payer(0).pay_open(&client_signed).await.is_ok());
}
