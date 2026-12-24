//! `batch-settlement` chunk payments: each chunk is one client-signed
//! cumulative voucher on a long-lived channel.
//!
//! A refill verifies and reserves the voucher (no chain call), the chunk is
//! committed when it closes, and an unused prefetched chunk is released at
//! zero charge. Every chunk is billed in full: a client-signed voucher
//! authorizes exactly one step of the route's price.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use serde_json::{json, Value};

use super::scheme::{
    ChunkRejection, ChunkScheme, ChunkSettlement, PaymentInspection, VerifiedChunk,
};
use crate::x402::batch_settlement::{BatchPayload, BatchRequirements};
use crate::x402::protocol::stream::{
    OfferedRequirements, PaymentFlow, PaymentRequiredFrame, StreamOffer,
};
use crate::x402::server::{BatchAccess, BatchOutcome, X402BatchSettlement};
use crate::x402::{Error, X402_VERSION_V2};

/// Commit attempts per closed chunk. A commit is idempotent, so a store that
/// blinks costs latency rather than the charge (the same bound the
/// request/response gate uses).
const COMMIT_ATTEMPTS: u32 = 3;

/// Pause between commit attempts, multiplied by the attempt number.
const COMMIT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Media type of the stream resource: SSE carrying encoded binary (http.md,
/// "Discovery and mimeType").
const STREAM_MIME_TYPE: &str = "text/event-stream";

/// A route's `batch-settlement` offer, sold one chunk per voucher.
pub struct BatchChunkScheme {
    batch: Arc<X402BatchSettlement>,
    /// Price of one chunk, as the decimal the route was configured with.
    price: String,
    network: String,
}

impl BatchChunkScheme {
    /// Sell chunks of `price` (a decimal amount, e.g. `"0.001"`).
    pub fn new(batch: Arc<X402BatchSettlement>, price: impl Into<String>) -> Result<Self, Error> {
        let price = price.into();
        // Pure: validates the price and the configured asset up front.
        let network = batch.requirements(&price)?.network;
        Ok(Self {
            batch,
            price,
            network,
        })
    }

    /// The handler this scheme settles through, for redemption workers.
    pub fn batch(&self) -> &Arc<X402BatchSettlement> {
        &self.batch
    }

    /// The CAIP-2 network chunks are paid on.
    pub fn network(&self) -> &str {
        &self.network
    }

    fn base_frame(&self, resource: Option<&str>) -> Result<PaymentRequiredFrame, Error> {
        let requirements = self.batch.requirements(&self.price)?;
        Ok(PaymentRequiredFrame {
            x402_version: X402_VERSION_V2,
            resource: resource.map(|url| json!({ "url": url })),
            accepts: vec![offered(&requirements)?],
            error: None,
            extensions: None,
        })
    }

    async fn failure_frame(
        &self,
        header: &str,
        error: &Error,
        resource: Option<&str>,
    ) -> Result<PaymentRequiredFrame, Error> {
        let (_name, encoded) = self
            .batch
            .challenge_for_failure(header, &self.price, error, resource)
            .await?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| Error::Other(format!("challenge encoding: {e}")))?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Other(format!("challenge shape: {e}")))
    }

    fn failure_response(&self, error: &Error) -> Value {
        json!({
            "success": false,
            "errorReason": crate::x402::batch_settlement::classify(&error.to_string()),
            "transaction": "",
            "network": self.network,
        })
    }
}

#[async_trait]
impl ChunkScheme for BatchChunkScheme {
    type Grant = BatchOutcome;

    fn payment_flow(&self) -> PaymentFlow {
        PaymentFlow::Authorization
    }

    fn inspect(&self, header: &str) -> Result<PaymentInspection, Error> {
        let envelope = self.batch.parse_payment(header)?;
        Ok(PaymentInspection {
            accepted: offered(&envelope.accepted)?,
            claimed_payer: Some(envelope.payload.channel_config().payer.clone()),
        })
    }

    async fn offer(
        &self,
        stream: &StreamOffer,
        resource: Option<&str>,
        failure: Option<(&str, &Error)>,
    ) -> Result<PaymentRequiredFrame, Error> {
        let mut frame = match (stream, failure) {
            (_, Some((header, error))) => self.failure_frame(header, error, resource).await?,
            // The open offer carries a blockhash and slot hint for the
            // channel `open`; it costs one RPC per unpaid request, like the
            // request/response gate's challenge.
            (StreamOffer::Open(_), None) => {
                let envelope = self.batch.challenge(&self.price, resource)?;
                serde_json::from_value(
                    serde_json::to_value(envelope)
                        .map_err(|e| Error::Other(format!("challenge shape: {e}")))?,
                )
                .map_err(|e| Error::Other(format!("challenge shape: {e}")))?
            }
            // Refill offers stay off the chain: a client that needs a top-up
            // fetches its own blockhash, as the scheme allows.
            (StreamOffer::Refill(_), None) => self.base_frame(resource)?,
        };
        for requirements in &mut frame.accepts {
            stream.write_to_extra(&mut requirements.extra)?;
        }
        if let Some(Value::Object(resource)) = frame.resource.as_mut() {
            resource.insert("mimeType".into(), STREAM_MIME_TYPE.into());
        }
        assert!(frame
            .accepts
            .iter()
            .all(|r| StreamOffer::from_extra(&r.extra)
                .is_ok_and(|offer| offer.as_ref() == Some(stream))));
        Ok(frame)
    }

    async fn verify(&self, header: &str) -> Result<VerifiedChunk<BatchOutcome>, ChunkRejection> {
        match self
            .batch
            .verify_and_reserve_payment(header, &self.price)
            .await
        {
            Ok(BatchAccess::Serve(outcome)) => Ok(VerifiedChunk {
                payer: outcome.payer.clone(),
                grant: outcome,
            }),
            // A replayed, resumed or in-flight voucher, or a refund, buys no
            // new chunk: the client has to sign a fresh voucher, which the
            // stream's single-shot refills do not allow.
            Ok(_) => Err(ChunkRejection::Final(Error::Other(
                "voucher does not authorize a new chunk".into(),
            ))),
            Err(error) => Err(ChunkRejection::Retryable(error)),
        }
    }

    async fn prepare(&self, grant: &mut BatchOutcome) -> Result<(), Value> {
        let mut last_error = None;
        for attempt in 1..=COMMIT_ATTEMPTS {
            match self.batch.confirm_deposit(grant).await {
                Ok(()) => return Ok(()),
                Err(error) => {
                    tracing::warn!(channel = %grant.channel_id, attempt, error = %error, "stream deposit not confirmed");
                    last_error = Some(error);
                    tokio::time::sleep(COMMIT_RETRY_DELAY * attempt).await;
                }
            }
        }
        let error = last_error.expect("COMMIT_ATTEMPTS is at least one");
        Err(self.failure_response(&error))
    }

    async fn settle(&self, grant: BatchOutcome) -> ChunkSettlement {
        if let Err(error) = self.batch.mark_handler_succeeded(&grant).await {
            // The marker only makes the delivery durable across a crash; the
            // commit needs the reservation, so it goes ahead (as in the gate).
            tracing::error!(channel = %grant.channel_id, error = %error, "could not mark chunk delivered");
        }
        let mut last_error = None;
        for attempt in 1..=COMMIT_ATTEMPTS {
            match self.batch.finish_commit(&grant).await {
                Ok(response) => {
                    return match serde_json::to_value(&response) {
                        Ok(response) => ChunkSettlement::Settled {
                            response,
                            charged: grant.charged_amount,
                        },
                        Err(e) => ChunkSettlement::Unresolved {
                            response: self.failure_response(&Error::Other(e.to_string())),
                        },
                    };
                }
                Err(error) => {
                    tracing::warn!(channel = %grant.channel_id, attempt, error = %error, "chunk commit failed");
                    last_error = Some(error);
                    tokio::time::sleep(COMMIT_RETRY_DELAY * attempt).await;
                }
            }
        }
        let error = last_error.expect("COMMIT_ATTEMPTS is at least one");
        let response = self.failure_response(&error);
        // A chunk that carried a deposit may have broadcast its transaction:
        // its outcome is unknown. A voucher-only commit is a store write that
        // did not happen.
        match grant.payload() {
            BatchPayload::Deposit { .. } => ChunkSettlement::Unresolved { response },
            _ => ChunkSettlement::Failed { response },
        }
    }

    async fn cancel(&self, grant: BatchOutcome) {
        let channel = grant.channel_id.clone();
        if let Err(error) = self.batch.release_authorization(grant).await {
            tracing::error!(channel = %channel, error = %error, "could not release an unused chunk");
        }
    }
}

/// The scheme-agnostic view of a typed batch requirement.
fn offered(requirements: &BatchRequirements) -> Result<OfferedRequirements, Error> {
    let value = serde_json::to_value(requirements)
        .map_err(|e| Error::Other(format!("requirements shape: {e}")))?;
    serde_json::from_value(value).map_err(|e| Error::Other(format!("requirements shape: {e}")))
}
