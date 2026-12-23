//! The seam between metered streaming and one payment scheme.

use async_trait::async_trait;
use serde_json::Value;

use crate::x402::protocol::stream::{
    OfferedRequirements, PaymentFlow, PaymentRequiredFrame, StreamOffer,
};
use crate::x402::Error;

/// What a payment header claims, read without verifying anything.
#[derive(Debug, Clone)]
pub struct PaymentInspection {
    /// `PaymentPayload.accepted`, carrying `extra.stream`.
    pub accepted: OfferedRequirements,
    /// The payer the payload names, when the scheme exposes it before
    /// verification. Unauthenticated: only a filter for the spec's early
    /// payer check; the verified payer is checked again after `/verify`.
    pub claimed_payer: Option<String>,
}

/// A chunk payment that passed verification and is reserved for delivery.
#[derive(Debug)]
pub struct VerifiedChunk<G> {
    /// The scheme's reservation, consumed by settle or cancel.
    pub grant: G,
    /// The verified payer.
    pub payer: String,
}

/// Why a chunk payment was refused before any funds moved.
#[derive(Debug)]
pub enum ChunkRejection {
    /// The payer may send a fresh payment against a re-offer.
    Retryable(Error),
    /// No payment can fix this; the stream ends.
    Final(Error),
}

impl ChunkRejection {
    /// The underlying error.
    pub fn error(&self) -> &Error {
        match self {
            Self::Retryable(error) | Self::Final(error) => error,
        }
    }
}

/// How settling one closed chunk turned out.
#[derive(Debug)]
pub enum ChunkSettlement {
    /// Charged `charged` atomic units.
    Settled {
        /// The scheme's `SettlementResponse`.
        response: Value,
        /// Atomic units charged.
        charged: u64,
    },
    /// Definitely not charged.
    Failed {
        /// The scheme's `SettlementResponse` with `success: false`.
        response: Value,
    },
    /// Funds may have moved; the outcome is unknown.
    Unresolved {
        /// The scheme's `SettlementResponse` with `success: false`.
        response: Value,
    },
}

/// One payment scheme, seen as a seller of chunks.
///
/// Every method that consumes a grant takes it by value, so a reserved chunk
/// is settled or cancelled exactly once.
#[async_trait]
pub trait ChunkScheme: Send + Sync + 'static {
    /// A verified, reserved chunk payment.
    type Grant: Send + Sync + 'static;

    /// The payment flow every chunk replays.
    fn payment_flow(&self) -> PaymentFlow;

    /// Decode a payment header without verifying it.
    fn inspect(&self, header: &str) -> Result<PaymentInspection, Error>;

    /// The `PaymentRequired` offering `stream`'s chunk. `failure` carries a
    /// rejected payment header and its error, for a corrective re-offer.
    async fn offer(
        &self,
        stream: &StreamOffer,
        resource: Option<&str>,
        failure: Option<(&str, &Error)>,
    ) -> Result<PaymentRequiredFrame, Error>;

    /// Verify a chunk payment and reserve it.
    async fn verify(&self, header: &str) -> Result<VerifiedChunk<Self::Grant>, ChunkRejection>;

    /// Do the slow part of settling the stream's first chunk before anything
    /// is delivered, so it cannot stall delivery later (a deposit to confirm
    /// on chain). Charges nothing.
    ///
    /// `Err` carries the scheme's `SettlementResponse` with `success: false`;
    /// funds may have moved, so the grant is neither settled nor cancelled.
    async fn prepare(&self, _grant: &mut Self::Grant) -> Result<(), Value> {
        Ok(())
    }

    /// Settle a closed chunk in full. Partial settlement of a short final
    /// chunk (streaming.md, "Partial final chunk") needs a scheme that can
    /// bill less than it verified; none here can, so every chunk bills its
    /// full price.
    async fn settle(&self, grant: Self::Grant) -> ChunkSettlement;

    /// Release a reserved chunk that delivered nothing, at zero charge.
    async fn cancel(&self, grant: Self::Grant);
}
