//! Processing one refill request (streaming.md, "Refill Validation and
//! Outcomes"). The application handler is never invoked.

use std::sync::Arc;

use super::registry::{ClaimResult, Resolution, StreamRegistry};
use super::scheme::{ChunkRejection, ChunkScheme, VerifiedChunk};
use crate::x402::protocol::stream::{
    PaymentFlow, RefillOutcome, RefillTarget, StreamOffer, MAX_REFILL_ATTEMPTS_PER_CHUNK,
};
use crate::x402::Error;

/// A refill as the transport received it.
pub struct RefillRequest<S: ChunkScheme> {
    /// The open streams.
    pub registry: Arc<dyn StreamRegistry<S::Grant>>,
    /// The route's scheme.
    pub scheme: Arc<S>,
    /// The `PAYMENT-SIGNATURE` header value.
    pub payment_header: String,
}

/// Handle a refill. `None` means the payment is not a refill (its `accepted`
/// carries no refill `extra.stream`), so the transport treats it as an open.
///
/// Checks run in the spec's order, all before `/verify`: open stream (else
/// gone), payer (else rejected), offered chunk (else conflict), pinned terms
/// (else rejected), then the atomic `(id, chunk)` claim. Verification runs on
/// a spawned task, so a client that disconnects mid-refill cannot leave the
/// claim unresolved and the stream paused forever.
pub async fn handle_refill<S: ChunkScheme>(request: RefillRequest<S>) -> Option<RefillOutcome> {
    let inspection = request.scheme.inspect(&request.payment_header).ok()?;
    let Ok(Some(StreamOffer::Refill(target))) = StreamOffer::from_extra(&inspection.accepted.extra)
    else {
        return None;
    };
    let Some(snapshot) = request.registry.snapshot(target.id()).await else {
        return Some(RefillOutcome::Gone);
    };
    let payer = &snapshot.registration.payer;
    if inspection
        .claimed_payer
        .as_ref()
        .is_some_and(|claimed| claimed != payer)
    {
        return Some(RefillOutcome::Rejected);
    }
    let claim = request
        .registry
        .claim_chunk(
            target.id(),
            target.chunk(),
            inspection.claimed_payer.as_deref(),
            &inspection.accepted,
        )
        .await;
    let attempts = match claim {
        ClaimResult::Claimed { attempts } => attempts,
        ClaimResult::Gone => return Some(RefillOutcome::Gone),
        ClaimResult::Conflict => return Some(RefillOutcome::Conflict),
        ClaimResult::PayerMismatch | ClaimResult::TermsMismatch => {
            return Some(RefillOutcome::Rejected)
        }
    };
    assert!((1..=MAX_REFILL_ATTEMPTS_PER_CHUNK).contains(&attempts));
    // Only the authorization flow exists today; the controller refuses others.
    assert_eq!(request.scheme.payment_flow(), PaymentFlow::Authorization);

    let claimed = ClaimedRefill {
        registry: request.registry,
        scheme: request.scheme,
        target,
        payer: payer.clone(),
        resource: snapshot.registration.resource.clone(),
        attempts,
    };
    let task = tokio::spawn(claimed.clone().process(request.payment_header));
    match task.await {
        Ok(outcome) => Some(outcome),
        Err(join_error) => {
            // The claim must not outlive a panicked verification.
            tracing::error!(error = %join_error, "stream refill task failed");
            claimed.fail().await;
            Some(RefillOutcome::Rejected)
        }
    }
}

/// A refill holding its `(id, chunk)` claim.
struct ClaimedRefill<S: ChunkScheme> {
    registry: Arc<dyn StreamRegistry<S::Grant>>,
    scheme: Arc<S>,
    target: RefillTarget,
    payer: String,
    resource: Option<String>,
    attempts: u32,
}

impl<S: ChunkScheme> Clone for ClaimedRefill<S> {
    fn clone(&self) -> Self {
        Self {
            registry: self.registry.clone(),
            scheme: self.scheme.clone(),
            target: self.target.clone(),
            payer: self.payer.clone(),
            resource: self.resource.clone(),
            attempts: self.attempts,
        }
    }
}

impl<S: ChunkScheme> ClaimedRefill<S> {
    async fn process(self, header: String) -> RefillOutcome {
        let verified = match self.scheme.verify(&header).await {
            Ok(verified) => verified,
            Err(rejection) => return self.reject(&header, rejection).await,
        };
        if verified.payer != self.payer {
            return self.reject_payer(verified).await;
        }
        let undelivered = self
            .registry
            .resolve_refill(
                self.target.id(),
                self.target.chunk(),
                Resolution::Granted(verified),
            )
            .await;
        match undelivered {
            None => RefillOutcome::Granted,
            // The stream ended while this refill verified: nothing will be
            // delivered against it, so it is cancelled at zero charge.
            Some(Resolution::Granted(verified)) => {
                self.scheme.cancel(verified.grant).await;
                RefillOutcome::Gone
            }
            Some(_) => unreachable!("the registry returns the resolution it was given"),
        }
    }

    /// A verified payment from someone other than the stream's payer: cancel
    /// it and release the claim without consuming an attempt.
    async fn reject_payer(self, verified: VerifiedChunk<S::Grant>) -> RefillOutcome {
        tracing::warn!(stream = %self.target.id(), "refill payer does not match the stream");
        self.scheme.cancel(verified.grant).await;
        let released = self
            .registry
            .release_claim(self.target.id(), self.target.chunk(), None, true)
            .await;
        if !released {
            self.fail().await;
        }
        RefillOutcome::Rejected
    }

    /// Re-offer the same chunk while attempts remain, else end the stream.
    async fn reject(self, header: &str, rejection: ChunkRejection) -> RefillOutcome {
        tracing::info!(
            stream = %self.target.id(),
            chunk = self.target.chunk(),
            error = %rejection.error(),
            "stream refill rejected"
        );
        let may_retry = matches!(rejection, ChunkRejection::Retryable(_))
            && self.attempts < MAX_REFILL_ATTEMPTS_PER_CHUNK;
        if may_retry {
            if let Some(offer) = self.reoffer(header, rejection.error()).await {
                let released = self
                    .registry
                    .release_claim(
                        self.target.id(),
                        self.target.chunk(),
                        Some(offer.clone()),
                        false,
                    )
                    .await;
                if released {
                    let undelivered = self
                        .registry
                        .resolve_refill(
                            self.target.id(),
                            self.target.chunk(),
                            Resolution::Reoffer(offer),
                        )
                        .await;
                    return match undelivered {
                        None => RefillOutcome::Rejected,
                        Some(_) => RefillOutcome::Gone,
                    };
                }
            }
        }
        self.fail().await;
        RefillOutcome::Rejected
    }

    async fn reoffer(
        &self,
        header: &str,
        error: &Error,
    ) -> Option<crate::x402::protocol::stream::PaymentRequiredFrame> {
        let stream = StreamOffer::Refill(self.target.clone());
        match self
            .scheme
            .offer(&stream, self.resource.as_deref(), Some((header, error)))
            .await
        {
            Ok(offer) => Some(offer),
            Err(e) => {
                tracing::warn!(error = %e, "stream re-offer could not be built");
                None
            }
        }
    }

    async fn fail(&self) {
        // An undelivered failure needs no cleanup: the stream already ended.
        let _undelivered = self
            .registry
            .resolve_refill(self.target.id(), self.target.chunk(), Resolution::Failed)
            .await;
    }
}

#[cfg(test)]
#[path = "refill_tests.rs"]
mod tests;
