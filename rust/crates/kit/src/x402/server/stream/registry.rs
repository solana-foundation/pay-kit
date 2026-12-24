//! Open-stream state shared by the controller and the refill path.
//!
//! The refill request and the stream it pays for arrive on different
//! connections (and, behind a load balancer, possibly on different replicas).
//! The registry is where they meet: the controller pauses a stream for a
//! chunk, a refill claims that chunk with an atomic compare-and-set, and the
//! claim's resolution is delivered back to the controller.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::mpsc;

use super::scheme::VerifiedChunk;
use crate::x402::protocol::stream::{
    OfferedRequirements, PaymentRequiredFrame, PinnedTerms, StreamId, MAX_REFILL_ATTEMPTS_PER_CHUNK,
};
use crate::x402::Error;

/// Streams one in-memory registry holds at once. Each entry is a few hundred
/// bytes plus its offer; 10k bounds the registry to single-digit megabytes.
pub const MAX_OPEN_STREAMS: usize = 10_000;

/// Resolutions one refill wait can receive: one re-offer per extra attempt,
/// then the terminal result.
const RESOLUTIONS_PER_CHUNK_MAX: usize = MAX_REFILL_ATTEMPTS_PER_CHUNK as usize + 1;

/// Stream fields fixed at open.
#[derive(Debug, Clone)]
pub struct Registration {
    /// The stream.
    pub id: StreamId,
    /// The payer bound at open; every refill must come from it.
    pub payer: String,
    /// Terms every refill must preserve.
    pub pinned: PinnedTerms,
    /// The resource URL, echoed in refill offers.
    pub resource: Option<String>,
    /// The chunk being delivered: 1 on open, the last paid one on resume.
    pub chunk: u64,
}

/// Where one stream stands.
#[derive(Debug, Clone, PartialEq)]
pub enum RegistryState {
    /// Delivering `chunk`; no refill outstanding.
    Active {
        /// The chunk being delivered.
        chunk: u64,
    },
    /// `chunk` is offered and unclaimed.
    WaitingRefill {
        /// The offered chunk.
        chunk: u64,
        /// Claims already made on it.
        attempts: u32,
        /// The offer, restored when a claim is released.
        offer: PaymentRequiredFrame,
    },
    /// One refill holds `chunk` while it verifies.
    Claimed {
        /// The claimed chunk.
        chunk: u64,
        /// Claims made on it, this one included.
        attempts: u32,
        /// The offer, restored when the claim is released.
        offer: PaymentRequiredFrame,
    },
}

/// A registry entry as the refill path sees it.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// Fields fixed at open.
    pub registration: Registration,
    /// Current state.
    pub state: RegistryState,
}

/// Result of [`StreamRegistry::claim_chunk`], checked in the spec's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimResult {
    /// This caller holds the chunk; `attempts` counts this claim.
    Claimed {
        /// Claims made on the chunk, this one included.
        attempts: u32,
    },
    /// No such open stream.
    Gone,
    /// The payer is not the stream's.
    PayerMismatch,
    /// Not the offered chunk, or already claimed.
    Conflict,
    /// The accepted requirements break the pinned terms.
    TermsMismatch,
}

/// A refill's result, delivered from the refill path to the controller.
#[derive(Debug)]
pub enum Resolution<G> {
    /// Verified and reserved; deliver the chunk.
    Granted(VerifiedChunk<G>),
    /// Rejected before funds moved; emit this offer for the same chunk.
    Reoffer(PaymentRequiredFrame),
    /// Rejected for good.
    Failed,
    /// Funds may have moved; the receipt to emit before ending.
    Unresolved(Value),
}

/// Stream state and refill coordination.
///
/// Implementations must make each transition atomic: two concurrent
/// [`claim_chunk`](Self::claim_chunk) calls for one chunk never both succeed.
/// A store-backed implementation for multi-replica servers also needs to
/// deliver resolutions across replicas; only the in-memory one exists today.
#[async_trait]
pub trait StreamRegistry<G: Send + 'static>: Send + Sync + 'static {
    /// Register an open stream, active on its registration's chunk.
    async fn register(&self, registration: Registration) -> Result<(), Error>;

    /// The stream's registration and state, if it is open.
    async fn snapshot(&self, id: &StreamId) -> Option<Snapshot>;

    /// `Active -> WaitingRefill { chunk }`. Returns the receiver the claim's
    /// resolutions arrive on, or `None` when the stream is not active or the
    /// payer already holds `max_paused_per_payer` paused streams.
    async fn pause_for_refill(
        &self,
        id: &StreamId,
        chunk: u64,
        offer: PaymentRequiredFrame,
        max_paused_per_payer: u32,
    ) -> Option<mpsc::Receiver<Resolution<G>>>;

    /// Check open stream, payer (skipped when `None`), offered chunk and
    /// pinned terms, then compare-and-set `WaitingRefill -> Claimed`.
    async fn claim_chunk(
        &self,
        id: &StreamId,
        chunk: u64,
        payer: Option<&str>,
        accepted: &OfferedRequirements,
    ) -> ClaimResult;

    /// `Claimed -> WaitingRefill`, with `next_offer` replacing the offer. A
    /// claim that used the last attempt is not released unless
    /// `preserve_attempts`, which also gives the attempt back (a payer
    /// mismatch consumes none).
    async fn release_claim(
        &self,
        id: &StreamId,
        chunk: u64,
        next_offer: Option<PaymentRequiredFrame>,
        preserve_attempts: bool,
    ) -> bool;

    /// Close a stream still waiting, unclaimed, for `chunk`.
    async fn expire_refill(&self, id: &StreamId, chunk: u64) -> bool;

    /// Close the stream, returning its last state.
    async fn close(&self, id: &StreamId) -> Option<RegistryState>;

    /// Apply a claim's resolution and deliver it to the paused controller.
    /// Returns the resolution when nobody can receive it any more (the stream
    /// ended meanwhile), so the caller can cancel a grant instead of leaking
    /// its reservation.
    #[must_use = "an undelivered grant must be cancelled"]
    async fn resolve_refill(
        &self,
        id: &StreamId,
        chunk: u64,
        resolution: Resolution<G>,
    ) -> Option<Resolution<G>>;
}

struct Entry<G> {
    registration: Registration,
    state: RegistryState,
    /// Where resolutions for the current refill go; set while one is offered.
    resolver: Option<mpsc::Sender<Resolution<G>>>,
}

/// Process-local [`StreamRegistry`]: correct for one replica, or for several
/// that route every request of a stream to the same one.
pub struct InMemoryStreamRegistry<G> {
    entries: Mutex<HashMap<StreamId, Entry<G>>>,
}

impl<G> Default for InMemoryStreamRegistry<G> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<G> InMemoryStreamRegistry<G> {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<StreamId, Entry<G>>> {
        // A panic while holding the lock leaves every transition either done
        // or not started (each is a single assignment), so the map is sound.
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn count_paused<G>(entries: &HashMap<StreamId, Entry<G>>, payer: &str) -> usize {
    entries
        .values()
        .filter(|entry| entry.registration.payer == payer)
        .filter(|entry| !matches!(entry.state, RegistryState::Active { .. }))
        .count()
}

#[async_trait]
impl<G: Send + 'static> StreamRegistry<G> for InMemoryStreamRegistry<G> {
    async fn register(&self, registration: Registration) -> Result<(), Error> {
        let mut entries = self.lock();
        if entries.len() >= MAX_OPEN_STREAMS {
            return Err(Error::Other("too many open streams".into()));
        }
        let id = registration.id.clone();
        let chunk = registration.chunk;
        assert!(chunk >= 1, "chunks count from 1");
        let entry = Entry {
            registration,
            state: RegistryState::Active { chunk },
            resolver: None,
        };
        // A fresh 128-bit id colliding is a broken RNG, not bad luck, and a
        // resumed one was closed before its replay lease was released.
        assert!(entries.insert(id, entry).is_none(), "stream id collision");
        Ok(())
    }

    async fn snapshot(&self, id: &StreamId) -> Option<Snapshot> {
        self.lock().get(id).map(|entry| Snapshot {
            registration: entry.registration.clone(),
            state: entry.state.clone(),
        })
    }

    async fn pause_for_refill(
        &self,
        id: &StreamId,
        chunk: u64,
        offer: PaymentRequiredFrame,
        max_paused_per_payer: u32,
    ) -> Option<mpsc::Receiver<Resolution<G>>> {
        let mut entries = self.lock();
        let payer = entries.get(id)?.registration.payer.clone();
        if count_paused(&entries, &payer) >= max_paused_per_payer as usize {
            return None;
        }
        let entry = entries.get_mut(id)?;
        let RegistryState::Active { chunk: current } = entry.state else {
            return None;
        };
        assert_eq!(chunk, current + 1, "only the next chunk is ever offered");
        let (sender, receiver) = mpsc::channel(RESOLUTIONS_PER_CHUNK_MAX);
        entry.state = RegistryState::WaitingRefill {
            chunk,
            attempts: 0,
            offer,
        };
        entry.resolver = Some(sender);
        Some(receiver)
    }

    async fn claim_chunk(
        &self,
        id: &StreamId,
        chunk: u64,
        payer: Option<&str>,
        accepted: &OfferedRequirements,
    ) -> ClaimResult {
        let mut entries = self.lock();
        let Some(entry) = entries.get_mut(id) else {
            return ClaimResult::Gone;
        };
        if payer.is_some_and(|payer| payer != entry.registration.payer) {
            return ClaimResult::PayerMismatch;
        }
        let RegistryState::WaitingRefill {
            chunk: offered,
            attempts,
            offer,
        } = &entry.state
        else {
            return ClaimResult::Conflict;
        };
        if *offered != chunk {
            return ClaimResult::Conflict;
        }
        if !entry.registration.pinned.matches(accepted) {
            return ClaimResult::TermsMismatch;
        }
        let attempts = attempts + 1;
        assert!(
            attempts <= MAX_REFILL_ATTEMPTS_PER_CHUNK,
            "attempt cap breached"
        );
        entry.state = RegistryState::Claimed {
            chunk,
            attempts,
            offer: offer.clone(),
        };
        ClaimResult::Claimed { attempts }
    }

    async fn release_claim(
        &self,
        id: &StreamId,
        chunk: u64,
        next_offer: Option<PaymentRequiredFrame>,
        preserve_attempts: bool,
    ) -> bool {
        let mut entries = self.lock();
        let Some(entry) = entries.get_mut(id) else {
            return false;
        };
        let RegistryState::Claimed {
            chunk: claimed,
            attempts,
            offer,
        } = &entry.state
        else {
            return false;
        };
        if *claimed != chunk {
            return false;
        }
        if !preserve_attempts && *attempts >= MAX_REFILL_ATTEMPTS_PER_CHUNK {
            return false;
        }
        let attempts = if preserve_attempts {
            attempts.saturating_sub(1)
        } else {
            *attempts
        };
        entry.state = RegistryState::WaitingRefill {
            chunk,
            attempts,
            offer: next_offer.unwrap_or_else(|| offer.clone()),
        };
        true
    }

    async fn expire_refill(&self, id: &StreamId, chunk: u64) -> bool {
        let mut entries = self.lock();
        let waiting = entries.get(id).is_some_and(|entry| {
            matches!(entry.state, RegistryState::WaitingRefill { chunk: offered, .. } if offered == chunk)
        });
        if waiting {
            entries.remove(id);
        }
        waiting
    }

    async fn close(&self, id: &StreamId) -> Option<RegistryState> {
        self.lock().remove(id).map(|entry| entry.state)
    }

    async fn resolve_refill(
        &self,
        id: &StreamId,
        chunk: u64,
        resolution: Resolution<G>,
    ) -> Option<Resolution<G>> {
        let sender = {
            let mut entries = self.lock();
            let Some(entry) = entries.get_mut(id) else {
                return Some(resolution);
            };
            let sender = entry.resolver.clone();
            match (&resolution, &entry.state) {
                (Resolution::Granted(_), RegistryState::Claimed { chunk: claimed, .. })
                    if *claimed == chunk =>
                {
                    entry.state = RegistryState::Active { chunk };
                    entry.resolver = None;
                }
                (Resolution::Failed | Resolution::Unresolved(_), _) => {
                    entries.remove(id);
                }
                // A re-offer already moved the claim back to waiting.
                (Resolution::Reoffer(_), _) => {}
                (Resolution::Granted(_), _) => return Some(resolution),
            }
            sender
        };
        let Some(sender) = sender else {
            return Some(resolution);
        };
        match sender.try_send(resolution) {
            Ok(()) => None,
            // The controller ended and closed its receiver.
            Err(mpsc::error::TrySendError::Closed(resolution)) => Some(resolution),
            // The channel holds every resolution one chunk can produce.
            Err(mpsc::error::TrySendError::Full(_)) => {
                unreachable!("refill resolution channel overflowed its per-chunk bound")
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::x402::protocol::stream::OfferedRequirements;
    use serde_json::json;

    pub(crate) fn requirements(amount: &str) -> OfferedRequirements {
        serde_json::from_value(json!({
            "scheme": "batch-settlement", "network": "solana:devnet", "amount": amount,
            "asset": "mint", "payTo": "receiver", "maxTimeoutSeconds": 300, "extra": {},
        }))
        .unwrap()
    }

    fn offer() -> PaymentRequiredFrame {
        PaymentRequiredFrame {
            x402_version: 2,
            resource: None,
            accepts: vec![requirements("1000")],
            error: None,
            extensions: None,
        }
    }

    fn registration(payer: &str) -> Registration {
        Registration {
            id: StreamId::mint().unwrap(),
            payer: payer.to_string(),
            pinned: PinnedTerms::of(&requirements("1000")).unwrap(),
            resource: None,
            chunk: 1,
        }
    }

    fn granted() -> Resolution<u32> {
        Resolution::Granted(VerifiedChunk {
            grant: 7,
            payer: "payer".into(),
        })
    }

    /// The contract every [`StreamRegistry`] implementation must pass.
    pub(crate) async fn registry_conformance<R: StreamRegistry<u32>>(registry: R) {
        let accepted = requirements("1000");
        let stream = registration("payer");
        let id = stream.id.clone();
        registry.register(stream).await.unwrap();

        // Nothing is claimable before an offer, and the gone/conflict order holds.
        let unknown = StreamId::mint().unwrap();
        assert_eq!(
            registry.claim_chunk(&unknown, 2, None, &accepted).await,
            ClaimResult::Gone
        );
        assert_eq!(
            registry.claim_chunk(&id, 2, None, &accepted).await,
            ClaimResult::Conflict
        );

        let mut waiter = registry
            .pause_for_refill(&id, 2, offer(), 10)
            .await
            .unwrap();
        assert!(
            registry
                .pause_for_refill(&id, 2, offer(), 10)
                .await
                .is_none(),
            "paused twice"
        );
        assert_eq!(
            registry.claim_chunk(&id, 2, Some("other"), &accepted).await,
            ClaimResult::PayerMismatch
        );
        assert_eq!(
            registry.claim_chunk(&id, 3, None, &accepted).await,
            ClaimResult::Conflict
        );
        assert_eq!(
            registry
                .claim_chunk(&id, 2, None, &requirements("999"))
                .await,
            ClaimResult::TermsMismatch
        );

        // One claim wins; the second conflicts without consuming anything.
        assert_eq!(
            registry.claim_chunk(&id, 2, Some("payer"), &accepted).await,
            ClaimResult::Claimed { attempts: 1 }
        );
        assert_eq!(
            registry.claim_chunk(&id, 2, None, &accepted).await,
            ClaimResult::Conflict
        );
        assert!(
            !registry.expire_refill(&id, 2).await,
            "a claimed chunk does not expire"
        );

        // A rejection re-offers; the second attempt is the last one.
        assert!(registry.release_claim(&id, 2, None, false).await);
        assert!(registry
            .resolve_refill(&id, 2, Resolution::Reoffer(offer()))
            .await
            .is_none());
        assert!(matches!(waiter.recv().await, Some(Resolution::Reoffer(_))));
        assert_eq!(
            registry.claim_chunk(&id, 2, None, &accepted).await,
            ClaimResult::Claimed { attempts: 2 }
        );
        assert!(
            !registry.release_claim(&id, 2, None, false).await,
            "attempt cap"
        );
        // A payer mismatch gives its attempt back.
        assert!(registry.release_claim(&id, 2, None, true).await);
        assert_eq!(
            registry.claim_chunk(&id, 2, None, &accepted).await,
            ClaimResult::Claimed { attempts: 2 }
        );

        assert!(registry.resolve_refill(&id, 2, granted()).await.is_none());
        assert!(matches!(waiter.recv().await, Some(Resolution::Granted(_))));
        assert_eq!(
            registry.snapshot(&id).await.unwrap().state,
            RegistryState::Active { chunk: 2 }
        );

        // A grant for a stream whose controller ended comes back to be cancelled.
        let mut ended = registry
            .pause_for_refill(&id, 3, offer(), 10)
            .await
            .unwrap();
        ended.close();
        assert!(matches!(
            registry.claim_chunk(&id, 3, None, &accepted).await,
            ClaimResult::Claimed { .. }
        ));
        assert!(matches!(
            registry.resolve_refill(&id, 3, granted()).await,
            Some(Resolution::Granted(_))
        ));
        assert!(registry.close(&id).await.is_some());
        assert!(
            registry.resolve_refill(&id, 3, granted()).await.is_some(),
            "closed stream"
        );

        // A failed refill closes the stream.
        let stream = registration("payer");
        let id = stream.id.clone();
        registry.register(stream).await.unwrap();
        let mut waiter = registry
            .pause_for_refill(&id, 2, offer(), 10)
            .await
            .unwrap();
        assert!(registry
            .resolve_refill(&id, 2, Resolution::Failed)
            .await
            .is_none());
        assert!(matches!(waiter.recv().await, Some(Resolution::Failed)));
        assert!(registry.snapshot(&id).await.is_none());

        // An unclaimed offer expires and closes the stream.
        let stream = registration("payer");
        let id = stream.id.clone();
        registry.register(stream).await.unwrap();
        let _waiter = registry
            .pause_for_refill(&id, 2, offer(), 10)
            .await
            .unwrap();
        assert!(registry.expire_refill(&id, 2).await);
        assert!(registry.snapshot(&id).await.is_none());
        assert_eq!(
            registry.claim_chunk(&id, 2, None, &accepted).await,
            ClaimResult::Gone
        );
    }

    #[tokio::test]
    async fn in_memory_registry_passes_conformance() {
        registry_conformance(InMemoryStreamRegistry::<u32>::new()).await;
    }

    #[tokio::test]
    async fn paused_streams_per_payer_are_capped() {
        let registry = InMemoryStreamRegistry::<u32>::new();
        let first = registration("payer");
        let second = registration("payer");
        let (first_id, second_id) = (first.id.clone(), second.id.clone());
        registry.register(first).await.unwrap();
        registry.register(second).await.unwrap();
        let _held = registry
            .pause_for_refill(&first_id, 2, offer(), 1)
            .await
            .unwrap();
        assert!(registry
            .pause_for_refill(&second_id, 2, offer(), 1)
            .await
            .is_none());
        assert!(registry
            .pause_for_refill(&second_id, 2, offer(), 2)
            .await
            .is_some());
    }

    #[tokio::test]
    async fn concurrent_claims_on_one_chunk_have_one_winner() {
        let registry = std::sync::Arc::new(InMemoryStreamRegistry::<u32>::new());
        let stream = registration("payer");
        let id = stream.id.clone();
        registry.register(stream).await.unwrap();
        let _waiter = registry
            .pause_for_refill(&id, 2, offer(), 10)
            .await
            .unwrap();
        let claims = (0..16).map(|_| {
            let registry = registry.clone();
            let id = id.clone();
            tokio::spawn(async move {
                registry
                    .claim_chunk(&id, 2, None, &requirements("1000"))
                    .await
            })
        });
        let mut winners = 0;
        for claim in claims {
            if matches!(claim.await.unwrap(), ClaimResult::Claimed { .. }) {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);
    }
}
