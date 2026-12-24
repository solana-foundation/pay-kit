//! Tests of the replay ledger, on a clock that moves only when told to.

use std::sync::atomic::{AtomicU64, Ordering};

use solana_keychain::memory::MemorySigner;

use super::*;
use crate::x402::server::stream::registry::tests::requirements;
use crate::x402::siwx::{create_siwx_header, encode_siwx_header};

pub(crate) const RESOURCE: &str = "https://host/song";
const PAYER: &str = "payer";
const WINDOW: u64 = 300;
const UNITS_PER_CHUNK: u64 = 2;
/// Some moment in 2026.
const NOW: u64 = 1_780_000_000;

/// A clock tests move by hand.
#[derive(Clone)]
pub(crate) struct TestClock(Arc<AtomicU64>);

impl TestClock {
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicU64::new(NOW)))
    }

    pub(crate) fn set(&self, unix_seconds: u64) {
        self.0.store(unix_seconds, Ordering::SeqCst);
    }

    pub(crate) fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }

    pub(crate) fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A ledger of two-unit chunks, replayable for `window` seconds.
pub(crate) fn ledger_at(clock: &TestClock, window: u64) -> Arc<ReplayLedger> {
    let clock = clock.clone();
    ReplayLedger::with_clock(
        ReplayWindow::new(window).unwrap(),
        UNITS_PER_CHUNK,
        Arc::new(move || clock.now()),
    )
}

/// Resume as `address`, whose signature is taken for granted.
pub(crate) fn resume_as(
    ledger: &Arc<ReplayLedger>,
    target: &ResumeTarget,
    address: &str,
) -> Result<Resumable, ResumeRefusal> {
    ledger.resume(target, RESOURCE, proof(address, &unused_nonce()))
}

/// A nonce no other call returns.
fn unused_nonce() -> String {
    static NONCES: AtomicU64 = AtomicU64::new(0);
    format!("fresh{}", NONCES.fetch_add(1, Ordering::SeqCst))
}

fn ledger() -> (Arc<ReplayLedger>, TestClock) {
    let clock = TestClock::new();
    (ledger_at(&clock, WINDOW), clock)
}

fn purchase() -> Purchase {
    Purchase {
        payer: PAYER.into(),
        accepted: requirements("1000"),
        resource: Some(RESOURCE.into()),
    }
}

fn proof(address: &str, nonce: &str) -> WalletProof {
    WalletProof {
        address: address.into(),
        chain_id: requirements("1000").network,
        nonce: nonce.into(),
    }
}

/// A stream that bought `chunks` and closed.
fn played(ledger: &Arc<ReplayLedger>, chunks: u64) -> StreamId {
    let id = StreamId::mint().unwrap();
    let mut lease = ledger.begin(&id, purchase()).unwrap();
    for _ in 0..chunks {
        lease.record_chunk();
    }
    id
}

fn at(id: &StreamId, from: u64) -> ResumeTarget {
    ResumeTarget {
        id: id.clone(),
        from,
    }
}

fn refusal(result: Result<Resumable, ResumeRefusal>) -> ResumeRefusal {
    result.err().expect("the resume is refused")
}

mod resuming {
    use super::*;

    #[test]
    fn only_the_paying_wallet_resumes() {
        let (ledger, _) = ledger();
        let id = played(&ledger, 3);
        let stranger = resume_as(&ledger, &at(&id, 0), "other");
        assert_eq!(refusal(stranger), ResumeRefusal::Unauthorized);
        let resumed = resume_as(&ledger, &at(&id, 0), PAYER).expect("the stranger burnt nothing");
        assert_eq!(resumed.chunk, 3);
        assert_eq!(resumed.lease.current().units, 6);
        assert_eq!(resumed.purchase.payer, PAYER);
    }

    #[test]
    fn the_same_address_on_another_network_is_another_wallet() {
        let (ledger, _) = ledger();
        let id = played(&ledger, 1);
        let mut elsewhere = proof(PAYER, &unused_nonce());
        elsewhere.chain_id = "solana:other".into();
        let refused = ledger.resume(&at(&id, 0), RESOURCE, elsewhere);
        assert_eq!(refusal(refused), ResumeRefusal::Unauthorized);
    }

    #[test]
    fn a_stream_is_resumed_only_at_its_own_url() {
        let (ledger, _) = ledger();
        let id = played(&ledger, 1);
        let refused = ledger.resume(&at(&id, 0), "https://host/b", proof(PAYER, &unused_nonce()));
        assert_eq!(refusal(refused), ResumeRefusal::Gone);
        assert!(resume_as(&ledger, &at(&id, 0), PAYER).is_ok());
    }

    #[test]
    fn an_unknown_stream_is_gone() {
        let (ledger, _) = ledger();
        played(&ledger, 1);
        let unknown = at(&StreamId::mint().unwrap(), 0);
        let refused = resume_as(&ledger, &unknown, PAYER);
        assert_eq!(refusal(refused), ResumeRefusal::Gone);
    }

    #[test]
    fn a_stream_has_one_connection_at_a_time() {
        let (ledger, _) = ledger();
        let id = StreamId::mint().unwrap();
        let mut playing = ledger.begin(&id, purchase()).unwrap();
        playing.record_chunk();
        let resume = || resume_as(&ledger, &at(&id, 0), PAYER);
        assert_eq!(refusal(resume()), ResumeRefusal::Conflict);
        drop(playing);
        let resumed = resume().unwrap();
        assert_eq!(refusal(resume()), ResumeRefusal::Conflict);
        drop(resumed);
        assert!(resume().is_ok());
    }

    #[test]
    fn many_resumes_at_once_have_one_winner() {
        const CLIENTS: usize = 16;
        let (ledger, _) = ledger();
        let id = played(&ledger, 1);
        let start = std::sync::Barrier::new(CLIENTS);
        let results: Vec<_> = std::thread::scope(|scope| {
            let client = || {
                start.wait();
                resume_as(&ledger, &at(&id, 0), PAYER)
            };
            let clients: Vec<_> = (0..CLIENTS).map(|_| scope.spawn(client)).collect();
            let joined = clients.into_iter().map(|client| client.join().unwrap());
            joined.collect()
        });
        // The winner still holds its lease here, so the others all lost to it.
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(results
            .iter()
            .filter_map(|result| result.as_ref().err())
            .all(|refusal| *refusal == ResumeRefusal::Conflict));
    }

    #[test]
    fn positions_reach_exactly_what_was_paid() {
        let (ledger, _) = ledger();
        let id = played(&ledger, 3);
        let resume = |from| resume_as(&ledger, &at(&id, from), PAYER);
        assert_eq!(refusal(resume(7)), ResumeRefusal::OutOfRange);
        assert_eq!(refusal(resume(u64::MAX)), ResumeRefusal::OutOfRange);
        assert!(resume(6).is_ok(), "a refused position holds nothing");
    }
}

mod window {
    use super::*;

    #[test]
    fn each_receipt_grants_every_paid_unit_and_a_whole_window() {
        let (ledger, clock) = ledger();
        let id = StreamId::mint().unwrap();
        let mut lease = ledger.begin(&id, purchase()).unwrap();
        for chunk in 1..=3 {
            clock.advance(2);
            let grant = lease.record_chunk();
            assert_eq!(grant.id, id);
            assert_eq!(grant.units, chunk * UNITS_PER_CHUNK);
            assert_eq!(grant.expires_at, clock.now() + WINDOW);
            assert_eq!(lease.current(), grant);
        }
    }

    #[test]
    fn it_runs_from_the_end_of_the_connection_that_bought() {
        let (ledger, clock) = ledger();
        let id = StreamId::mint().unwrap();
        let mut lease = ledger.begin(&id, purchase()).unwrap();
        lease.record_chunk();
        // Paused for longer than the window: an open connection keeps it.
        clock.advance(2 * WINDOW);
        drop(lease);
        clock.advance(WINDOW - 1);
        drop(resume_as(&ledger, &at(&id, 0), PAYER).expect("the window's last second"));
        clock.advance(1);
        let late = resume_as(&ledger, &at(&id, 0), PAYER);
        assert_eq!(refusal(late), ResumeRefusal::Gone);
        assert!(ledger.lock().is_empty(), "an expired stream is forgotten");
    }

    #[test]
    fn a_replay_that_buys_nothing_does_not_extend_it() {
        let (ledger, clock) = ledger();
        let id = played(&ledger, 1);
        let expires_at = clock.now() + WINDOW;
        clock.advance(WINDOW - 1);
        let replaying = resume_as(&ledger, &at(&id, 0), PAYER).unwrap();
        assert_eq!(replaying.lease.current().expires_at, expires_at);
        drop(replaying);
        clock.advance(1);
        let late = resume_as(&ledger, &at(&id, 0), PAYER);
        assert_eq!(refusal(late), ResumeRefusal::Gone);
    }

    #[test]
    fn a_replay_that_buys_more_starts_it_again() {
        let (ledger, clock) = ledger();
        let id = played(&ledger, 1);
        clock.advance(WINDOW - 1);
        let mut resumed = resume_as(&ledger, &at(&id, 0), PAYER).unwrap();
        assert_eq!(resumed.lease.record_chunk().units, 4);
        drop(resumed);
        clock.advance(WINDOW - 1);
        let again = resume_as(&ledger, &at(&id, 4), PAYER).unwrap();
        assert_eq!(again.chunk, 2);
    }

    #[test]
    fn a_replay_under_way_when_it_ends_plays_on() {
        let (ledger, clock) = ledger();
        let id = played(&ledger, 1);
        let replaying = resume_as(&ledger, &at(&id, 0), PAYER).unwrap();
        clock.advance(WINDOW + 1);
        // Any other resume sweeps the ledger; this entry must survive it.
        let other = at(&StreamId::mint().unwrap(), 0);
        assert_eq!(
            refusal(resume_as(&ledger, &other, PAYER)),
            ResumeRefusal::Gone
        );
        assert_eq!(replaying.lease.current().units, UNITS_PER_CHUNK);
    }

    #[test]
    fn a_stream_that_paid_nothing_is_forgotten() {
        let (ledger, _) = ledger();
        played(&ledger, 0);
        assert!(ledger.lock().is_empty());
    }

    #[test]
    fn a_full_ledger_makes_room_from_expired_streams_only() {
        let (ledger, clock) = ledger();
        for _ in 0..REPLAYABLE_STREAMS_MAX {
            played(&ledger, 1);
        }
        let id = StreamId::mint().unwrap();
        assert!(ledger.begin(&id, purchase()).is_none());
        clock.advance(WINDOW);
        assert!(ledger.begin(&id, purchase()).is_some());
    }
}

mod nonces {
    use super::*;

    /// Resume and let go again at once, spending `nonce`.
    fn spend(ledger: &Arc<ReplayLedger>, id: &StreamId, nonce: &str) -> Result<(), ResumeRefusal> {
        ledger
            .resume(&at(id, 0), RESOURCE, proof(PAYER, nonce))
            .map(drop)
    }

    #[test]
    fn each_works_once() {
        let first = unused_nonce();
        let second = unused_nonce();
        let (ledger, _) = ledger();
        let id = played(&ledger, 1);
        assert_eq!(spend(&ledger, &id, &first), Ok(()));
        assert_eq!(
            spend(&ledger, &id, &first),
            Err(ResumeRefusal::Unauthorized)
        );
        assert_eq!(spend(&ledger, &id, &second), Ok(()));
    }

    #[test]
    fn one_seen_on_a_refused_resume_is_spent_too() {
        let first = unused_nonce();
        let (ledger, _) = ledger();
        let id = played(&ledger, 1);
        let beyond = ledger.resume(&at(&id, 9), RESOURCE, proof(PAYER, &first));
        assert_eq!(refusal(beyond), ResumeRefusal::OutOfRange);
        assert_eq!(
            spend(&ledger, &id, &first),
            Err(ResumeRefusal::Unauthorized)
        );
    }

    #[test]
    fn they_are_remembered_for_as_long_as_a_proof_is_good() {
        let first = unused_nonce();
        let second = unused_nonce();
        let clock = TestClock::new();
        let ledger = ledger_at(&clock, 10 * PROOF_AGE_MAX.as_secs());
        let id = played(&ledger, 1);
        spend(&ledger, &id, &first).unwrap();
        clock.advance(PROOF_AGE_MAX.as_secs());
        assert_eq!(
            spend(&ledger, &id, &first),
            Err(ResumeRefusal::Unauthorized)
        );
        // From here `authenticate` refuses the proof for its age.
        clock.advance(1);
        spend(&ledger, &id, &second).unwrap();
        assert_eq!(
            ledger.lock()[&id].used_nonces.len(),
            1,
            "the old one is gone"
        );
    }

    #[test]
    fn a_stream_takes_a_bounded_number_at_a_time() {
        let clock = TestClock::new();
        let ledger = ledger_at(&clock, 10 * PROOF_AGE_MAX.as_secs());
        let id = played(&ledger, 1);
        for _ in 0..PROOFS_PER_STREAM_MAX {
            spend(&ledger, &id, &unused_nonce()).unwrap();
        }
        let more = unused_nonce();
        let one_more = spend(&ledger, &id, &more);
        assert_eq!(one_more, Err(ResumeRefusal::Unauthorized));
        clock.advance(PROOF_AGE_MAX.as_secs() + 1);
        assert_eq!(spend(&ledger, &id, &more), Ok(()));
    }
}

mod proofs {
    use super::*;
    use crate::x402::siwx::SiwxPayload;

    const NETWORK: &str = "solana:devnet";

    fn wallet() -> MemorySigner {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        MemorySigner::from_bytes(&key.to_keypair_bytes()).unwrap()
    }

    fn challenge(ledger: &ReplayLedger) -> SiwxExtension {
        let value = ledger.challenge(RESOURCE, NETWORK).unwrap();
        SiwxExtension::from_extensions_value(&value)
            .unwrap()
            .expect("a sign-in challenge")
    }

    /// The header of a wallet that signs what `ledger` asks for now.
    async fn signed(ledger: &ReplayLedger) -> String {
        let challenge = challenge(ledger);
        let chain = SupportedChain::solana(NETWORK);
        create_siwx_header(&challenge, &chain, &wallet())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_signed_challenge_names_the_wallet() {
        use solana_keychain::SolanaSigner as _;
        let (ledger, _) = ledger();
        let header = signed(&ledger).await;
        let proof = ledger.authenticate(&header, RESOURCE).unwrap();
        assert_eq!(proof.address, wallet().pubkey().to_string());
        assert_eq!(proof.chain_id, NETWORK);
        assert!(!proof.nonce.is_empty());
    }

    #[tokio::test]
    async fn it_is_good_for_five_minutes() {
        let (ledger, clock) = ledger();
        let header = signed(&ledger).await;
        clock.advance(PROOF_AGE_MAX.as_secs() - 1);
        assert!(ledger.authenticate(&header, RESOURCE).is_ok());
        clock.advance(1);
        assert!(ledger.authenticate(&header, RESOURCE).is_err());
    }

    #[tokio::test]
    async fn one_from_the_future_is_refused() {
        let (ledger, clock) = ledger();
        let header = signed(&ledger).await;
        clock.set(NOW - 1);
        assert!(ledger.authenticate(&header, RESOURCE).is_err());
        clock.set(NOW);
        assert!(ledger.authenticate(&header, RESOURCE).is_ok());
    }

    #[tokio::test]
    async fn one_for_another_site_is_refused() {
        let (ledger, _) = ledger();
        let header = signed(&ledger).await;
        for elsewhere in [
            "https://other/song",
            "https://host:81/song",
            "http://host/song",
        ] {
            let refused = ledger.authenticate(&header, elsewhere);
            assert!(refused.is_err(), "{elsewhere}");
        }
    }

    #[tokio::test]
    async fn any_edit_breaks_the_signature() {
        let (ledger, _) = ledger();
        let payload = parse_siwx_header(&signed(&ledger).await).unwrap();
        type Edit = fn(&mut SiwxPayload);
        let edits: [(&str, Edit); 5] = [
            ("address", |p| {
                p.address = bs58::encode([9u8; 32]).into_string()
            }),
            ("nonce", |p| p.nonce = "fresh".into()),
            ("network", |p| p.chain_id = "solana:mainnet".into()),
            ("uri", |p| p.uri = "https://host/other".into()),
            ("statement", |p| p.statement = Some("I agree".into())),
        ];
        let untouched = encode_siwx_header(&payload).unwrap();
        assert!(ledger.authenticate(&untouched, RESOURCE).is_ok());
        for (field, edit) in edits {
            let mut edited = payload.clone();
            edit(&mut edited);
            let header = encode_siwx_header(&edited).unwrap();
            assert!(ledger.authenticate(&header, RESOURCE).is_err(), "{field}");
        }
    }

    #[test]
    fn garbage_and_oversized_headers_are_refused() {
        let (ledger, _) = ledger();
        let oversized = "A".repeat(PROOF_HEADER_BYTES_MAX + 1);
        for header in ["", "not base64!", "e30=", &oversized] {
            assert!(ledger.authenticate(header, RESOURCE).is_err());
        }
        let Err(error) = ledger.authenticate(&oversized, RESOURCE) else {
            unreachable!("just refused");
        };
        assert!(
            error.to_string().contains("too large"),
            "before decoding it"
        );
    }

    #[test]
    fn a_challenge_says_only_what_a_client_will_sign() {
        let (ledger, _) = ledger();
        let (first, second) = (challenge(&ledger), challenge(&ledger));
        assert_eq!(first.domain, "host");
        assert_eq!(first.uri, RESOURCE);
        assert_eq!((&first.statement, &first.resources), (&None, &None));
        assert_eq!(first.nonce.len(), 2 * NONCE_BYTES);
        assert_ne!(first.nonce, second.nonce);
        assert!(ledger.challenge("not a url", NETWORK).is_err());
        assert!(ledger.challenge("data:,x", NETWORK).is_err(), "no host");
    }
}
