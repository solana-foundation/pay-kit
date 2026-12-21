//! Session `open`: the operator's fee-payer signature must never stand in
//! for the channel payer's (draft-solana-session-00, Channel Closure).
//!
//! A sponsored server co-signs the open as fee payer and rentPayer. If the
//! client names the operator as the channel payer too, that one signature
//! also authorizes the deposit out of the operator's own token account: the
//! client gets session credit the operator funded. Paired with
//! `session-open-sponsored-accept`, which differs only in the payer key.

use crate::case::{
    spec, BugType, CaseBuilder, Expect, Input, Intent, Mode, RejectCode, Role, Suite,
};
use crate::realize::session::{Action, OpenBuild, Recipe, Server, OPERATOR_SEED, RECENT_SLOT};

const DOC: &str = "mpp-specs/specs/methods/solana/draft-solana-session-00.md";
const OPEN: &str = "session-server-open.json";

/// "Implementations MUST NOT treat a fee-payer signature as satisfying payer
/// or payee authority checks on any authority-gated instruction above."
const R_FEE_PAYER_NOT_PAYER: &str = "MPP-9b23ef67ae";
/// "Servers that sponsor or submit open transactions MUST treat the decoded
/// transaction contents as the committed request."
const R_BINDING: &str = "MPP-a4620e1d52";

crate::registry! {
    session_open_sponsor_as_payer_reject => CaseBuilder::new(
        "session-open-sponsor-as-payer-reject",
        OPEN,
        Suite::Session,
        Intent::Session,
        Mode::VerifyTransaction,
        Role::Server,
        BugType::AuthBypass,
        spec(
            DOC,
            "Channel Closure",
            "Implementations MUST NOT treat a fee-payer signature as satisfying payer or payee authority checks on any authority-gated instruction above.",
        ),
        "feePayer: the client builds the sponsored open with the operator (feePayerKey) as the channel payer as well as fee payer and rentPayer, and signs every slot itself (a client without the operator's key leaves that slot empty). Co-signing it would let the operator's one signature authorize the deposit out of the operator's own token account, so the server refuses before signing. Pair: session-open-sponsored-accept (the client is the channel payer). The open is the kit client's open action for the challenge the server issues; the server runs every check it makes before broadcasting.",
        Input::Session(Box::new(Recipe::new(
            Server { sponsored: true, ..Server::default() },
            Action::Open {
                build: OpenBuild { payer_seed: OPERATOR_SEED, ..OpenBuild::default() },
                built_from: None,
                verify_slot: RECENT_SLOT,
            },
        ))),
        Expect::Reject { code: RejectCode::FeePayerNotAuthority, reason: None },
    )
    .requirements(&[R_FEE_PAYER_NOT_PAYER, R_BINDING])
    .build();
}
