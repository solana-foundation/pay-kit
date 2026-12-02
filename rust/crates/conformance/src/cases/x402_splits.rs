//! Canonical exact split builds and verification, scheme_exact_svm.md §5.
use super::x402_exact::{build_input, offer, V2_SHAPE};
use crate::case::{
    spec, BugType, Case, CaseBuilder, Expect, Input, Intent, Mode, Pin, RejectCode, Role, Suite,
};
use crate::keys::{self, DEVNET_CAIP2, MINT, X402_OTHER_PAY_TO, X402_PAY_TO};
use crate::mutate::{AtaEdit, Mutation};
use serde_json::{json, Value};

const FILE: &str = "x402-splits.json";
const SVM: &str = "x402/specs/schemes/exact/scheme_exact_svm.md";
const SCHEMA: &str = "X402-35dd33c9c6";
const MATCH: &str = "X402-1659a03107";

fn input() -> Value {
    let mut offer = offer(DEVNET_CAIP2, "1000", MINT, 300);
    offer["extra"]["splits"] = json!([{"payTo": X402_OTHER_PAY_TO, "amount": "250"}]);
    let mut input = build_input(Some(2), offer, MINT, json!({}));
    input["x402SponsorCapabilities"] = json!({"maxSplits": 8, "ataCreationSponsored": true});
    input
}

fn set_extra(key: &str, value: Value) -> Value {
    let mut input = input();
    input["x402Offer"]["extra"][key] = value;
    input
}

fn split_field(key: &str, value: Value) -> Value {
    let mut input = input();
    input["x402Offer"]["extra"]["splits"][0][key] = value;
    input
}

fn build(id: &str, input: Value, code: Option<RejectCode>) -> Case {
    CaseBuilder::new(id, FILE, Suite::X402Exact, Intent::X402Exact, Mode::BuildTransaction,
        Role::Client, BugType::Settlement,
        spec(SVM, "5.6 Client Validation and Recipient Policy", "Clients MUST validate the split schema and amount semantics (§5.1–§5.2) before signing."),
        "Build the declared primary remainder and split legs; labels remain offchain. Reject malformed terms before signing.",
        Input::Static(input), code.map_or_else(|| Expect::Accept(Pin::Envelope(V2_SHAPE.to_vec())), |code| Expect::Reject { code, reason: Some("invalid exact split terms".into()) }))
        .requirements(&[SCHEMA]).build()
}

fn verify(id: &str, base: Value, mutation: Option<Mutation>, code: Option<RejectCode>) -> Case {
    let (section, quote, requirement) = match mutation.as_ref() {
        Some(Mutation::AddCreateAta { .. } | Mutation::EditCreateAta { .. }) => (
            "5.4 Recipient ATA Creation (MUST)",
            "The Sponsor MUST also check that the created account is the ATA derived from the marked owner, asset, and the instruction's token program.",
            "X402-c7f07601a2"),
        Some(Mutation::SecondAuthority { .. }) => (
            "5.5 Capability Advertisement and Sponsor Acceptance with Splits (MUST)",
            "Transfer legs that use different authorities MUST be rejected with invalid_exact_svm_payload_split_authority_mismatch.",
            "X402-b6b3f74f46"),
        Some(Mutation::BumpAmount { .. } | Mutation::OverPay { .. }) => (
            "5.3 Payment Outcome with Splits (MUST)",
            "Split legs MUST match their declared amount exactly", "X402-523a1b5598"),
        _ if base["x402SponsorCapabilities"]["maxSplits"] == json!(0) && base["x402Offer"]["extra"]["splits"].as_array().is_some_and(|entries| !entries.is_empty()) => (
            "5.5 Capability Advertisement and Sponsor Acceptance with Splits (MUST)",
            "the Sponsor does not accept splits and MUST reject requirements carrying a non-empty splits array.", "X402-3f3b38ec0d"),
        _ if base["x402SponsorCapabilities"]["ataCreationSponsored"] == json!(false) => (
            "5.4 Recipient ATA Creation (MUST)",
            "The funding payer of every CreateIdempotent in the transaction MUST be the feePayer", "X402-28c1715806"),
        _ => ("5.3 Payment Outcome with Splits (MUST)", "Each required payment leg MUST be matched to a distinct transfer instruction.", MATCH),
    };
    let alternative = match mutation.as_ref() {
        Some(Mutation::AddCreateAta { .. } | Mutation::EditCreateAta { .. }) => {
            Some(RejectCode::FeePayerNotAuthority)
        }
        Some(Mutation::SecondAuthority { .. }) => Some(RejectCode::UnexpectedInstruction),
        _ => None,
    };
    let case = CaseBuilder::new(id, FILE, Suite::X402Exact, Intent::X402Exact, Mode::VerifyTransaction,
        Role::Server, BugType::Settlement,
        spec(SVM, section, quote),
        "Verify a real kit-built split payment against independently configured route terms and sponsor capabilities.",
        Input::X402Split { base, built_from: None, mutation },
        code.map_or_else(|| Expect::Accept(Pin::Envelope(V2_SHAPE.to_vec())), |code| Expect::Reject { code, reason: Some("invalid exact split transaction or sponsor capability".into()) }))
        .requirements(&[requirement]).build();
    match alternative {
        Some(code) => case.also_conformant(&[crate::case::Alternative::Reject(code)],
            "Fee payer isolation (§2.1.1) and signer integrity (§2.1.4) may reject unauthorized ATA funding or an extra funding authority before the split-specific layout check."),
        None => case,
    }
}

fn with_creation() -> Value {
    split_field("ataCreationRequired", json!(true))
}

fn maximal_ata_input(version: u8) -> Value {
    let entries: Vec<Value> = (30..38).map(|seed| json!({"payTo": keys::pubkey_of_seed([seed;32]).to_string(), "amount":"1", "ataCreationRequired":true})).collect();
    let mut base = set_extra("splits", json!(entries));
    base["x402Offer"]["extra"]["transactionVersions"] = json!([version]);
    base["x402Offer"]["extra"]["ataCreationRequired"] = json!(true);
    base
}

fn self_funded_creation(id: &str, primary: bool) -> Case {
    let mut base = with_creation();
    base["x402Offer"]["extra"]["feePayer"] = json!(keys::CLIENT);
    base["x402Offer"]["extra"]["ataCreationRequired"] = json!(primary);
    base["x402Offer"]["extra"]["splits"][0]["ataCreationRequired"] = json!(!primary);
    CaseBuilder::new(id, FILE, Suite::X402Exact, Intent::X402Exact, Mode::BuildTransaction,
        Role::Client, BugType::Settlement,
        spec(SVM, "5.4 Recipient ATA Creation (MUST)", "Client-funded ATA creation is not part of this extension."),
        "A token-payment signer must not fund recipient ATA rent merely because requirements name its wallet as feePayer.",
        Input::Static(base), Expect::Reject {code:RejectCode::InvalidChallenge, reason:Some("payer-funded ATA creation is not authorized".into())})
        .requirements(&["X402-28c1715806"]).build()
}

fn primary_ata_state(id: &str, initialized: bool) -> Case {
    use base64::Engine;
    let mut base = set_extra("splits", json!([]));
    base["x402Offer"]["extra"]["ataCreationRequired"] = json!(true);
    let mut data = Vec::new();
    if initialized {
        data.resize(165, 0);
        data[..32].copy_from_slice(keys::pubkey(MINT).as_ref());
        data[32..64].copy_from_slice(keys::pubkey(X402_PAY_TO).as_ref());
        data[108] = 1;
    }
    let address = keys::ata(X402_PAY_TO, MINT, keys::TOKEN_PROGRAM).to_string();
    base["rpcFixtures"]["accounts"] = json!({(address): {
        "owner": if initialized { keys::TOKEN_PROGRAM } else { keys::SYSTEM_PROGRAM },
        "data": base64::engine::general_purpose::STANDARD.encode(data), "lamports":1_000_000
    }});
    CaseBuilder::new(id, FILE, Suite::X402Exact, Intent::X402Exact, Mode::BuildTransaction,
        Role::Client, BugType::Settlement,
        spec(SVM, "5.4 Recipient ATA Creation (MUST)", "The client MUST include a CreateIdempotent instruction for each marked recipient whose ATA it has not confirmed to exist, and SHOULD omit it for recipients whose ATA already exists."),
        "Only initialized token state confirms an ATA exists; a prefunded System Program account still needs idempotent creation.",
        Input::Static(base), Expect::Accept(Pin::Envelope(V2_SHAPE.to_vec())))
        .requirements(&["X402-8ba0e9fda1"]).build()
}

crate::registry! {
    x402_split_build_prefunded_primary_ata => primary_ata_state("x402-split-build-prefunded-primary-ata", false);
    x402_split_build_initialized_primary_ata => primary_ata_state("x402-split-build-initialized-primary-ata", true);
    x402_split_build_client_funded_primary_ata_reject => self_funded_creation("x402-split-build-client-funded-primary-ata-reject", true);
    x402_split_build_client_funded_split_ata_reject => self_funded_creation("x402-split-build-client-funded-split-ata-reject", false);
    x402_split_build_v0 => build("x402-split-build-v0", input(), None);
    x402_split_build_v1 => build("x402-split-build-v1", set_extra("transactionVersions", json!([0,1])), None);
    x402_split_build_sponsored_ata => build("x402-split-build-sponsored-ata", with_creation(), None);
    x402_split_build_label => build("x402-split-build-label", split_field("memo", json!("platform fee 💰")), None);
    x402_split_build_eight_v1 => {
        let splits: Vec<Value> = (30..38).map(|seed| json!({"payTo": keys::pubkey_of_seed([seed;32]).to_string(), "amount": "1"})).collect();
        let mut base = set_extra("splits", json!(splits));
        base["x402Offer"]["extra"]["transactionVersions"] = json!([1]);
        build("x402-split-build-eight-v1", base, None)
    };
    x402_split_build_label_boundary => build("x402-split-build-label-boundary", split_field("memo", json!("é".repeat(283))), None);
    x402_split_build_token_2022 => {
        let mut base = with_creation();
        base["x402Offer"]["extra"]["tokenProgram"] = json!(keys::TOKEN_2022_PROGRAM);
        base["x402Offer"]["extra"]["decimals"] = json!(6);
        base["rpcFixtures"]["mints"][MINT]["owner"] = json!(keys::TOKEN_2022_PROGRAM);
        build("x402-split-build-token-2022", base, None)
    };
    x402_split_build_nine_reject => {
        let entries: Vec<Value> = (30..39).map(|seed| json!({"payTo": keys::pubkey_of_seed([seed;32]).to_string(), "amount":"1"})).collect();
        build("x402-split-build-nine-reject", set_extra("splits", json!(entries)), Some(RejectCode::InvalidChallenge))
    };
    x402_split_build_other_mint_reject => build("x402-split-build-other-mint-reject", split_field("asset", json!(keys::OTHER_MINT)), Some(RejectCode::InvalidChallenge));
    x402_split_build_null_label_reject => build("x402-split-build-null-label-reject", split_field("memo", Value::Null), Some(RejectCode::InvalidChallenge));
    x402_split_build_invalid_schema_reject => build("x402-split-build-invalid-schema-reject", set_extra("splits", json!({"payTo":X402_OTHER_PAY_TO,"amount":"250"})), Some(RejectCode::InvalidChallenge));
    x402_split_build_v0_packet_limit_reject => build("x402-split-build-v0-packet-limit-reject", maximal_ata_input(0), Some(RejectCode::InvalidPayload));
    x402_split_build_v1_nine_atas => build("x402-split-build-v1-nine-atas", maximal_ata_input(1), None);
    x402_split_build_zero_reject => build("x402-split-build-zero-reject", split_field("amount", json!("0")), Some(RejectCode::InvalidChallenge));
    x402_split_build_leading_zero_reject => build("x402-split-build-leading-zero-reject", split_field("amount", json!("0250")), Some(RejectCode::InvalidChallenge));
    x402_split_build_negative_reject => build("x402-split-build-negative-reject", split_field("amount", json!("-1")), Some(RejectCode::InvalidChallenge));
    x402_split_build_fraction_reject => build("x402-split-build-fraction-reject", split_field("amount", json!("1.5")), Some(RejectCode::InvalidChallenge));
    x402_split_build_numeric_amount_reject => build("x402-split-build-numeric-amount-reject", split_field("amount", json!(250)), Some(RejectCode::InvalidChallenge));
    x402_split_build_overflow_reject => build("x402-split-build-overflow-reject", split_field("amount", json!("18446744073709551616")), Some(RejectCode::InvalidChallenge));
    x402_split_build_no_remainder_reject => build("x402-split-build-no-remainder-reject", split_field("amount", json!("1000")), Some(RejectCode::SplitsExceedAmount));
    x402_split_build_excess_reject => build("x402-split-build-excess-reject", split_field("amount", json!("1001")), Some(RejectCode::SplitsExceedAmount));
    x402_split_build_duplicate_primary_reject => build("x402-split-build-duplicate-primary-reject", split_field("payTo", json!(X402_PAY_TO)), Some(RejectCode::InvalidChallenge));
    x402_split_build_duplicate_split_reject => build("x402-split-build-duplicate-split-reject", set_extra("splits", json!([{"payTo":X402_OTHER_PAY_TO,"amount":"100"},{"payTo":X402_OTHER_PAY_TO,"amount":"100"}])), Some(RejectCode::InvalidChallenge));
    x402_split_build_label_bytes_reject => build("x402-split-build-label-bytes-reject", split_field("memo", json!("é".repeat(284))), Some(RejectCode::InvalidChallenge));
    x402_split_build_non_boolean_ata_reject => build("x402-split-build-non-boolean-ata-reject", split_field("ataCreationRequired", json!("true")), Some(RejectCode::InvalidChallenge));
    x402_split_verify_accept => verify("x402-split-verify-accept", input(), None, None);
    x402_split_verify_ata_accept => verify("x402-split-verify-ata-accept", with_creation(), None, None);
    x402_split_verify_underpay_reject => verify("x402-split-verify-underpay-reject", input(), Some(Mutation::BumpAmount{transfer:1,delta:-1}), Some(RejectCode::AmountMismatch));
    x402_split_verify_split_overpay_reject => verify("x402-split-verify-split-overpay-reject", input(), Some(Mutation::OverPay{transfer:1,delta:1}), Some(RejectCode::AmountMismatch));
    x402_split_verify_missing_leg_reject => verify("x402-split-verify-missing-leg-reject", input(), Some(Mutation::DropTransfer{transfer:1}), Some(RejectCode::NoMatchingTransfer));
    x402_split_verify_extra_leg_reject => verify("x402-split-verify-extra-leg-reject", input(), Some(Mutation::ExtraTransfer{transfer:1}), Some(RejectCode::UnexpectedInstruction));
    x402_split_verify_wrong_recipient_reject => verify("x402-split-verify-wrong-recipient-reject", input(), Some(Mutation::SwapRecipient{transfer:1,owner:X402_PAY_TO}), Some(RejectCode::NoMatchingTransfer));
    x402_split_verify_unmarked_ata_reject => verify("x402-split-verify-unmarked-ata-reject", input(), Some(Mutation::AddCreateAta{owner:X402_OTHER_PAY_TO}), Some(RejectCode::UnexpectedInstruction));
    x402_split_verify_non_idempotent_ata_reject => verify("x402-split-verify-non-idempotent-ata-reject", with_creation(), Some(Mutation::EditCreateAta{index:0,edit:AtaEdit::NonIdempotent}), Some(RejectCode::UnexpectedInstruction));
    x402_split_verify_ata_address_reject => verify("x402-split-verify-ata-address-reject", with_creation(), Some(Mutation::EditCreateAta{index:0,edit:AtaEdit::Address{owner:X402_PAY_TO}}), Some(RejectCode::UnexpectedInstruction));
    x402_split_verify_mixed_authority_reject => verify("x402-split-verify-mixed-authority-reject", input(), Some(Mutation::SecondAuthority{transfer:1,seed:[31;32]}), Some(RejectCode::MixedFundingAuthority));
    x402_split_verify_client_funded_ata_reject => verify("x402-split-verify-client-funded-ata-reject", with_creation(), Some(Mutation::EditCreateAta{index:0,edit:AtaEdit::Payer(keys::CLIENT)}), Some(RejectCode::UnexpectedInstruction));
    x402_split_verify_wrong_ata_mint_reject => verify("x402-split-verify-wrong-ata-mint-reject", with_creation(), Some(Mutation::EditCreateAta{index:0,edit:AtaEdit::Mint(keys::OTHER_MINT)}), Some(RejectCode::UnexpectedInstruction));
    x402_split_verify_sponsor_recipient_ata_accept => verify("x402-split-verify-sponsor-recipient-ata-accept", {
        let mut base = with_creation(); base["x402Offer"]["extra"]["splits"][0]["payTo"] = json!(keys::X402_OFFER_FEE_PAYER); base
    }, None, None);
    x402_split_verify_primary_ata_without_splits_accept => {
        let mut base = set_extra("splits", json!([]));
        base["x402Offer"]["extra"]["ataCreationRequired"] = json!(true);
        base["x402SponsorCapabilities"]["maxSplits"] = json!(0);
        verify("x402-split-verify-primary-ata-without-splits-accept", base, None, None)
    };
    x402_split_verify_primary_ata_unsponsored_reject => {
        let mut base = set_extra("splits", json!([]));
        base["x402Offer"]["extra"]["ataCreationRequired"] = json!(true);
        base["x402SponsorCapabilities"] = json!({"maxSplits":0,"ataCreationSponsored":false});
        verify("x402-split-verify-primary-ata-unsponsored-reject", base, None, Some(RejectCode::UnexpectedInstruction))
    };
    x402_split_verify_unadvertised_reject => {
        let mut base = input(); base["x402SponsorCapabilities"]["maxSplits"] = json!(0);
        verify("x402-split-verify-unadvertised-reject", base, None, Some(RejectCode::TooManySplits))
    };
    x402_split_verify_unsponsored_ata_reject => {
        let mut base = with_creation(); base["x402SponsorCapabilities"]["ataCreationSponsored"] = json!(false);
        verify("x402-split-verify-unsponsored-ata-reject", base, None, Some(RejectCode::UnexpectedInstruction))
    };
}
