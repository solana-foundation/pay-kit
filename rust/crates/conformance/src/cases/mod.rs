//! The case registry, one module per suite.
//!
//! Every module declares its cases with [`registry!`], which generates the
//! module's `cases()` list AND one `#[test]` per case from the same entries,
//! so a case cannot exist without its positive-control test.

use serde_json::{json, Value};

use crate::keys;

pub mod canonical;
pub mod charge;
pub mod charge_policy;
pub mod charge_tx_versions;
pub mod session;
pub mod session_open_payer;
pub mod session_server;
pub mod session_tx_versions;
pub mod session_v2;
pub mod subscription;
pub mod x402_batch;
pub mod x402_exact;
pub mod x402_policy;
pub mod x402_splits;
pub mod x402_tx_versions;
pub mod x402_upto;

/// Why an accept is also conformant where pay-kit's sponsors refuse a
/// priority fee above 2,000 lamports (limit times price, RULINGS S6): the
/// x402 schemes bound each factor and leave a tighter total to the sponsor.
pub const SPONSOR_FEE_PRODUCT_POLICY: &str = "scheme_exact_svm.md §2.2.1 bounds the compute unit limit and the unit price separately (reference defaults 400,000 units and 5,000,000 micro-lamports per unit) and this transaction is within both; the 2,000 lamport cap on their product is pay-kit's stricter sponsor policy (§2.3: “Sponsors MAY introduce stricter limits but MUST NOT relax the §2.1 MUSTs.”), so a sponsor without it accepts (RULINGS S6).";

/// As [`SPONSOR_FEE_PRODUCT_POLICY`], for the payment-channel transactions an
/// upto or batch-settlement sponsor co-signs.
pub const CHANNEL_FEE_PRODUCT_POLICY: &str = "the upto and batch-settlement schemes cap the compute unit limit at 400,000 and the unit price at 5,000,000 micro-lamports (or a version-1 priorityFee at 5 lamports per unit) and this transaction is within them; the 2,000 lamport cap on the total fee is pay-kit's stricter local policy, which the schemes allow but do not require (upto: “A sponsor MAY apply a stricter local policy for compute-unit limit, compute-unit price, and required-signature count”; batch-settlement: “A sponsor MAY apply stricter local compute-unit, priority-fee, or required-signature caps”), so a sponsor without it accepts (RULINGS S6).";

/// `registry! { name => case_expr; ... }`: one constructor fn per case, the
/// module's `cases()`, and a positive-control `#[test]` per case that also
/// asserts the fn name equals the case id (dashes as underscores).
#[macro_export]
macro_rules! registry {
    ($($name:ident => $body:expr;)*) => {
        $(
            pub fn $name() -> $crate::case::Case {
                $body
            }
        )*

        pub fn cases() -> Vec<$crate::case::Case> {
            vec![$($name()),*]
        }

        #[cfg(test)]
        mod positive_control {
            $(
                #[test]
                fn $name() {
                    let case = super::$name();
                    assert_eq!(
                        case.id.test_name(),
                        stringify!($name),
                        "registry entry name must be the case id"
                    );
                    if let Err(error) = $crate::realize::realize_blocking(&case) {
                        panic!("{error}");
                    }
                }
            )*
        }
    };
}

/// Every case, in file then registry order.
pub fn all() -> Vec<crate::case::Case> {
    let mut out = Vec::new();
    out.extend(canonical::cases());
    out.extend(charge::cases());
    out.extend(charge_policy::cases());
    out.extend(session::cases());
    out.extend(x402_exact::cases());
    out.extend(x402_policy::cases());
    out.extend(x402_splits::cases());
    out.extend(x402_upto::cases());
    out.extend(x402_batch::cases());
    out.extend(subscription::cases());
    out.extend(charge_tx_versions::cases());
    out.extend(session_tx_versions::cases());
    out.extend(session_server::cases());
    out.extend(session_open_payer::cases());
    out.extend(session_v2::cases());
    out.extend(x402_tx_versions::cases());
    out
}

/// The client key as the vectors encode it.
pub fn client_secret() -> Value {
    keys::secret_json(keys::CLIENT_SEED)
}

/// `rpcFixtures.mints` entry list.
pub fn mints(entries: &[(&str, &str, u8)]) -> Value {
    let mut mints = serde_json::Map::new();
    for (mint, owner, decimals) in entries {
        mints.insert(
            (*mint).to_string(),
            json!({ "owner": owner, "decimals": decimals }),
        );
    }
    Value::Object(mints)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn ids_are_unique_and_files_known() {
        let mut ids = BTreeSet::new();
        for case in all() {
            assert!(ids.insert(case.id.to_string()), "duplicate id {}", case.id);
            assert!(
                case.file.ends_with(".json") && !case.file.contains('/'),
                "{}",
                case.file
            );
        }
    }

    #[test]
    fn every_case_maps_a_known_requirement() {
        let root = crate::repo_root();
        let mut known = BTreeSet::new();
        for name in [
            "mpp",
            "x402",
            "mpp-solana",
            "mpp-txv1",
            "x402-txv1",
            "mpp-v2",
        ] {
            let raw =
                std::fs::read_to_string(root.join(format!("harness/requirements/{name}.toml")))
                    .unwrap();
            let file: crate::reqlint::RequirementsFile = toml::from_str(&raw).unwrap();
            known.extend(file.requirements.into_iter().map(|r| r.id));
        }
        for case in all() {
            assert!(
                !case.requirements.is_empty(),
                "{} maps no requirement",
                case.id
            );
            for req in &case.requirements {
                assert!(
                    known.contains(req.as_str()),
                    "{} cites unknown requirement {}",
                    case.id,
                    req.as_str()
                );
            }
        }
    }
}
