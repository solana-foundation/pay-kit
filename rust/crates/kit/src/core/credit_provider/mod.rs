//! Merchant-facing credit-provider policy, independent of payment protocols.
//!
//! Named providers are not raw payment-channel hook configurations. Selecting a
//! name never authorizes an arbitrary program or supplies issuer credentials.

use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;

pub mod x402wtf;

/// A recognized credit provider a merchant wants to accept alongside currency.
///
/// Recognition is not availability: validate the policy before starting payment
/// handlers. Coinflow has no registered issuer integration yet. `x402.wtf`
/// is available only through [`validate_credit_provider_for_intent`] on Solana
/// devnet, for an MPP v2 hooked session paid in USDC or another SPL mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CreditProvider {
    /// Reserved for the future reviewed Coinflow issuer integration.
    Coinflow,
    /// x402.wtf token-backed credits via V2 channel hooks ([`x402wtf`]).
    #[serde(rename = "x402wtf")]
    X402Wtf,
}

impl std::fmt::Display for CreditProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Coinflow => f.write_str("coinflow"),
            Self::X402Wtf => f.write_str("x402wtf"),
        }
    }
}

/// The payment intent a merchant is asking a credit provider to fund.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CreditIntent {
    /// An MPP session channel that commits V2 lifecycle hooks.
    MppV2Session,
    /// Any other intent. Always unavailable: a name does not imply a route.
    Unreviewed,
}

/// Network, intent, and mint facts a reviewed provider is checked against.
#[derive(Debug, Clone, Copy)]
pub struct CreditContext<'a> {
    pub network: &'a str,
    pub intent: CreditIntent,
    /// SPL token program the mint is custodied under. `None` is the classic
    /// SPL Token program.
    pub token_program: Option<&'a Pubkey>,
    /// `"USDC"` or the mint address the session will custody.
    pub currency: &'a str,
    pub mint: &'a Pubkey,
}

/// A selected provider cannot safely be offered by this SDK.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CreditProviderError {
    /// No reviewed issuer integration is registered for this provider.
    #[error(
        "credit provider {provider} is unavailable: no reviewed issuer integration is registered"
    )]
    Unavailable {
        /// The provider explicitly selected by the merchant.
        provider: CreditProvider,
    },
}

/// Validate merchant credit-provider policy before starting payment handlers.
///
/// Empty policy preserves stablecoin-only behavior. Without a network and an
/// intent every recognized provider is unavailable, including `x402wtf`: its
/// devnet session route is [`validate_credit_provider_for_intent`]. Never
/// silently discard an explicitly selected provider.
///
/// This protocol-neutral check is shared by application startup and payment
/// handlers. The gate calls it, so naming a provider there still fails closed.
pub fn validate_credit_providers(providers: &[CreditProvider]) -> Result<(), CreditProviderError> {
    providers.iter().try_for_each(|provider| match provider {
        CreditProvider::Coinflow | CreditProvider::X402Wtf => {
            Err(CreditProviderError::Unavailable {
                provider: *provider,
            })
        }
    })
}

/// Network- and intent-aware policy. `x402wtf` passes only for an MPP v2
/// hooked session on Solana devnet custodied by the classic SPL Token program
/// in USDC or another SPL mint. Mainnet, `mainnet-beta`, and every other
/// intent or token program fail closed as [`CreditProviderError::Unavailable`].
/// Coinflow never passes.
pub fn validate_credit_provider_for_intent(
    provider: CreditProvider,
    context: &CreditContext<'_>,
) -> Result<(), CreditProviderError> {
    let unavailable = || Err(CreditProviderError::Unavailable { provider });
    match provider {
        CreditProvider::Coinflow => unavailable(),
        CreditProvider::X402Wtf => {
            if context.intent != CreditIntent::MppV2Session {
                return unavailable();
            }
            if x402wtf::deployment(context.network).is_none() {
                return unavailable();
            }
            if !x402wtf::accepts_spl_mint(context.currency, context.mint, context.token_program) {
                return unavailable();
            }
            Ok(())
        }
    }
}

/// [`validate_credit_provider_for_intent`] over a merchant's selected list.
/// An empty list preserves stablecoin-only behavior. One unavailable provider
/// fails the whole policy.
pub fn validate_credit_providers_for_intent(
    providers: &[CreditProvider],
    context: &CreditContext<'_>,
) -> Result<(), CreditProviderError> {
    providers
        .iter()
        .try_for_each(|provider| validate_credit_provider_for_intent(*provider, context))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usdc_devnet() -> Pubkey {
        Pubkey::from_str_const(crate::core::mints::USDC_DEVNET)
    }

    fn spl() -> Pubkey {
        Pubkey::from_str_const(x402wtf::TOKEN_PROGRAM_ID)
    }

    fn ctx<'a>(
        network: &'a str,
        intent: CreditIntent,
        currency: &'a str,
        mint: &'a Pubkey,
        token_program: Option<&'a Pubkey>,
    ) -> CreditContext<'a> {
        CreditContext {
            network,
            intent,
            token_program,
            currency,
            mint,
        }
    }

    #[test]
    fn credit_provider_serde_uses_reviewed_lowercase_names() {
        assert_eq!(
            serde_json::to_string(&CreditProvider::Coinflow).unwrap(),
            "\"coinflow\""
        );
        assert_eq!(
            serde_json::from_str::<CreditProvider>("\"coinflow\"").unwrap(),
            CreditProvider::Coinflow
        );
        assert_eq!(
            serde_json::to_string(&CreditProvider::X402Wtf).unwrap(),
            "\"x402wtf\""
        );
        assert_eq!(
            serde_json::from_str::<CreditProvider>("\"x402wtf\"").unwrap(),
            CreditProvider::X402Wtf
        );
        assert_eq!(CreditProvider::X402Wtf.to_string(), "x402wtf");
        for name in [
            "\"Coinflow\"",
            "\"X402Wtf\"",
            "\"x402.wtf\"",
            "\"x402WTF\"",
            "\"unknown\"",
            "\"\"",
            "null",
        ] {
            assert!(
                serde_json::from_str::<CreditProvider>(name).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn credit_provider_policy_preserves_empty_default() {
        assert_eq!(validate_credit_providers(&[]), Ok(()));
        let mint = usdc_devnet();
        let token = spl();
        assert_eq!(
            validate_credit_providers_for_intent(
                &[],
                &ctx(
                    "devnet",
                    CreditIntent::MppV2Session,
                    "USDC",
                    &mint,
                    Some(&token)
                )
            ),
            Ok(())
        );
    }

    #[test]
    fn credit_provider_policy_fails_closed_for_coinflow() {
        let error = CreditProviderError::Unavailable {
            provider: CreditProvider::Coinflow,
        };
        assert_eq!(
            validate_credit_providers(&[CreditProvider::Coinflow]),
            Err(error.clone())
        );
        assert_eq!(
            validate_credit_providers(&[CreditProvider::Coinflow; 2]),
            Err(error.clone())
        );
        let mint = usdc_devnet();
        let token = spl();
        assert_eq!(
            validate_credit_provider_for_intent(
                CreditProvider::Coinflow,
                &ctx(
                    "devnet",
                    CreditIntent::MppV2Session,
                    "USDC",
                    &mint,
                    Some(&token)
                )
            ),
            Err(error)
        );
    }

    #[test]
    fn networkless_policy_fails_closed_for_x402wtf() {
        let error = CreditProviderError::Unavailable {
            provider: CreditProvider::X402Wtf,
        };
        assert_eq!(
            validate_credit_providers(&[CreditProvider::X402Wtf]),
            Err(error.clone())
        );
        assert_eq!(
            validate_credit_providers(&[CreditProvider::X402Wtf, CreditProvider::Coinflow]),
            Err(error)
        );
    }

    #[test]
    fn x402wtf_is_devnet_mpp_v2_spl_only() {
        let mint = usdc_devnet();
        let token = spl();
        let ok = ctx(
            "devnet",
            CreditIntent::MppV2Session,
            "USDC",
            &mint,
            Some(&token),
        );
        assert_eq!(
            validate_credit_provider_for_intent(CreditProvider::X402Wtf, &ok),
            Ok(())
        );
        assert_eq!(
            validate_credit_provider_for_intent(
                CreditProvider::X402Wtf,
                &ctx(
                    "solana:devnet",
                    CreditIntent::MppV2Session,
                    "USDC",
                    &mint,
                    Some(&token)
                )
            ),
            Ok(())
        );
        assert!(validate_credit_provider_for_intent(
            CreditProvider::X402Wtf,
            &ctx("devnet", CreditIntent::MppV2Session, "USDC", &mint, None)
        )
        .is_ok());

        let custom = Pubkey::new_from_array([9; 32]);
        assert!(validate_credit_provider_for_intent(
            CreditProvider::X402Wtf,
            &ctx(
                "devnet",
                CreditIntent::MppV2Session,
                &custom.to_string(),
                &custom,
                Some(&token)
            )
        )
        .is_ok());

        for network in [
            "mainnet",
            "mainnet-beta",
            "solana:mainnet",
            "solana:mainnet-beta",
            "localnet",
            "testnet",
            "Devnet",
            "",
        ] {
            assert_eq!(
                validate_credit_provider_for_intent(
                    CreditProvider::X402Wtf,
                    &ctx(
                        network,
                        CreditIntent::MppV2Session,
                        "USDC",
                        &mint,
                        Some(&token)
                    )
                ),
                Err(CreditProviderError::Unavailable {
                    provider: CreditProvider::X402Wtf
                }),
                "{network}"
            );
        }
        assert!(validate_credit_provider_for_intent(
            CreditProvider::X402Wtf,
            &ctx(
                "devnet",
                CreditIntent::Unreviewed,
                "USDC",
                &mint,
                Some(&token)
            )
        )
        .is_err());
        let token_2022 = Pubkey::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
        assert!(validate_credit_provider_for_intent(
            CreditProvider::X402Wtf,
            &ctx(
                "devnet",
                CreditIntent::MppV2Session,
                "USDC",
                &mint,
                Some(&token_2022)
            )
        )
        .is_err());
        let mainnet_usdc = Pubkey::from_str_const(crate::core::mints::USDC_MAINNET);
        assert!(validate_credit_provider_for_intent(
            CreditProvider::X402Wtf,
            &ctx(
                "devnet",
                CreditIntent::MppV2Session,
                "USDC",
                &mainnet_usdc,
                Some(&token)
            )
        )
        .is_err());
        assert!(validate_credit_provider_for_intent(
            CreditProvider::X402Wtf,
            &ctx(
                "mainnet-beta",
                CreditIntent::MppV2Session,
                "USDC",
                &mainnet_usdc,
                Some(&token)
            )
        )
        .is_err());
        assert!(validate_credit_providers_for_intent(
            &[CreditProvider::X402Wtf, CreditProvider::Coinflow],
            &ok
        )
        .is_err());
    }
}
