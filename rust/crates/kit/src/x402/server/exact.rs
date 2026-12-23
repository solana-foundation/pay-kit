use std::sync::Arc;

use solana_commitment_config::CommitmentConfig;
use solana_keychain::TransactionSigner;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_transaction::versioned::VersionedTransaction;
use std::str::FromStr;

use crate::core::store::{ConsumedSignatures, MemoryStore, PendingClaim, Store};
use crate::core::tx::{TxV1Mode, TxVersion};
use crate::x402::server::CurrencyConfig;
use crate::x402::{
    error::Error,
    protocol::schemes::exact::{
        caip2_network_for_cluster, cluster_for_caip2_network, default_rpc_url, fetch_transaction,
        payment_identifier_advertisement, verify_transaction_details, PaymentConfig,
        PaymentIdentifierId, PaymentProof, PaymentRequiredEnvelope, PaymentRequirements,
        PaymentSignatureEnvelope, ResourceInfo, EXACT_SCHEME, PAYMENT_IDENTIFIER_EXTENSION,
    },
    PAYMENT_REQUIRED_HEADER, PAYMENT_SIGNATURE_HEADER, X402_VERSION_V1, X402_VERSION_V2,
};

/// Server configuration for Solana x402 `exact`.
#[derive(Debug, Clone)]
pub struct Config {
    pub recipient: String,
    /// Non-empty universe of currencies this server offers and accepts. `[0]`
    /// is the primary/default currency used when a route option does not
    /// specify a per-option currency override. Each entry yields one advertised
    /// `accepts[]` option; the Tier-2 backstop in `verify_pinned_fields` checks
    /// that the matched route requirement's currency is one of these.
    pub currencies: Vec<CurrencyConfig>,
    pub network: String,
    pub rpc_url: Option<String>,
    pub resource: String,
    pub description: Option<String>,
    pub max_age: Option<u64>,
    /// Address of the facilitator that will co-sign as fee payer. When
    /// `Some`, every requirement built by `exact_requirements*` is
    /// automatically enhanced with `fee_payer: true` and
    /// `fee_payer_key: <this>` — mirrors the canonical x402 SVM scheme's
    /// `enhancePaymentRequirements`. Build the 402 envelope and rebuild
    /// the route's expected requirements at verify time go through the
    /// same path, so structural deepEqual matching is stable.
    pub fee_payer_key: Option<String>,
    /// Whether 402 responses advertise the `payment-identifier` extension and
    /// whether verification requires a client id.
    pub payment_identifier: PaymentIdentifierPolicy,
}

/// How a route uses the x402 `payment-identifier` extension.
///
/// See `specs/extensions/payment_identifier.md`: the server advertises the
/// extension with `info.required`, and a required route answers a payload
/// without a valid id (16-128 characters of `[A-Za-z0-9_-]`) with 400.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PaymentIdentifierPolicy {
    /// Do not advertise the extension; ids sent anyway are ignored.
    #[default]
    NotAdvertised,
    /// Advertise with `required: false`. An id is optional, but one that is
    /// present must be well formed.
    Optional,
    /// Advertise with `required: true` and reject a payload without a valid id
    /// ([`Error::PaymentIdentifierRequired`], HTTP 400).
    Required,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            recipient: String::new(),
            currencies: vec![CurrencyConfig {
                currency: "USDC".to_string(),
                decimals: 6,
                token_program: None,
            }],
            network: "mainnet-beta".to_string(),
            rpc_url: None,
            resource: String::new(),
            description: None,
            max_age: None,
            fee_payer_key: None,
            payment_identifier: PaymentIdentifierPolicy::NotAdvertised,
        }
    }
}

/// Options for generating an `exact` payment requirement.
#[derive(Debug, Clone, Default)]
pub struct ExactOptions<'a> {
    pub description: Option<&'a str>,
    pub resource: Option<&'a str>,
    pub max_age: Option<u64>,
    /// On-chain memo (`extra.memo`) the client stamps on the transfer. When
    /// unset the client falls back to a random 16-byte nonce; set it (e.g. to
    /// the endpoint resource) for a stable, human-meaningful settlement memo.
    /// The verifier requires the tx memo to equal this exactly.
    pub memo: Option<&'a str>,
}

/// One payment option offered by a multi-currency route.
///
/// Mirrors the canonical x402 TS `buildPaymentRequirementsFromOptions` shape:
/// a route can advertise multiple currency/amount pairs, and the client
/// picks one to pay in. Combine with [`X402::process_payment_with_options`]
/// to verify a credential against the offered set.
#[derive(Debug, Clone)]
pub struct PaymentOption<'a> {
    /// Human-decimal amount in the option's currency (e.g. `"1.0"`).
    pub amount: &'a str,
    /// Override `Config.currency` for this option. Falls back to
    /// `Config.currency` when `None`.
    pub currency: Option<&'a str>,
    /// Override `Config.decimals` for this option (required when overriding
    /// `currency` if the new currency uses different decimals).
    pub decimals: Option<u8>,
    /// Override `Config.token_program` for this option.
    pub token_program: Option<&'a str>,
    /// Per-option presentation/binding fields (description, resource,
    /// max_age) — same as [`ExactOptions`].
    pub extra: ExactOptions<'a>,
}

impl<'a> PaymentOption<'a> {
    /// Construct the simplest possible option: just an amount, using the
    /// X402 instance's default currency/decimals.
    pub fn new(amount: &'a str) -> Self {
        Self {
            amount,
            currency: None,
            decimals: None,
            token_program: None,
            extra: ExactOptions::default(),
        }
    }
}

/// Parsed and validated x402 payment proof for the Solana `exact` scheme.
#[derive(Debug)]
pub enum VerifiedExactPayment {
    Transaction(VersionedTransaction),
    Signature(String),
}

/// Server-side payment handler for Solana x402.
#[derive(Clone)]
pub struct X402 {
    split_policy: crate::x402::exact::SplitPolicy,
    rpc: Arc<RpcClient>,
    /// Transaction message versions accepted and advertised; see `core::tx`.
    accepted_versions: Vec<TxVersion>,
    /// The facilitator's `transactionVersions`, copied verbatim into every
    /// offer's `extra` (§1.5); `None` advertises `accepted_versions`.
    advertised_versions: Option<Vec<TxVersion>>,
    config: Config,
    /// Optional shared cache of a recent blockhash, refreshed out of band, so
    /// challenge issuance avoids a per-challenge RPC round-trip. `None` ⇒ fetch
    /// directly (prior behaviour).
    blockhash_cache: Option<crate::core::blockhash::BlockhashCache>,
    /// Settled payment signatures, so one payment grants one use.
    replay_store: Arc<dyn Store>,
}

impl X402 {
    pub fn new(config: Config) -> Result<Self, Error> {
        if config.recipient.is_empty() {
            return Err(Error::Other("recipient is required".into()));
        }
        if config.currencies.is_empty() {
            return Err(Error::Other("at least one currency is required".into()));
        }
        Pubkey::from_str(&config.recipient)
            .map_err(|e| Error::Other(format!("Invalid recipient pubkey: {e}")))?;
        for currency in &config.currencies {
            crate::x402::exact::try_resolve_stablecoin_mint(
                &currency.currency,
                Some(&config.network),
            )?;
        }

        let rpc_url = config
            .rpc_url
            .clone()
            .unwrap_or_else(|| default_rpc_url(&config.network).to_string());

        // `confirmed`, not the default `finalized`: settlement (and blockhash/
        // simulate) shouldn't block ~13s waiting for finalization — confirmed
        // is the settled point. Mirrors the MPP charge path.
        let rpc = Arc::new(RpcClient::new_with_commitment(
            rpc_url,
            CommitmentConfig::confirmed(),
        ));
        Ok(Self {
            split_policy: crate::x402::exact::SplitPolicy::default(),
            // Version 0 only until the host opts in with `with_tx_v1`; no RPC call here.
            accepted_versions: vec![TxVersion::V0],
            advertised_versions: None,
            rpc,
            config,
            blockhash_cache: None,
            replay_store: Arc::new(MemoryStore::new()),
        })
    }

    /// Configure the sponsor's advertised split and ATA-rent commitments.
    pub fn with_split_policy(
        mut self,
        policy: crate::x402::exact::SplitPolicy,
    ) -> Result<Self, Error> {
        self.split_policy = policy.validate()?;
        Ok(self)
    }

    /// Split capability keys for the matching `/supported` kind.
    pub fn split_supported_extra(&self) -> Result<serde_json::Value, Error> {
        self.split_policy.supported_extra()
    }

    /// Record settled payment signatures in `store` instead of process memory.
    /// Replicas serving the same routes must share one store, or a payment
    /// settled on one replica can be presented again on another.
    pub fn with_store(mut self, store: Arc<dyn Store>) -> Self {
        self.replay_store = store;
        self
    }

    /// Choose whether version-1 transactions are accepted and advertised. The
    /// default probes the `enable_tx_v1` gate once at construction.
    pub fn with_tx_v1(mut self, mode: TxV1Mode) -> Self {
        self.accepted_versions = mode.resolve(&self.rpc);
        self.advertised_versions = None;
        self
    }

    /// Accept exactly the facilitator's `transactionVersions` and advertise
    /// that value unchanged. scheme_exact_svm.md §1.5: “the server MUST copy
    /// that value into PaymentRequirements.extra.transactionVersions”, so a
    /// facilitator's `[0]` or `[1, 0, 1]` reaches the client (and comes back
    /// in its `accepted`) as written. The accepted set is the value read as a
    /// set (RULINGS T1). An empty list accepts nothing and is refused.
    pub fn with_transaction_versions(mut self, versions: Vec<TxVersion>) -> Result<Self, Error> {
        if versions.is_empty() {
            return Err(Error::Other(
                "transactionVersions must name at least one version".into(),
            ));
        }
        let mut accepted = versions.clone();
        accepted.sort();
        accepted.dedup();
        self.accepted_versions = accepted;
        self.advertised_versions = Some(versions);
        Ok(self)
    }

    /// Attach a shared blockhash cache (refreshed by a background task) so
    /// challenge issuance embeds a recent blockhash without a per-challenge RPC
    /// fetch. Falls back to a direct fetch when the cache is empty or stale.
    pub fn with_blockhash_cache(mut self, cache: crate::core::blockhash::BlockhashCache) -> Self {
        self.blockhash_cache = Some(cache);
        self
    }

    pub fn recipient(&self) -> &str {
        &self.config.recipient
    }

    /// The primary/default currency descriptor (`currencies[0]`). The
    /// constructor rejects an empty list, so this never panics.
    fn primary_currency(&self) -> &CurrencyConfig {
        &self.config.currencies[0]
    }

    pub fn currency(&self) -> &str {
        &self.primary_currency().currency
    }

    pub fn decimals(&self) -> u8 {
        self.primary_currency().decimals
    }

    pub fn network(&self) -> &str {
        &self.config.network
    }

    pub fn rpc_url(&self) -> String {
        self.config
            .rpc_url
            .clone()
            .unwrap_or_else(|| default_rpc_url(&self.config.network).to_string())
    }

    /// The `extensions` object 402 responses carry, per
    /// [`Config::payment_identifier`]. `None` when nothing is advertised.
    pub fn advertised_extensions(&self) -> Option<serde_json::Value> {
        let required = match self.config.payment_identifier {
            PaymentIdentifierPolicy::NotAdvertised => return None,
            PaymentIdentifierPolicy::Optional => false,
            PaymentIdentifierPolicy::Required => true,
        };
        let mut extensions = serde_json::Map::new();
        extensions.insert(
            PAYMENT_IDENTIFIER_EXTENSION.to_string(),
            payment_identifier_advertisement(required),
        );
        Some(serde_json::Value::Object(extensions))
    }

    /// Enforce [`Config::payment_identifier`] on a credential. Returns the
    /// validated id when one was sent and the route advertises the extension.
    fn check_payment_identifier(
        &self,
        envelope: &PaymentSignatureEnvelope,
    ) -> Result<Option<PaymentIdentifierId>, Error> {
        match (
            self.config.payment_identifier,
            envelope.payment_identifier_id(),
        ) {
            (PaymentIdentifierPolicy::NotAdvertised, _) => Ok(None),
            (PaymentIdentifierPolicy::Required, None) => Err(Error::PaymentIdentifierRequired(
                "this route requires extensions[\"payment-identifier\"].info.id".into(),
            )),
            (PaymentIdentifierPolicy::Optional, None) => Ok(None),
            (_, Some(id)) => PaymentIdentifierId::parse(id).map(Some),
        }
    }

    pub fn exact(&self, amount: &str) -> Result<PaymentRequiredEnvelope, Error> {
        self.exact_with_options(amount, ExactOptions::default())
    }

    pub fn exact_with_options(
        &self,
        amount: &str,
        options: ExactOptions<'_>,
    ) -> Result<PaymentRequiredEnvelope, Error> {
        // Fan out one `accepts[]` entry per configured currency so the client
        // can pick any of them. A single-element `currencies` yields exactly
        // one accept (today's single-currency behaviour); a multi-element list
        // advertises every accepted currency. Mirrors
        // `exact_with_payment_options` but driven by `Config.currencies` rather
        // than an explicit options list, so the gateway path
        // (`payment_required_header` → here) advertises every accepted currency.
        let currencies = &self.config.currencies;
        let blockhash_hint = self.recent_blockhash_hint();
        let mut accepts = Vec::with_capacity(currencies.len());
        for cc in currencies {
            let mut requirements = self.exact_requirements_for_currency(cc, amount, &options)?;
            if let Some(hint) = blockhash_hint.as_ref() {
                Self::embed_recent_blockhash(&mut requirements, hint);
            }
            accepts.push(requirements);
        }
        let resource = accepts[0].resource_info();
        Ok(PaymentRequiredEnvelope {
            x402_version: X402_VERSION_V2,
            resource,
            accepts,
            error: None,
            extensions: self.advertised_extensions(),
        })
    }

    /// Build requirements for a configured [`CurrencyConfig`] at the route's
    /// amount, resolving mint, decimals, and token program independently from
    /// the currency symbol (the descriptor's `token_program` override wins).
    fn exact_requirements_for_currency(
        &self,
        cc: &CurrencyConfig,
        amount: &str,
        options: &ExactOptions<'_>,
    ) -> Result<PaymentRequirements, Error> {
        self.exact_requirements_for_option(&PaymentOption {
            amount,
            currency: Some(cc.currency.as_str()),
            decimals: Some(cc.decimals),
            token_program: cc.token_program.as_deref(),
            extra: options.clone(),
        })
    }

    /// Embed a recent blockhash in the 402 *challenge* so the client can build
    /// its transaction without its own RPC round-trip and against the same RPC
    /// that will settle it (the client reads it in `client/exact`). Mirrors
    /// x402-foundation/x402#2693.
    ///
    /// Challenge-only and best-effort: only when an RPC is configured, omitted
    /// on RPC failure (the client fetches its own), and never applied to the
    /// verify-time rebuild — `verify_envelope_payload` strips these fields from
    /// the structural match since they are transient build hints, not pinned
    /// binding fields.
    ///
    /// On the Surfpool sandbox this also lets a localnet client recognize the
    /// surfnet fork: the embedded blockhash carries the `SURFNETxSAFEHASH`
    /// sentinel the client keys on, regardless of the wire CAIP-2 network.
    fn recent_blockhash_hint(&self) -> Option<crate::core::blockhash::CachedBlockhash> {
        // Prefer the shared cache (refreshed out of band) to avoid a blocking
        // RPC round-trip per challenge; fall back to a direct fetch. Skip
        // entirely when neither a cached entry nor an RPC URL is available.
        if let Some(cached) = self.blockhash_cache.as_ref().and_then(|c| c.get()) {
            return Some(cached);
        }
        self.config.rpc_url.as_ref()?;
        // One `getLatestBlockhash` call: its response context carries the slot
        // too. `exact` itself never embeds the slot, but the shared hint type
        // carries it (upto's `recentSlot`), so the hint stays uniformly
        // populated at no extra RPC cost.
        crate::core::blockhash::fetch_blockhash_with_slot(&self.rpc, self.rpc.commitment()).ok()
    }

    fn embed_recent_blockhash(
        requirements: &mut PaymentRequirements,
        hint: &crate::core::blockhash::CachedBlockhash,
    ) {
        requirements.recent_blockhash = Some(hint.blockhash.clone());
        let extra = requirements
            .extra
            .get_or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if let Some(obj) = extra.as_object_mut() {
            obj.insert(
                "lastValidBlockHeight".to_string(),
                serde_json::Value::String(hint.last_valid_block_height.to_string()),
            );
        }
    }

    pub fn exact_requirements(
        &self,
        amount: &str,
        options: ExactOptions<'_>,
    ) -> Result<PaymentRequirements, Error> {
        self.exact_requirements_for_option(&PaymentOption {
            amount,
            currency: None,
            decimals: None,
            token_program: None,
            extra: options,
        })
    }

    /// Build requirements for one specific payment option. Used by the
    /// multi-currency entry [`X402::exact_with_payment_options`] and
    /// [`X402::process_payment_with_options`].
    pub fn exact_requirements_for_option(
        &self,
        option: &PaymentOption<'_>,
    ) -> Result<PaymentRequirements, Error> {
        let primary = self.primary_currency();
        let currency = option.currency.unwrap_or(primary.currency.as_str());
        let decimals = option.decimals.unwrap_or(primary.decimals);
        // The primary currency's `token_program` override only applies when the
        // option doesn't supply its own currency. When an option supplies a
        // different currency, fall back to None and let
        // `PaymentConfig::to_requirements` derive the correct token program
        // (TOKEN vs TOKEN_2022) from the per-option currency symbol.
        let token_program = option.token_program.map(str::to_string).or_else(|| {
            if option.currency.is_some() {
                None
            } else {
                primary.token_program.clone()
            }
        });

        let base_units = parse_units(option.amount, decimals)?;
        let cluster = cluster_for_caip2_network(&self.config.network)
            .map(|_| self.config.network.as_str())
            .unwrap_or(self.config.network.as_str());

        let payment_config = PaymentConfig {
            recipient: self.config.recipient.clone(),
            cluster: cluster.to_string(),
            rpc_url: self.config.rpc_url.clone(),
            currency: currency.to_string(),
            decimals: Some(decimals),
            token_program,
            amount: base_units,
            resource: option
                .extra
                .resource
                .map(str::to_string)
                .unwrap_or_else(|| self.config.resource.clone()),
            description: option
                .extra
                .description
                .map(str::to_string)
                .or_else(|| self.config.description.clone()),
            max_age: option.extra.max_age.or(self.config.max_age),
        };

        let mut requirements = payment_config.to_requirements();
        // x402-specification-v2.md: `asset` is the token contract address,
        // and scheme_exact_svm.md: "`asset`: The public key of the token
        // mint." A configured symbol goes on the wire as its mint, so a
        // client never has to resolve a ticker (native SOL stays "SOL").
        if let Some(mint) =
            crate::x402::exact::try_resolve_stablecoin_mint(currency, Some(cluster))?
        {
            requirements.currency = mint.to_string();
        }
        requirements.network = caip2_network_for_cluster(cluster).to_string();
        requirements.cluster = Some(cluster.to_string());
        // Apply the facilitator-fee-payer enhancement so the 402 envelope
        // and the verify-time rebuild produce structurally identical
        // requirements (no extra post-processing required by the caller).
        if let Some(key) = &self.config.fee_payer_key {
            requirements.fee_payer = Some(true);
            requirements.fee_payer_key = Some(key.clone());
        }
        requirements.transaction_versions = self
            .advertised_versions
            .clone()
            .or_else(|| crate::core::tx::advertised(&self.accepted_versions));
        // Stable settlement memo (`extra.memo`): the client stamps it on the
        // transfer and the verifier requires an exact match. Without it the
        // client uses a random nonce.
        if let Some(memo) = option.extra.memo {
            let extra = requirements
                .extra
                .get_or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            if let Some(obj) = extra.as_object_mut() {
                obj.insert(
                    "memo".to_string(),
                    serde_json::Value::String(memo.to_string()),
                );
            }
        }
        Ok(requirements)
    }

    /// Build a route with absolute split carve-outs and explicit primary ATA authorization.
    /// The sponsor must opt in with [`Self::with_split_policy`] before issuing it.
    pub fn exact_requirements_with_splits(
        &self,
        amount: &str,
        options: ExactOptions<'_>,
        splits: &[crate::x402::exact::ExactSplit],
        ata_creation_required: bool,
    ) -> Result<PaymentRequirements, Error> {
        let mut requirements = self.exact_requirements(amount, options)?;
        let extra = requirements
            .extra
            .get_or_insert_with(|| serde_json::json!({}));
        extra["splits"] =
            serde_json::to_value(splits).map_err(|error| Error::Other(error.to_string()))?;
        extra["ataCreationRequired"] = serde_json::json!(ata_creation_required);
        crate::x402::exact::validate_split_policy(&requirements, self.split_policy)?;
        if crate::x402::exact::uses_split_terms(&requirements) {
            if crate::x402::exact::is_native_sol(&requirements.currency) {
                return Err(Error::Other(
                    "invalid_exact_svm_splits_invalid: SPL asset required".into(),
                ));
            }
            if requirements.fee_payer_key.is_none() {
                return Err(Error::Other(
                    "split_ata_creation_not_authorized: missing fee payer".into(),
                ));
            }
        }
        Ok(requirements)
    }

    /// Build a 402 envelope advertising multiple payment options.
    ///
    /// The client picks one option, echoes its `accepted` shape, and submits
    /// a credential. Use [`X402::process_payment_with_options`] (with the
    /// same options list) to verify.
    pub fn exact_with_payment_options(
        &self,
        options: &[PaymentOption<'_>],
    ) -> Result<PaymentRequiredEnvelope, Error> {
        if options.is_empty() {
            return Err(Error::Other(
                "at least one payment option is required".into(),
            ));
        }
        let mut accepts = Vec::with_capacity(options.len());
        let blockhash_hint = self.recent_blockhash_hint();
        for option in options {
            let mut requirements = self.exact_requirements_for_option(option)?;
            if let Some(hint) = blockhash_hint.as_ref() {
                Self::embed_recent_blockhash(&mut requirements, hint);
            }
            accepts.push(requirements);
        }
        let resource = accepts[0].resource_info();
        Ok(PaymentRequiredEnvelope {
            x402_version: X402_VERSION_V2,
            resource,
            accepts,
            error: None,
            extensions: self.advertised_extensions(),
        })
    }

    pub fn payment_required_header(
        &self,
        amount: &str,
        options: ExactOptions<'_>,
    ) -> Result<(String, String), Error> {
        let envelope = self.exact_with_options(amount, options)?;
        let json = serde_json::to_string(&envelope)
            .map_err(|e| Error::InvalidPaymentRequired(e.to_string()))?;
        Ok((
            PAYMENT_REQUIRED_HEADER.to_string(),
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, json.as_bytes()),
        ))
    }

    pub fn parse_payment_signature(&self, header: &str) -> Result<PaymentSignatureEnvelope, Error> {
        let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, header)
            .map_err(|e| Error::InvalidPaymentRequired(e.to_string()))?;
        let envelope: PaymentSignatureEnvelope = serde_json::from_slice(&decoded)
            .map_err(|e| Error::InvalidPaymentRequired(e.to_string()))?;

        let expected_network = caip2_network_for_cluster(&self.config.network);

        match envelope.x402_version {
            X402_VERSION_V1 => {
                let scheme = envelope.scheme.as_deref().unwrap_or_default();
                if scheme != EXACT_SCHEME {
                    return Err(Error::InvalidPayloadType(scheme.to_string()));
                }
                let network = envelope.network.as_deref().unwrap_or_default();
                if caip2_network_for_cluster(network) != expected_network {
                    return Err(Error::Other(format!(
                        "Network mismatch: expected {expected_network}, got {network}"
                    )));
                }
            }
            X402_VERSION_V2 => {
                let accepted = envelope
                    .accepted
                    .as_ref()
                    .ok_or_else(|| Error::InvalidPaymentRequired("missing accepted".to_string()))?;
                let requirements: PaymentRequirements = serde_json::from_value(accepted.clone())
                    .map_err(|e| Error::InvalidPaymentRequired(e.to_string()))?;
                if requirements.network != expected_network {
                    return Err(Error::Other(format!(
                        "Network mismatch: expected {expected_network}, got {}",
                        requirements.network
                    )));
                }
            }
            other => {
                return Err(Error::InvalidPaymentRequired(format!(
                    "Unsupported x402 version: {other}"
                )));
            }
        }

        Ok(envelope)
    }

    /// Verify a payment-signature header for a route configured with the
    /// given amount and options.
    ///
    /// This is the convenience entry point: it builds the route's expected
    /// requirements from `(amount, options)`, then verifies the credential
    /// against them. The safe path is also the easy path — the developer
    /// can never forget to thread the route's amount through verification.
    ///
    /// For advanced cases (custom `extra` fields, post-processed requirements,
    /// pre-built requirements that should not be reconstructed), use
    /// [`X402::verify_payment_signature_for_requirements`] directly.
    pub async fn process_payment(
        &self,
        header: &str,
        amount: &str,
        options: ExactOptions<'_>,
    ) -> Result<VerifiedExactPayment, Error> {
        // Build the requirement for each configured currency and verify the
        // credential against whichever it matches, exactly like
        // `process_payment_with_options`. Mirrors the fan-out in
        // `exact_with_options` so the verify path accepts any advertised
        // currency. A single-element `currencies` yields a single available
        // requirement (today's single-currency behaviour).
        let currencies = &self.config.currencies;
        let mut available = Vec::with_capacity(currencies.len());
        for cc in currencies {
            available.push(self.exact_requirements_for_currency(cc, amount, &options)?);
        }
        let envelope = self.parse_payment_signature(header)?;
        let matched = self.find_matching_requirement(&available, &envelope)?;
        // Clone so the borrow on `available` ends before the async call.
        let matched = matched.clone();
        self.verify_envelope_payload(envelope, &matched).await
    }

    /// Verify a credential against a multi-option route.
    ///
    /// Builds the requirements for each offered option, then finds the one
    /// the credential's `accepted` matches structurally (canonical x402 v2
    /// `findMatchingRequirements` deepEqual semantics). On match, settles
    /// using the matched option's requirements.
    ///
    /// `Config.currencies` should list every currency in `options` — Tier-2
    /// enforces it as a defense-in-depth backstop against miswired routes that
    /// offer currencies the server isn't actually configured for.
    pub async fn process_payment_with_options(
        &self,
        header: &str,
        options: &[PaymentOption<'_>],
    ) -> Result<VerifiedExactPayment, Error> {
        if options.is_empty() {
            return Err(Error::Other(
                "at least one payment option is required".into(),
            ));
        }
        let mut available = Vec::with_capacity(options.len());
        for option in options {
            available.push(self.exact_requirements_for_option(option)?);
        }
        let envelope = self.parse_payment_signature(header)?;
        let matched = self.find_matching_requirement(&available, &envelope)?;
        // Clone so the borrow on `available` ends before the async call.
        let matched = matched.clone();
        self.verify_envelope_payload(envelope, &matched).await
    }

    fn find_matching_requirement<'r>(
        &self,
        available: &'r [PaymentRequirements],
        envelope: &PaymentSignatureEnvelope,
    ) -> Result<&'r PaymentRequirements, Error> {
        match envelope.x402_version {
            X402_VERSION_V2 => {
                let accepted = envelope.accepted.as_ref().ok_or_else(|| {
                    Error::InvalidPaymentRequired("v2 envelope missing accepted".into())
                })?;
                // Round-trip the credential's accepted through the typed
                // PaymentRequirements so both sides are normalized via the
                // same Serialize impl, then compare canonical JSON values.
                let accepted_requirements: PaymentRequirements =
                    serde_json::from_value(accepted.clone())
                        .map_err(|e| Error::InvalidPaymentRequired(e.to_string()))?;
                let mut accepted_json = serde_json::to_value(&accepted_requirements)
                    .map_err(|e| Error::Other(format!("Failed to serialize accepted: {e}")))?;
                // `recentBlockhash` / `lastValidBlockHeight` are transient build
                // hints the server embeds in the *challenge* (#2693) and the
                // client echoes back in `accepted`, but the verify-time option
                // rebuild omits them. Strip them from both sides so a
                // hint-carrying credential still matches its offered option —
                // mirrors the structural backstop in `verify_envelope_payload`.
                strip_blockhash_hints(&mut accepted_json);
                available
                    .iter()
                    .find(|requirement| {
                        serde_json::to_value(requirement)
                            .map(|mut json| {
                                strip_blockhash_hints(&mut json);
                                drop_hints_not_echoed(&mut json, &accepted_json);
                                json == accepted_json
                            })
                            .unwrap_or(false)
                    })
                    .ok_or(Error::AcceptedMismatch)
            }
            X402_VERSION_V1 => {
                // v1 has no per-option `accepted` — the envelope only commits
                // to a scheme + network. Every offered option for this server
                // is on the same network and scheme, so v1 multi-option means
                // "the credential accepts any of these"; pick the first.
                available
                    .first()
                    .ok_or_else(|| Error::Other("at least one payment option is required".into()))
            }
            other => Err(Error::InvalidPaymentRequired(format!(
                "Unsupported x402 version: {other}"
            ))),
        }
    }

    /// Verify a payment-signature header against the route's expected
    /// requirements.
    ///
    /// `requirements` MUST come from the resource being gated — typically by
    /// calling [`X402::exact_requirements`] with the route's amount, or via
    /// the [`X402::process_payment`] convenience method. Callers must not
    /// derive `requirements` from the credential itself: x402 has no
    /// HMAC-bound challenge id, so the credential's `accepted` field is
    /// fully attacker-controlled. Trusting it would let any submitted
    /// payment (including a $0 transferChecked) satisfy any route.
    pub async fn verify_payment_signature_for_requirements(
        &self,
        header: &str,
        requirements: &PaymentRequirements,
    ) -> Result<VerifiedExactPayment, Error> {
        let envelope = self.parse_payment_signature(header)?;
        self.verify_envelope_payload(envelope, requirements).await
    }

    pub fn payment_signature_header_name(&self) -> &'static str {
        PAYMENT_SIGNATURE_HEADER
    }

    /// Settle a verified `exact` payment on-chain and return the settlement
    /// signature.
    ///
    /// `process_payment` only *verifies* the client's credential (structure,
    /// network, recipient, amount) — it does not move funds. The caller MUST
    /// settle before serving the resource:
    /// - `Transaction` proof (pull): the sponsor (`fee_payer`) co-signs the
    ///   still-empty fee-payer slot, then the transaction is simulated and
    ///   broadcast + confirmed. The confirmed signature is returned.
    /// - `Signature` proof (push): already on-chain — returned as-is.
    ///
    /// Either way the settled signature is consumed: settling the same payment
    /// again fails, so one payment authorizes one request.
    pub async fn settle_exact(
        &self,
        verified: VerifiedExactPayment,
        fee_payer: &dyn TransactionSigner,
    ) -> Result<String, Error> {
        let mut tx = match verified {
            VerifiedExactPayment::Signature(signature) => {
                self.consume_signature(&signature).await?;
                return Ok(signature);
            }
            VerifiedExactPayment::Transaction(tx) => tx,
        };

        let configured_fee_payer = self.config.fee_payer_key.as_deref().ok_or_else(|| {
            Error::Other("fee_payer_key must be configured before exact settlement".into())
        })?;
        let expected_fee_payer = Pubkey::from_str(configured_fee_payer).map_err(|error| {
            Error::Other(format!("invalid configured fee payer pubkey: {error}"))
        })?;
        crate::core::signing::cosign_versioned_fee_payer(fee_payer, &expected_fee_payer, &mut tx)
            .await?;

        // Claim before broadcasting so concurrent submissions of one
        // transaction cannot both confirm and both be served. The claim stays
        // pending until the outcome is known; only a confirmed landing turns
        // it into a consumed signature, and only once.
        let signature = tx
            .signatures
            .first()
            .ok_or_else(|| Error::Other("transaction has no signatures".into()))?
            .to_string();
        let ledger = self.consumed_signatures();
        let store_err = |e: crate::core::store::StoreError| {
            Error::Other(format!("x402 replay store error: {e}"))
        };
        use crate::core::rpc::{BroadcastFailure, PriorBroadcast};
        let prior = match ledger.claim_pending(&signature).await.map_err(store_err)? {
            PendingClaim::Fresh => PriorBroadcast::None,
            // This same transaction (same bytes, same fee-payer signature)
            // whose earlier outcome was unknown. Re-broadcasting it is safe:
            // one signature lands at most once. The earlier send may have
            // reached a node, so a refusal now is no proof it never will.
            PendingClaim::ResumePending => PriorBroadcast::Possible,
            PendingClaim::Consumed => return Err(Error::SignatureConsumed),
        };

        // Broadcast + confirm, relying on the node's preflight simulation
        // (skip_preflight stays off) instead of a separate simulate round-trip.
        // Preflight still rejects a bad tx before it lands, and on failure the
        // returned error carries the simulation error and program logs, so the
        // diagnostics that the explicit simulate used to surface survive.
        match crate::core::rpc::send_and_confirm_settlement(&self.rpc, &tx, prior) {
            Ok(crate::core::rpc::Settled::Confirmed(confirmed)) => {
                if ledger.confirm(&signature).await.map_err(store_err)? {
                    Ok(confirmed.to_string())
                } else {
                    Err(Error::SignatureConsumed)
                }
            }
            // Landed before this server ever sent it: the payment was settled
            // elsewhere (another server or a lost record) and is consumed.
            Ok(crate::core::rpc::Settled::AlreadyLanded(_)) => {
                ledger.confirm(&signature).await.map_err(store_err)?;
                Err(Error::SignatureConsumed)
            }
            Err(
                failure @ (BroadcastFailure::NotLanded(_) | BroadcastFailure::FailedOnChain(_)),
            ) => {
                // Definitively unsettled: these bytes moved nothing and never
                // will, so the payer may retry.
                if let Err(release) = ledger.release_pending(&signature).await {
                    tracing::warn!(error = %release, "failed to release unsettled x402 payment");
                }
                Err(Error::Rpc(format!(
                    "exact settlement broadcast failed: {failure}"
                )))
            }
            Err(failure @ BroadcastFailure::Unknown(_)) => {
                // It may still land: keep the claim so neither this payment
                // nor a fresh challenge settles twice for one request.
                Err(Error::SettlementPending(format!(
                    "transaction {signature} {failure}; retry the same payment, do not pay again"
                )))
            }
        }
    }

    /// The ledger shared with MPP charge, so a payment settled through either
    /// protocol cannot authorize a second request through the other.
    fn consumed_signatures(&self) -> ConsumedSignatures {
        ConsumedSignatures::new(self.replay_store.clone())
    }

    /// Atomically mark a payment signature as used.
    pub(crate) async fn consume_signature(&self, signature: &str) -> Result<(), Error> {
        let inserted = self
            .consumed_signatures()
            .claim(signature)
            .await
            .map_err(|e| Error::Other(format!("x402 replay store error: {e}")))?;
        if inserted {
            Ok(())
        } else {
            Err(Error::SignatureConsumed)
        }
    }

    async fn verify_envelope_payload(
        &self,
        envelope: PaymentSignatureEnvelope,
        requirements: &PaymentRequirements,
    ) -> Result<VerifiedExactPayment, Error> {
        // Tier-2 pinned-field check.
        //
        // Confirms that the route's `requirements` haven't drifted from the
        // X402 instance's pinned config (e.g. a route accidentally constructs
        // requirements for a different recipient or the wrong network).
        // Defense in depth: even with a correct caller, this catches misuse
        // before a transaction is broadcast against the wrong destination.
        self.verify_pinned_fields(requirements)?;
        if crate::x402::exact::uses_split_terms(requirements) {
            crate::x402::exact::validate_split_policy(requirements, self.split_policy)?;
        }
        self.check_payment_identifier(&envelope)?;

        if let Some(accepted) = &envelope.accepted {
            let accepted_requirements: PaymentRequirements =
                serde_json::from_value(accepted.clone())
                    .map_err(|e| Error::InvalidPaymentRequired(e.to_string()))?;
            // The credential echoes the requirements it claims to be paying
            // for. We compare against the *route's* requirements (passed in
            // by the caller) — never the other way around — so a credential
            // that lies about its `accepted` is rejected before settlement.
            //
            // Targeted field checks first (give actionable error messages),
            // then a structural deepEqual backstop catches drift on any
            // field we haven't enumerated. Mirrors the canonical x402 TS
            // resource server's `findMatchingRequirements` deepEqual gate.
            if accepted_requirements.network != requirements.network {
                return Err(Error::Other(format!(
                    "Network mismatch: expected {}, got {}",
                    requirements.network, accepted_requirements.network
                )));
            }
            if accepted_requirements.amount != requirements.amount {
                return Err(Error::Other(format!(
                    "Amount mismatch: expected {}, got {}",
                    requirements.amount, accepted_requirements.amount
                )));
            }
            if accepted_requirements.recipient != requirements.recipient {
                return Err(Error::Other(
                    "Recipient mismatch: credential claims a different recipient".into(),
                ));
            }
            if accepted_requirements.currency != requirements.currency {
                return Err(Error::Other(format!(
                    "Currency mismatch: expected {}, got {}",
                    requirements.currency, accepted_requirements.currency
                )));
            }

            // Structural backstop. After the targeted checks above pass, any
            // remaining drift between credential's accepted and route's
            // requirements (description, max_age, extra, fee_payer_key,
            // resource, decimals, token_program, …) is a binding mismatch
            // by protocol. Compared via JSON values so unknown future
            // fields are covered automatically.
            let mut accepted_json = serde_json::to_value(&accepted_requirements)
                .map_err(|e| Error::Other(format!("Failed to serialize accepted: {e}")))?;
            let mut route_json = serde_json::to_value(requirements)
                .map_err(|e| Error::Other(format!("Failed to serialize requirements: {e}")))?;
            // `recentBlockhash` / `lastValidBlockHeight` are transient client
            // build hints the server embeds in the *challenge* (#2693), not
            // pinned binding fields: the challenge carries them but the
            // verify-time rebuild (`exact_requirements`) does not, so exclude
            // them from the structural match. The transaction's actual blockhash
            // is validated separately (`check_network_blockhash` + on-chain).
            strip_blockhash_hints(&mut accepted_json);
            strip_blockhash_hints(&mut route_json);
            drop_hints_not_echoed(&mut route_json, &accepted_json);
            if accepted_json != route_json {
                return Err(Error::Other(
                    "Credential's accepted requirements do not structurally match this route's expected requirements".into(),
                ));
            }
        }

        // Fail closed on a resource-bound route: whatever the credential
        // omits, the binding must still hold.
        verify_resource_binding(
            envelope.x402_version,
            envelope.resource.as_ref(),
            requirements,
        )?;

        match envelope.payload {
            PaymentProof::Transaction { transaction } => {
                let decoded =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, transaction)
                        .map_err(|e| Error::Other(format!("Invalid transaction payload: {e}")))?;
                let tx = crate::core::tx::decode_bytes(&decoded)
                    .map_err(|e| Error::Other(format!("Invalid transaction payload: {e}")))?;
                crate::core::tx::check_envelope(&tx, &self.accepted_versions)
                    .map_err(|e| Error::Other(format!("Invalid transaction payload: {e}")))?;

                // Reject up-front if the client signed against the wrong
                // network (e.g. localnet keypair pointed at a mainnet
                // server). Cheaper and clearer than letting broadcast fail.
                //
                // Skip when the server's RPC is loopback: the check exists
                // to catch "production server saw a Surfpool-localnet
                // keypair", which is impossible to even encounter when the
                // server itself is talking to a local simulator (e.g. CI/
                // harness runs against Surfpool on 127.0.0.1).
                if !is_loopback_rpc(&self.rpc_url()) {
                    check_network_blockhash(
                        &self.config.network,
                        &tx.message.recent_blockhash().to_string(),
                    )?;
                }

                let managed_signers = managed_signers_for_requirements(requirements)?;
                crate::x402::exact::verify_exact_versioned_transaction_with_policy(
                    &tx,
                    requirements,
                    &managed_signers,
                    self.split_policy,
                )?;
                // The client's signature verifies over this message before
                // the sponsor co-signs, claims or sends it (RULINGS SIG1);
                // the sponsor's slot is still empty.
                crate::core::tx::require_presigned(&tx, managed_signers.first())
                    .map_err(|e| Error::Other(format!("Invalid transaction payload: {e}")))?;
                Ok(VerifiedExactPayment::Transaction(tx))
            }
            PaymentProof::Signature { signature } => {
                let tx = fetch_transaction(&self.rpc, &signature)?;
                crate::core::tx::check_reported_version(
                    tx.transaction.version.as_ref(),
                    &self.accepted_versions,
                )
                .map_err(|e| Error::Other(format!("Invalid transaction: {e}")))?;
                verify_transaction_details(&tx, requirements)?;
                crate::x402::protocol::schemes::exact::verify_transaction_age(
                    &tx,
                    requirements,
                    unix_now(),
                )?;
                Ok(VerifiedExactPayment::Signature(signature))
            }
        }
    }

    /// Tier-2 pinned-field check.
    ///
    /// Compares the route's expected `requirements` against the X402
    /// instance's pinned configuration. A miswired route (e.g. one that
    /// hand-builds `PaymentRequirements` and accidentally drops the wrong
    /// recipient address) cannot accept a payment to a destination the
    /// server isn't actually configured for.
    fn verify_pinned_fields(&self, requirements: &PaymentRequirements) -> Result<(), Error> {
        let expected_network = caip2_network_for_cluster(&self.config.network);
        if requirements.network != expected_network {
            return Err(Error::Other(format!(
                "Requirements network {} does not match server-configured network {}",
                requirements.network, expected_network
            )));
        }
        if requirements.recipient != self.config.recipient {
            return Err(Error::Other(
                "Requirements recipient does not match server-configured recipient".into(),
            ));
        }
        if !self.is_accepted_currency(&requirements.currency) {
            return Err(Error::Other(format!(
                "Requirements currency {} is not in this server's accepted-currency list",
                requirements.currency
            )));
        }
        // Token program is only pinned in single-currency mode, and only when
        // that currency carries an explicit `token_program` override.
        // Multi-currency setups vary token program per currency and rely on the
        // per-option requirement to carry the correct one.
        if self.config.currencies.len() == 1 {
            if let (Some(server_token_program), Some(req_token_program)) = (
                &self.primary_currency().token_program,
                &requirements.token_program,
            ) {
                if req_token_program != server_token_program {
                    return Err(Error::Other(
                        "Requirements token program does not match server-configured token program"
                            .into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// True if `currency` is one of the symbols this X402 instance is
    /// configured to accept (`Config.currencies`).
    /// A configured symbol is advertised as its mint on this cluster, so a
    /// requirement matches a configured currency by symbol or by that mint.
    fn is_accepted_currency(&self, currency: &str) -> bool {
        let cluster = cluster_for_caip2_network(&self.config.network)
            .map(|_| self.config.network.as_str())
            .unwrap_or(self.config.network.as_str());
        self.config.currencies.iter().any(|c| {
            c.currency == currency
                || crate::x402::exact::resolve_stablecoin_mint(&c.currency, Some(cluster))
                    == Some(currency)
        })
    }
}

/// Surfpool localnet validators stamp every blockhash with this prefix so
/// servers configured for any non-`localnet` cluster can detect a
/// wrong-RPC client mistake before broadcast.
pub const SURFPOOL_BLOCKHASH_PREFIX: &str = "SURFNETxSAFEHASH";

/// Network slug for Solana's local validator. The only network for which
/// a Surfpool-prefixed blockhash is valid.
pub const LOCALNET_NETWORK: &str = "localnet";

/// Pure check: rejects a credential if the signed blockhash carries the
/// Surfpool prefix and the server is configured for any network other
/// than `localnet`.
///
/// Returns `Ok(())` in every other case — a non-Surfpool blockhash is
/// undetectable as wrong-cluster from the slug alone, so we let the
/// downstream broadcast handle it.
pub fn check_network_blockhash(network: &str, blockhash_b58: &str) -> Result<(), Error> {
    if !blockhash_b58.starts_with(SURFPOOL_BLOCKHASH_PREFIX) {
        return Ok(());
    }
    if network == LOCALNET_NETWORK {
        return Ok(());
    }
    Err(Error::WrongNetwork {
        expected: network.to_string(),
        received: LOCALNET_NETWORK.to_string(),
    })
}

/// Returns true if the URL points at a loopback host (`127.0.0.1`, `::1`,
/// or `localhost`). Used to disable the wrong-cluster anti-mistake check
/// when the server is provably running against a local simulator (Surfpool,
/// solana-test-validator, etc.).
fn is_loopback_rpc(rpc_url: &str) -> bool {
    let stripped = rpc_url
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_start_matches("ws://")
        .trim_start_matches("wss://");
    let host_and_rest = stripped.split('/').next().unwrap_or("");
    // Strip port. IPv6 hosts are bracketed: `[::1]:8899`.
    let host = if let Some(rest) = host_and_rest.strip_prefix('[') {
        rest.split_once(']').map(|(h, _)| h).unwrap_or(rest)
    } else {
        host_and_rest.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "0.0.0.0")
}

/// Remove the server-provided build hints (`recentBlockhash` /
/// `lastValidBlockHeight`, #2693) from a serialized requirements value so the
/// verify-time match ignores them — they're present in the challenge the client
/// echoes but absent from the verify-time rebuild.
///
/// `recentBlockhash` is stripped at both the top level and inside `extra`: the
/// canonical `Serialize` routes it into `extra`, but a credential whose raw
/// `accepted` is passed through verbatim (see `PaymentRequirements::accepted`)
/// can carry it at the top level, so both must be cleared for matching to hold.
/// `extra` keys this server adds to its offers that are not exact-scheme
/// fields: the spec's `extra` carries `feePayer`, `memo`, `recentBlockhash`
/// and `lastValidBlockHeight`, and decimals come from the mint. A client that
/// builds `accepted` from the spec fields alone may leave these out.
const NON_SPEC_EXTRA_HINTS: &[&str] = &["decimals", "tokenProgram", "transactionVersions"];

/// Remove from the route side every non-spec hint the credential's `accepted`
/// does not carry, so a spec-shaped `accepted` still matches. Verification
/// always uses the route's own values, and a hint the credential does echo
/// must still equal the route's.
fn drop_hints_not_echoed(route: &mut serde_json::Value, accepted: &serde_json::Value) {
    let echoed = accepted.get("extra").and_then(|e| e.as_object());
    if let Some(extra) = route.get_mut("extra").and_then(|e| e.as_object_mut()) {
        for key in NON_SPEC_EXTRA_HINTS {
            if !echoed.is_some_and(|echoed| echoed.contains_key(*key)) {
                extra.remove(*key);
            }
        }
    }
}

fn strip_blockhash_hints(value: &mut serde_json::Value) {
    if let Some(obj) = value.as_object_mut() {
        obj.remove("recentBlockhash");
    }
    if let Some(extra) = value.get_mut("extra").and_then(|e| e.as_object_mut()) {
        extra.remove("recentBlockhash");
        extra.remove("lastValidBlockHeight");
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Bind a credential to a resource-bound route, failing closed.
///
/// The canonical `accepted` object carries no resource, so a v2 credential
/// names its route only through `resource`: it must be present and equal.
/// A v1 credential has no resource on the wire at all, so it is bound only by
/// the memo its signed transaction carries (`extra.memo`, which the
/// transaction verifier then requires); a resource-bound route without one
/// cannot bind it and refuses it. Neither field is signed, which is why the
/// memo, not the resource, is what ties the payment to the route.
fn verify_resource_binding(
    x402_version: u64,
    presented: Option<&ResourceInfo>,
    requirements: &PaymentRequirements,
) -> Result<(), Error> {
    let Some(expected) = requirements
        .resource_info()
        .filter(|resource| !resource.url.is_empty())
    else {
        return Ok(());
    };
    if x402_version != X402_VERSION_V2 {
        let memo_bound = requirements
            .extra
            .as_ref()
            .and_then(|extra| extra.get("memo"))
            .and_then(|memo| memo.as_str())
            .is_some_and(|memo| !memo.is_empty());
        return if memo_bound {
            Ok(())
        } else {
            Err(Error::Other(format!(
                "Resource binding missing: a v1 credential cannot name {}, and the route sets no memo",
                expected.url
            )))
        };
    }
    match presented {
        Some(resource) if resource.url == expected.url => Ok(()),
        Some(resource) => Err(Error::Other(format!(
            "Resource mismatch: expected {}, got {}",
            expected.url, resource.url
        ))),
        None => Err(Error::Other(format!(
            "Resource binding missing: expected {}",
            expected.url
        ))),
    }
}

fn managed_signers_for_requirements(
    requirements: &PaymentRequirements,
) -> Result<Vec<Pubkey>, Error> {
    requirements
        .fee_payer_key
        .as_deref()
        .map(|fee_payer| {
            Pubkey::from_str(fee_payer)
                .map(|key| vec![key])
                .map_err(|e| Error::Other(format!("Invalid fee payer: {e}")))
        })
        .unwrap_or_else(|| Ok(Vec::new()))
}

/// Convert a human-readable amount to base units.
///
/// Delegates to [`crate::core::parse_units`] — the audited shared
/// implementation used by both protocol crates — mapping its error into this
/// crate's error type.
pub(crate) fn parse_units(amount: &str, decimals: u8) -> Result<String, Error> {
    crate::core::parse_units(amount, decimals).map_err(Into::into)
}

/// Fixtures shared by the exact server and gate tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::x402::protocol::schemes::exact::{programs, resolve_stablecoin_mint};
    use solana_hash::Hash;
    use solana_instruction::{AccountMeta, Instruction};

    pub(crate) fn ata(owner: &Pubkey, mint: &Pubkey, token_program: &Pubkey) -> Pubkey {
        Pubkey::find_program_address(
            &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
            &Pubkey::from_str(programs::ASSOCIATED_TOKEN_PROGRAM).unwrap(),
        )
        .0
    }

    /// The `transferChecked` an honest client builds for `requirements`.
    pub(crate) fn transfer_checked(
        requirements: &PaymentRequirements,
        owner: &Pubkey,
        amount: u64,
        decimals: u8,
    ) -> Instruction {
        let mint = Pubkey::from_str(
            resolve_stablecoin_mint(&requirements.currency, requirements.cluster.as_deref())
                .unwrap(),
        )
        .unwrap();
        let token_program = Pubkey::from_str(
            requirements
                .token_program
                .as_deref()
                .unwrap_or(programs::TOKEN_PROGRAM),
        )
        .unwrap();
        let recipient = Pubkey::from_str(&requirements.recipient).unwrap();
        let mut data = vec![12u8];
        data.extend_from_slice(&amount.to_le_bytes());
        data.push(decimals);
        Instruction {
            program_id: token_program,
            accounts: vec![
                AccountMeta::new(ata(owner, &mint, &token_program), false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new(ata(&recipient, &mint, &token_program), false),
                AccountMeta::new_readonly(*owner, true),
            ],
            data,
        }
    }

    /// A canonical, unsigned exact transaction paying `requirements` from `owner`.
    pub(crate) fn exact_transaction(
        requirements: &PaymentRequirements,
        owner: &Pubkey,
        fee_payer: &Pubkey,
    ) -> VersionedTransaction {
        let amount = requirements.amount.parse().unwrap();
        let decimals = requirements.decimals.unwrap_or(6);
        let mut instructions = vec![transfer_checked(requirements, owner, amount, decimals)];
        // An honest client stamps the seller's `extra.memo` on the transfer.
        if let Some(memo) = requirements
            .extra
            .as_ref()
            .and_then(|extra| extra.get("memo"))
            .and_then(|memo| memo.as_str())
        {
            instructions.push(Instruction {
                program_id: Pubkey::from_str(programs::MEMO_PROGRAM).unwrap(),
                accounts: vec![],
                data: memo.as_bytes().to_vec(),
            });
        }
        let mut tx = crate::core::tx::build_unsigned(
            TxVersion::V0,
            fee_payer,
            &instructions,
            Hash::new_unique(),
            Some(&crate::core::tx::ComputeBudget::new(20_000, 1)),
        )
        .unwrap();
        sign_as_test_client(&mut tx);
        tx
    }

    fn test_client_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[42; 32])
    }

    /// A client whose slot [`exact_transaction`] signs, as an honest client
    /// does: the server verifies it before co-signing (RULINGS SIG1).
    pub(crate) fn test_client() -> Pubkey {
        Pubkey::new_from_array(test_client_key().verifying_key().to_bytes())
    }

    /// Sign the test client's slot, if it is a required signer.
    pub(crate) fn sign_as_test_client(tx: &mut VersionedTransaction) {
        use ed25519_dalek::Signer;
        let client = test_client();
        let required = usize::from(tx.message.header().num_required_signatures);
        if let Some(index) = tx
            .message
            .static_account_keys()
            .iter()
            .take(required)
            .position(|key| *key == client)
        {
            let signature = test_client_key().sign(&tx.message.serialize());
            tx.signatures[index] = solana_signature::Signature::from(signature.to_bytes());
        }
    }

    /// Wrap a transaction proof in a v2 `PAYMENT-SIGNATURE` header.
    pub(crate) fn transaction_header(
        requirements: &PaymentRequirements,
        resource: Option<ResourceInfo>,
        tx: &VersionedTransaction,
    ) -> String {
        envelope_header(
            requirements,
            resource,
            PaymentProof::Transaction {
                transaction: crate::core::tx::encode(tx).unwrap(),
            },
        )
    }

    /// Swap the server's RPC for a mock.
    pub(crate) fn with_rpc(mut x402: X402, rpc: RpcClient) -> X402 {
        x402.rpc = Arc::new(rpc);
        x402
    }

    /// A mock RPC whose `getTransaction` answers each entry of `transactions`
    /// in turn.
    pub(crate) fn mock_rpc_with_transactions(transactions: &[serde_json::Value]) -> RpcClient {
        let mocks = transactions
            .iter()
            .map(|tx| {
                (
                    solana_rpc_client_api::request::RpcRequest::GetTransaction,
                    tx.clone(),
                )
            })
            .collect();
        RpcClient::new_mock_with_mocks_map("succeeds", mocks)
    }

    /// `getTransaction` (jsonParsed) result for a confirmed `transferChecked`
    /// paying `requirements` from `owner`.
    pub(crate) fn confirmed_transfer(
        requirements: &PaymentRequirements,
        owner: &Pubkey,
        amount: u64,
        decimals: u8,
        block_time: Option<i64>,
    ) -> serde_json::Value {
        let ix = transfer_checked(requirements, owner, amount, decimals);
        let key = |index: usize| ix.accounts[index].pubkey.to_string();
        serde_json::json!({
            "slot": 7,
            "blockTime": block_time,
            "version": 0,
            "transaction": {
                "signatures": [solana_signature::Signature::from([3u8; 64]).to_string()],
                "message": {
                    "accountKeys": [
                        { "pubkey": owner.to_string(), "writable": true, "signer": true, "source": "transaction" },
                        { "pubkey": ix.program_id.to_string(), "writable": false, "signer": false, "source": "transaction" }
                    ],
                    "recentBlockhash": Hash::new_unique().to_string(),
                    "instructions": [{
                        "program": "spl-token",
                        "programId": ix.program_id.to_string(),
                        "parsed": {
                            "type": "transferChecked",
                            "info": {
                                "source": key(0),
                                "mint": key(1),
                                "destination": key(2),
                                "authority": key(3),
                                "tokenAmount": {
                                    "amount": amount.to_string(),
                                    "decimals": decimals,
                                    "uiAmountString": "0"
                                }
                            }
                        },
                        "stackHeight": null
                    }]
                }
            },
            "meta": {
                "err": null,
                "status": { "Ok": null },
                "fee": 5000,
                "preBalances": [],
                "postBalances": [],
                "innerInstructions": [],
                "logMessages": [],
                "preTokenBalances": [],
                "postTokenBalances": [],
                "rewards": []
            }
        })
    }

    pub(crate) fn signature_header(requirements: &PaymentRequirements, signature: &str) -> String {
        envelope_header(
            requirements,
            requirements.resource_info(),
            PaymentProof::Signature {
                signature: signature.to_string(),
            },
        )
    }

    pub(crate) fn envelope_header(
        requirements: &PaymentRequirements,
        resource: Option<ResourceInfo>,
        payload: PaymentProof,
    ) -> String {
        let envelope = PaymentSignatureEnvelope {
            scheme: None,
            network: None,
            x402_version: X402_VERSION_V2,
            accepted: Some(requirements.to_accepted_value()),
            resource,
            payload,
            extensions: None,
        };
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::x402::{
        protocol::schemes::exact::{
            PaymentProof, PaymentSignatureEnvelope, EXACT_SCHEME, SOLANA_DEVNET,
        },
        X402_VERSION_V1, X402_VERSION_V2,
    };
    use solana_hash::Hash;
    use solana_message::Message;
    use solana_pubkey::Pubkey;
    use solana_system_interface::instruction as system_instruction;
    use solana_transaction::versioned::VersionedTransaction;
    use solana_transaction::Transaction;

    fn config() -> Config {
        Config {
            recipient: "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY".to_string(),
            currencies: vec![CurrencyConfig {
                currency: "USDC".to_string(),
                decimals: 6,
                token_program: None,
            }],
            network: "devnet".to_string(),
            rpc_url: Some("http://localhost:8899".to_string()),
            resource: "/fortune".to_string(),
            description: Some("Fortune".to_string()),
            max_age: Some(60),
            fee_payer_key: None,
            payment_identifier: PaymentIdentifierPolicy::NotAdvertised,
        }
    }

    /// Build a `Config` like `config()` but offering the given currency symbols
    /// (each 6 decimals, program derived from the symbol).
    fn multi_currency_config(symbols: &[&str]) -> Config {
        Config {
            currencies: symbols
                .iter()
                .map(|s| CurrencyConfig {
                    currency: s.to_string(),
                    decimals: 6,
                    token_program: None,
                })
                .collect(),
            ..config()
        }
    }

    #[test]
    fn usdtest_mainnet_config_is_rejected() {
        let mut config = multi_currency_config(&["USDtest"]);
        config.network = "mainnet-beta".to_string();

        let error = match X402::new(config) {
            Ok(_) => panic!("USDtest must not be accepted on mainnet"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("USDtest is devnet-only"));
    }

    fn memory_signer(seed: u8) -> Box<dyn TransactionSigner> {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let mut keypair = [0u8; 64];
        keypair[..32].copy_from_slice(signing_key.as_bytes());
        keypair[32..].copy_from_slice(signing_key.verifying_key().as_bytes());
        Box::new(solana_keychain::MemorySigner::from_bytes(&keypair).expect("valid keypair"))
    }

    #[tokio::test]
    async fn settle_exact_rejects_a_signer_that_differs_from_the_configured_sponsor() {
        let fee_payer = memory_signer(7);
        let mut server_config = config();
        server_config.fee_payer_key = Some(Pubkey::new_unique().to_string());
        let x402 = X402::new(server_config).unwrap();

        let recipient = Pubkey::new_unique();
        let message = Message::new_with_blockhash(
            &[system_instruction::transfer(
                &fee_payer.pubkey(),
                &recipient,
                1,
            )],
            Some(&fee_payer.pubkey()),
            &Hash::new_unique(),
        );
        let tx = VersionedTransaction::from(Transaction::new_unsigned(message));

        let err = x402
            .settle_exact(VerifiedExactPayment::Transaction(tx), fee_payer.as_ref())
            .await
            .expect_err("a signer other than the configured sponsor must be rejected");

        assert!(err
            .to_string()
            .contains("fee payer signer does not match the expected fee payer"));
    }

    #[test]
    fn exact_builds_payment_required_envelope() {
        let x402 = X402::new(config()).unwrap();
        let envelope = x402.exact("1.25").unwrap();
        let req = &envelope.accepts[0];

        assert_eq!(envelope.x402_version, X402_VERSION_V2);
        assert_eq!(
            envelope.resource.as_ref().map(|r| r.url.as_str()),
            Some("/fortune")
        );
        assert_eq!(req.amount, "1250000");
        assert_eq!(req.currency, crate::core::mints::USDC_DEVNET);
        assert_eq!(req.network, SOLANA_DEVNET);
        assert_eq!(req.resource, "/fortune");
    }

    #[test]
    fn constructor_and_accessors_work() {
        let cfg = config();
        let x402 = X402::new(cfg.clone()).unwrap();
        assert_eq!(x402.recipient(), cfg.recipient);
        assert_eq!(x402.currency(), cfg.currencies[0].currency);
        assert_eq!(x402.decimals(), cfg.currencies[0].decimals);
        assert_eq!(x402.network(), cfg.network);
        assert_eq!(x402.rpc_url(), cfg.rpc_url.unwrap());
    }

    #[test]
    fn constructor_rejects_invalid_recipient() {
        let mut cfg = config();
        cfg.recipient = "bad-recipient".to_string();
        assert!(X402::new(cfg).is_err());
    }

    #[test]
    fn exact_with_options_overrides_defaults() {
        let x402 = X402::new(config()).unwrap();
        let envelope = x402
            .exact_with_options(
                "2.0",
                ExactOptions {
                    description: Some("Override"),
                    resource: Some("/override"),
                    max_age: Some(120),
                    memo: None,
                },
            )
            .unwrap();
        let req = &envelope.accepts[0];
        assert_eq!(req.amount, "2000000");
        assert_eq!(req.description.as_deref(), Some("Override"));
        assert_eq!(req.resource, "/override");
        assert_eq!(req.max_age, Some(120));
    }

    #[test]
    fn exact_rejects_invalid_amounts() {
        let x402 = X402::new(config()).unwrap();
        assert!(x402.exact("").is_err());
        assert!(x402.exact("-1").is_err());
        assert!(x402.exact("abc").is_err());
        assert!(x402.exact("1.0000001").is_err());
    }

    #[test]
    fn exact_header_is_base64_json() {
        let x402 = X402::new(config()).unwrap();
        let (name, value) = x402
            .payment_required_header("0.5", ExactOptions::default())
            .unwrap();
        assert_eq!(name, PAYMENT_REQUIRED_HEADER);

        let decoded =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, value).unwrap();
        let envelope: PaymentRequiredEnvelope = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(envelope.accepts[0].amount, "500000");
    }

    #[test]
    fn parse_units_handles_edges() {
        assert_eq!(parse_units("0", 6).unwrap(), "0");
        assert_eq!(parse_units("1", 6).unwrap(), "1000000");
        assert_eq!(parse_units("1.5", 6).unwrap(), "1500000");
        assert_eq!(parse_units("0.000001", 6).unwrap(), "1");
        assert!(parse_units("1.2.3", 6).is_err());
        assert!(parse_units("-1", 6).is_err());
        assert!(parse_units("1.0000001", 6).is_err());
    }

    #[test]
    fn parse_payment_header_checks_scheme_and_network() {
        let x402 = X402::new(config()).unwrap();
        let envelope = PaymentSignatureEnvelope {
            scheme: Some(EXACT_SCHEME.to_string()),
            network: Some(SOLANA_DEVNET.to_string()),
            x402_version: X402_VERSION_V1,
            accepted: None,
            resource: None,
            payload: PaymentProof::Signature {
                signature: "sig".to_string(),
            },
            extensions: None,
        };
        let header = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        );

        let parsed = x402.parse_payment_signature(&header).unwrap();
        assert_eq!(parsed.scheme.as_deref(), Some(EXACT_SCHEME));
        assert_eq!(
            x402.payment_signature_header_name(),
            PAYMENT_SIGNATURE_HEADER
        );
    }

    #[test]
    fn parse_payment_signature_rejects_invalid_inputs() {
        let x402 = X402::new(config()).unwrap();
        assert!(x402.parse_payment_signature("%%%").is_err());

        let bad_json =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"not-json");
        assert!(x402.parse_payment_signature(&bad_json).is_err());

        let wrong_scheme = PaymentSignatureEnvelope {
            scheme: Some("session".to_string()),
            network: Some(SOLANA_DEVNET.to_string()),
            x402_version: X402_VERSION_V1,
            accepted: None,
            resource: None,
            payload: PaymentProof::Signature {
                signature: "sig".to_string(),
            },
            extensions: None,
        };
        let wrong_scheme = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&wrong_scheme).unwrap(),
        );
        assert!(x402.parse_payment_signature(&wrong_scheme).is_err());
    }

    #[tokio::test]
    async fn verify_transaction_header_rejects_non_exact_transaction() {
        let x402 = X402::new(config()).unwrap();
        let payer = test_client();
        let recipient = Pubkey::new_unique();
        let ix = system_instruction::transfer(&payer, &recipient, 1000);
        let message =
            Message::new_with_blockhash(&[ix], Some(&payer), &Hash::new_from_array([9u8; 32]));
        let tx = Transaction::new_unsigned(message);
        let envelope = PaymentSignatureEnvelope {
            scheme: Some(EXACT_SCHEME.to_string()),
            network: Some(SOLANA_DEVNET.to_string()),
            x402_version: X402_VERSION_V1,
            accepted: None,
            resource: None,
            payload: PaymentProof::Transaction {
                transaction: base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    bincode::serialize(&VersionedTransaction::from(tx)).unwrap(),
                ),
            },
            extensions: None,
        };
        let header = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        );

        let requirements = x402
            .exact_requirements("0", ExactOptions::default())
            .unwrap();
        assert!(x402
            .verify_payment_signature_for_requirements(&header, &requirements)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn verify_payment_signature_rejects_invalid_transaction_payload() {
        let x402 = X402::new(config()).unwrap();
        let envelope = PaymentSignatureEnvelope {
            scheme: Some(EXACT_SCHEME.to_string()),
            network: Some(SOLANA_DEVNET.to_string()),
            x402_version: X402_VERSION_V1,
            accepted: None,
            resource: None,
            payload: PaymentProof::Transaction {
                transaction: "%%%".to_string(),
            },
            extensions: None,
        };
        let header = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        );
        let requirements = x402
            .exact_requirements("0", ExactOptions::default())
            .unwrap();
        assert!(x402
            .verify_payment_signature_for_requirements(&header, &requirements)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn verify_payment_signature_rejects_invalid_signature_before_rpc() {
        let x402 = X402::new(config()).unwrap();
        let envelope = PaymentSignatureEnvelope {
            scheme: Some(EXACT_SCHEME.to_string()),
            network: Some(SOLANA_DEVNET.to_string()),
            x402_version: X402_VERSION_V1,
            accepted: None,
            resource: None,
            payload: PaymentProof::Signature {
                signature: "not-a-signature".to_string(),
            },
            extensions: None,
        };
        let header = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        );
        let requirements = x402
            .exact_requirements("0", ExactOptions::default())
            .unwrap();
        assert!(x402
            .verify_payment_signature_for_requirements(&header, &requirements)
            .await
            .is_err());
    }

    // ── Cross-route / Tier-2 regression tests ──────────────────────────────
    //
    // The unsafe `verify_payment_signature(header)` API was removed because
    // x402 has no HMAC binding on the envelope: trusting `envelope.accepted`
    // for the route's expected requirements would let any submitted payment
    // (including a 0-amount transferChecked) satisfy any route.
    //
    // The remaining safe entry, `verify_payment_signature_for_requirements`,
    // takes the route's expected requirements explicitly. These tests
    // confirm:
    //   1. A V2 envelope whose `accepted` lies about amount/currency/recipient
    //      is rejected before settlement, even though the rest of the
    //      envelope is well-formed.
    //   2. Tier-2 rejects a miswired route whose `requirements` don't match
    //      the X402 instance's pinned config (recipient/currency/network/
    //      token program).

    fn make_envelope_with_accepted(accepted: serde_json::Value) -> String {
        let envelope = PaymentSignatureEnvelope {
            scheme: Some(EXACT_SCHEME.to_string()),
            network: Some(SOLANA_DEVNET.to_string()),
            x402_version: X402_VERSION_V2,
            accepted: Some(accepted),
            resource: None,
            payload: PaymentProof::Signature {
                signature: "5UfDuX6nSqMzMR8W7n6K3b1GKLmaqEisBFCcYPRLjNHrCbVQJF3BVjkE7aQJMQ2Kx"
                    .to_string(),
            },
            extensions: None,
        };
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        )
    }

    // ── Multi-currency / multi-option tests ────────────────────────────────

    /// A multi-option 402 envelope advertises every offered currency.
    #[test]
    fn exact_with_payment_options_advertises_each_option() {
        let cfg = multi_currency_config(&["USDC", "PYUSD"]);
        let x402 = X402::new(cfg).unwrap();

        let envelope = x402
            .exact_with_payment_options(&[
                PaymentOption::new("1.0"),
                PaymentOption {
                    amount: "1.0",
                    currency: Some("PYUSD"),
                    decimals: Some(6),
                    token_program: None,
                    extra: ExactOptions::default(),
                },
            ])
            .unwrap();
        assert_eq!(envelope.accepts.len(), 2);
        assert_eq!(
            envelope.accepts[0].currency,
            crate::core::mints::USDC_DEVNET
        );
        assert_eq!(
            envelope.accepts[1].currency,
            crate::core::mints::PYUSD_DEVNET
        );
    }

    /// A credential whose `accepted` doesn't match ANY offered option must
    /// be rejected before settlement. Differs from the single-route case in
    /// that it's specifically a "no offer matches" rejection, not a "this
    /// one offer doesn't match".
    #[tokio::test]
    async fn process_payment_with_options_rejects_unmatched_credential() {
        let cfg = multi_currency_config(&["USDC", "PYUSD"]);
        let x402 = X402::new(cfg).unwrap();

        let options = [
            PaymentOption::new("1.0"),
            PaymentOption {
                amount: "1.0",
                currency: Some("PYUSD"),
                decimals: Some(6),
                token_program: None,
                extra: ExactOptions::default(),
            },
        ];
        // Build a credential whose `accepted` claims a third currency the
        // server didn't offer.
        let mut bad_accepted = x402.exact_requirements_for_option(&options[0]).unwrap();
        bad_accepted.currency = "USDT".to_string();
        let header = make_envelope_with_accepted(serde_json::to_value(&bad_accepted).unwrap());

        let err = x402
            .process_payment_with_options(&header, &options)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("does not match any offered"),
            "got: {err:?}"
        );
    }

    /// A multi-option credential that echoes the challenge's blockhash build
    /// hints (`recentBlockhash` / `lastValidBlockHeight`, #2693) in `accepted`
    /// must still match its offered option. The hints are embedded into the
    /// challenge but absent from the verify-time option rebuild, so matching
    /// has to ignore them — otherwise a valid multi-option payment fails with
    /// "does not match any offered" whenever `rpc_url` is configured.
    #[test]
    fn find_matching_requirement_ignores_blockhash_hints() {
        let x402 = X402::new(config()).unwrap();

        let options = [
            PaymentOption::new("1.0"),
            PaymentOption {
                amount: "1.0",
                currency: Some("PYUSD"),
                decimals: Some(6),
                token_program: None,
                extra: ExactOptions::default(),
            },
        ];
        let available: Vec<_> = options
            .iter()
            .map(|o| x402.exact_requirements_for_option(o).unwrap())
            .collect();

        // Echo option[0] back, but with the server's challenge build-hints
        // injected — exactly what a real client returns after a 402 whose
        // options were stamped by `embed_recent_blockhash`. Cover both shapes:
        // the canonical `extra.*` form and a top-level `recentBlockhash` (which
        // survives the verbatim `accepted` passthrough), so the normalization
        // has to clear both.
        let mut accepted = serde_json::to_value(&available[0]).unwrap();
        accepted.as_object_mut().unwrap().insert(
            "recentBlockhash".to_string(),
            serde_json::Value::String("SURFNETxSAFEHASHxxxxxxxxxxxxxxxxxxxxxxxxxxxx".to_string()),
        );
        let extra = accepted
            .get_mut("extra")
            .and_then(|e| e.as_object_mut())
            .expect("accepted has an extra object");
        extra.insert(
            "recentBlockhash".to_string(),
            serde_json::Value::String("SURFNETxSAFEHASHxxxxxxxxxxxxxxxxxxxxxxxxxxxx".to_string()),
        );
        extra.insert(
            "lastValidBlockHeight".to_string(),
            serde_json::Value::String("123456789".to_string()),
        );

        let header = make_envelope_with_accepted(accepted);
        let envelope = x402.parse_payment_signature(&header).unwrap();
        let matched = x402
            .find_matching_requirement(&available, &envelope)
            .expect("hint-carrying credential should match its offered option");
        assert_eq!(matched.currency, crate::core::mints::USDC_DEVNET);
    }

    /// The SINGLE-method gateway path (`exact_with_options`, called by
    /// `payment_required_header`) must fan out one `accepts[]` entry per
    /// configured currency when `accepted_currencies` is set — this is the
    /// bug fix: previously it ignored the list and emitted a single accept.
    #[test]
    fn exact_with_options_fans_out_accepted_currencies() {
        let cfg = multi_currency_config(&["USDC", "PYUSD"]);
        let x402 = X402::new(cfg).unwrap();

        let envelope = x402
            .exact_with_options("1.0", ExactOptions::default())
            .unwrap();
        assert_eq!(envelope.accepts.len(), 2);
        assert_eq!(
            envelope.accepts[0].currency,
            crate::core::mints::USDC_DEVNET
        );
        assert_eq!(
            envelope.accepts[1].currency,
            crate::core::mints::PYUSD_DEVNET
        );
        // Distinct token programs per currency (legacy SPL for USDC,
        // Token-2022 for PYUSD).
        assert_ne!(
            envelope.accepts[0].token_program,
            envelope.accepts[1].token_program
        );
    }

    #[test]
    fn exact_with_options_stamps_same_cached_blockhash_on_all_currencies() {
        let cache = crate::core::blockhash::BlockhashCache::new();
        let blockhash = Hash::new_from_array([7u8; 32]).to_string();
        cache.set(blockhash.clone(), 123_456, 314);
        let x402 = X402::new(multi_currency_config(&["USDC", "PYUSD"]))
            .unwrap()
            .with_blockhash_cache(cache);

        let envelope = x402
            .exact_with_options("1.0", ExactOptions::default())
            .unwrap();

        assert_eq!(envelope.accepts.len(), 2);
        for accept in &envelope.accepts {
            assert_eq!(accept.recent_blockhash.as_deref(), Some(blockhash.as_str()));
            assert_eq!(
                accept
                    .extra
                    .as_ref()
                    .and_then(|extra| extra.get("lastValidBlockHeight"))
                    .and_then(|height| height.as_str()),
                Some("123456")
            );
        }
    }

    /// With `accepted_currencies = None`, the single method behaves exactly as
    /// before: a single-entry `accepts`.
    #[test]
    fn exact_with_options_single_currency_unchanged() {
        let x402 = X402::new(config()).unwrap();
        let envelope = x402
            .exact_with_options("1.0", ExactOptions::default())
            .unwrap();
        assert_eq!(envelope.accepts.len(), 1);
        assert_eq!(
            envelope.accepts[0].currency,
            crate::core::mints::USDC_DEVNET
        );
    }

    /// Tier-2 backstop for multi-currency: even if a route hand-builds
    /// requirements with a currency the X402 instance isn't configured to
    /// accept, the verifier rejects.
    #[tokio::test]
    async fn tier2_rejects_currency_not_in_accepted_list() {
        let cfg = multi_currency_config(&["USDC", "PYUSD"]);
        let x402 = X402::new(cfg).unwrap();

        // Forge requirements for USDG (not in the accepted list).
        let mut hand_built = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();
        hand_built.currency = "USDG".to_string();
        let header = make_envelope_with_accepted(serde_json::to_value(&hand_built).unwrap());

        let err = x402
            .verify_payment_signature_for_requirements(&header, &hand_built)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("not in this server's accepted-currency list"),
            "got: {err:?}"
        );
    }

    /// Single-currency mode (`accepted_currencies = None`) still works
    /// exactly as before — no regression on the default flow.
    #[tokio::test]
    async fn single_currency_mode_unchanged() {
        let x402 = X402::new(config()).unwrap();
        let route_requirements = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();
        // Verify Tier-2 rejects a non-USDC route requirement when in
        // single-currency mode.
        let mut wrong = route_requirements.clone();
        wrong.currency = "PYUSD".to_string();
        let header = make_envelope_with_accepted(serde_json::to_value(&wrong).unwrap());

        let err = x402
            .verify_payment_signature_for_requirements(&header, &wrong)
            .await
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("not in this server's accepted-currency list"));
    }

    /// `process_payment` is the convenience entry that builds requirements
    /// from `(amount, options)` internally. A credential lying about the
    /// route's amount must be rejected the same way as via the lower-level
    /// `verify_payment_signature_for_requirements` path.
    #[tokio::test]
    async fn process_payment_rejects_cross_route_replay() {
        let x402 = X402::new(config()).unwrap();
        let route_requirements = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();

        let mut lying_accepted = route_requirements.clone();
        lying_accepted.amount = "0".to_string();
        let header = make_envelope_with_accepted(serde_json::to_value(&lying_accepted).unwrap());

        let err = x402
            .process_payment(&header, "1.0", ExactOptions::default())
            .await
            .unwrap_err();
        // `process_payment` now uniformly routes through `find_matching_requirement`
        // (the same path as the multi-option API). A credential whose `accepted`
        // lies about the amount fails to match the single offered option, so the
        // rejection surfaces as a no-match error rather than a targeted "amount
        // mismatch" — either way the cross-route replay is rejected before
        // settlement.
        assert!(
            matches!(err, Error::AcceptedMismatch),
            "a credential for another route must be a typed AcceptedMismatch, got: {err:?}"
        );
    }

    /// `process_payment` and `verify_payment_signature_for_requirements`
    /// should reach the same outcome on a malformed transaction payload.
    #[tokio::test]
    async fn process_payment_threads_route_amount_into_verify() {
        let x402 = X402::new(config()).unwrap();
        let envelope = PaymentSignatureEnvelope {
            scheme: Some(EXACT_SCHEME.to_string()),
            network: Some(SOLANA_DEVNET.to_string()),
            x402_version: X402_VERSION_V1,
            accepted: None,
            resource: None,
            payload: PaymentProof::Transaction {
                transaction: "%%%".to_string(),
            },
            extensions: None,
        };
        let header = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        );
        // Both paths should reject the malformed transaction payload.
        assert!(x402
            .process_payment(&header, "0", ExactOptions::default())
            .await
            .is_err());
    }

    /// Structural backstop: a wire-form field outside the targeted-check
    /// list (amount/recipient/currency/network) that drifts between the
    /// credential's `accepted` and the route's `requirements` must be
    /// caught. `maxTimeoutSeconds` (= `max_age`) is one such field; it's
    /// part of the canonical x402 v2 accepted shape but not in the
    /// targeted comparisons.
    #[tokio::test]
    async fn structural_backstop_rejects_drift_on_unenumerated_field() {
        let x402 = X402::new(config()).unwrap();
        let route_requirements = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();

        let mut drifting_accepted = route_requirements.clone();
        drifting_accepted.max_age = Some(999_999);
        let header = make_envelope_with_accepted(serde_json::to_value(&drifting_accepted).unwrap());

        let err = x402
            .verify_payment_signature_for_requirements(&header, &route_requirements)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("structurally match"),
            "expected structural-mismatch error, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn cross_route_v2_attacker_lying_about_amount_rejected() {
        // The route gates a $1.00 payment, but the credential carries an
        // `accepted` claiming $0. Without the Tier-2 check, the verifier
        // would have used the credential's claim as the source of truth.
        let x402 = X402::new(config()).unwrap();
        let route_requirements = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();

        let mut lying_accepted = route_requirements.clone();
        lying_accepted.amount = "0".to_string();
        let header = make_envelope_with_accepted(serde_json::to_value(&lying_accepted).unwrap());

        let err = x402
            .verify_payment_signature_for_requirements(&header, &route_requirements)
            .await
            .unwrap_err();
        let msg = err.to_string().to_lowercase();
        assert!(msg.contains("amount mismatch"), "got: {err:?}");
    }

    #[tokio::test]
    async fn cross_route_v2_attacker_lying_about_recipient_rejected() {
        let x402 = X402::new(config()).unwrap();
        let route_requirements = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();

        let mut lying_accepted = route_requirements.clone();
        lying_accepted.recipient = Pubkey::new_unique().to_string();
        let header = make_envelope_with_accepted(serde_json::to_value(&lying_accepted).unwrap());

        let err = x402
            .verify_payment_signature_for_requirements(&header, &route_requirements)
            .await
            .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("recipient"),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn cross_route_v2_attacker_lying_about_currency_rejected() {
        let x402 = X402::new(config()).unwrap();
        let route_requirements = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();

        let mut lying_accepted = route_requirements.clone();
        lying_accepted.currency = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string();
        let header = make_envelope_with_accepted(serde_json::to_value(&lying_accepted).unwrap());

        let err = x402
            .verify_payment_signature_for_requirements(&header, &route_requirements)
            .await
            .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("currency"),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn tier2_rejects_miswired_route_with_wrong_recipient() {
        // Caller passes requirements with a recipient that doesn't match the
        // X402 instance's configured recipient. Even with no envelope-side
        // tampering, this must fail-closed.
        let x402 = X402::new(config()).unwrap();
        let mut wrong = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();
        wrong.recipient = Pubkey::new_unique().to_string();

        let header = make_envelope_with_accepted(serde_json::to_value(&wrong).unwrap());
        let err = x402
            .verify_payment_signature_for_requirements(&header, &wrong)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("recipient"), "got: {err:?}");
    }

    #[tokio::test]
    async fn tier2_rejects_miswired_route_with_wrong_currency() {
        let x402 = X402::new(config()).unwrap();
        let mut wrong = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();
        wrong.currency = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string();

        let header = make_envelope_with_accepted(serde_json::to_value(&wrong).unwrap());
        let err = x402
            .verify_payment_signature_for_requirements(&header, &wrong)
            .await
            .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("currency"),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn tier2_rejects_miswired_route_with_wrong_network() {
        let x402 = X402::new(config()).unwrap();
        let mut wrong = x402
            .exact_requirements("1.0", ExactOptions::default())
            .unwrap();
        wrong.network = "solana:mainnet".to_string();

        // Envelope still claims devnet so we don't fail at parse-time.
        let header = make_envelope_with_accepted(serde_json::to_value(&wrong).unwrap());
        let err = x402
            .verify_payment_signature_for_requirements(&header, &wrong)
            .await
            .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("network"),
            "got: {err:?}"
        );
    }

    #[test]
    fn split_requirements_use_the_sponsors_explicit_capabilities() {
        use crate::x402::exact::{payment_legs, ExactSplit, SplitPolicy};
        let server = X402::new(Config {
            fee_payer_key: Some(Pubkey::new_from_array([24; 32]).to_string()),
            ..config()
        })
        .unwrap();
        let splits = [ExactSplit {
            pay_to: Pubkey::new_from_array([23; 32]).to_string(),
            amount: "250".into(),
            memo: Some("platform".into()),
            ata_creation_required: false,
        }];
        let error = server
            .exact_requirements_with_splits("0.001", ExactOptions::default(), &splits, false)
            .unwrap_err();
        assert!(error.to_string().contains("split_count_exceeded"));
        let server = server
            .with_split_policy(SplitPolicy {
                max_splits: 1,
                ata_creation_sponsored: false,
            })
            .unwrap();
        let requirements = server
            .exact_requirements_with_splits("0.001", ExactOptions::default(), &splits, false)
            .unwrap();
        let legs = payment_legs(&requirements).unwrap();
        assert_eq!(legs.len(), 2);
        assert_eq!((legs[0].amount, legs[1].amount), (750, 250));
        let error = server
            .exact_requirements_with_splits("0.001", ExactOptions::default(), &splits, true)
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("split_ata_creation_not_authorized"));
        let server = server
            .with_split_policy(SplitPolicy {
                max_splits: 1,
                ata_creation_sponsored: true,
            })
            .unwrap();
        let requirements = server
            .exact_requirements_with_splits("0.001", ExactOptions::default(), &splits, true)
            .unwrap();
        assert!(payment_legs(&requirements).unwrap()[0].ata_creation_required);
        assert_eq!(
            server.split_supported_extra().unwrap(),
            serde_json::json!({"maxSplits":1,"ataCreationSponsored":true})
        );
    }

    #[test]
    fn split_requirements_reject_unpayable_asset_and_sponsor_combinations() {
        use crate::x402::exact::{ExactSplit, SplitPolicy};
        let splits = [ExactSplit {
            pay_to: Pubkey::new_from_array([23; 32]).to_string(),
            amount: "1".into(),
            memo: None,
            ata_creation_required: false,
        }];
        for (currency, sponsor, expected) in [
            ("USDC", None, Some("missing fee payer")),
            (
                "SOL",
                Some(Pubkey::new_from_array([24; 32]).to_string()),
                Some("SPL asset required"),
            ),
            (
                "USDC",
                Some(Pubkey::new_from_array([24; 32]).to_string()),
                None,
            ),
        ] {
            let server = X402::new(Config {
                currencies: vec![CurrencyConfig {
                    currency: currency.into(),
                    decimals: 6,
                    token_program: None,
                }],
                fee_payer_key: sponsor,
                ..config()
            })
            .unwrap()
            .with_split_policy(SplitPolicy {
                max_splits: 1,
                ata_creation_sponsored: false,
            })
            .unwrap();
            let result = server.exact_requirements_with_splits(
                "0.001",
                ExactOptions::default(),
                &splits,
                false,
            );
            match expected {
                Some(reason) => assert!(result.unwrap_err().to_string().contains(reason)),
                None => assert!(result.is_ok()),
            }
        }
    }

    fn resource_options(resource: &str) -> ExactOptions<'_> {
        ExactOptions {
            resource: Some(resource),
            ..ExactOptions::default()
        }
    }

    #[tokio::test]
    async fn v2_credential_is_bound_to_the_challenged_resource() {
        let x402 = X402::new(config()).unwrap();
        let route_a = x402
            .exact_requirements("0.01", resource_options("/route-a"))
            .unwrap();
        let route_b = x402
            .exact_requirements("0.01", resource_options("/route-b"))
            .unwrap();
        // The canonical accepted objects are identical; only the resource differs.
        assert_eq!(route_a.to_accepted_value(), route_b.to_accepted_value());

        let payer = test_client();
        let tx = exact_transaction(&route_a, &payer, &payer);
        let header = transaction_header(&route_a, route_a.resource_info(), &tx);

        let own = x402
            .process_payment(&header, "0.01", resource_options("/route-a"))
            .await;
        assert!(
            matches!(own, Ok(VerifiedExactPayment::Transaction(_))),
            "{own:?}"
        );

        let replay = x402
            .process_payment(&header, "0.01", resource_options("/route-b"))
            .await
            .unwrap_err();
        assert!(replay.to_string().contains("Resource mismatch"), "{replay}");

        // Trailing-slash and case variants are different resources.
        for variant in ["/route-a/", "/Route-a"] {
            let err = x402
                .process_payment(&header, "0.01", resource_options(variant))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("Resource mismatch"), "{err}");
        }

        // Omitting the resource does not escape the binding.
        let unbound = transaction_header(&route_a, None, &tx);
        let omitted = x402
            .process_payment(&unbound, "0.01", resource_options("/route-a"))
            .await
            .unwrap_err();
        assert!(
            omitted.to_string().contains("Resource binding missing"),
            "{omitted}"
        );
    }

    /// A credential without `accepted` or `resource`, as v1 always is.
    fn bare_header(
        version: u64,
        resource: Option<ResourceInfo>,
        tx: &VersionedTransaction,
    ) -> String {
        let envelope = PaymentSignatureEnvelope {
            scheme: Some(EXACT_SCHEME.to_string()),
            network: Some(SOLANA_DEVNET.to_string()),
            x402_version: version,
            accepted: None,
            resource,
            payload: PaymentProof::Transaction {
                transaction: crate::core::tx::encode(tx).unwrap(),
            },
            extensions: None,
        };
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        )
    }

    #[tokio::test]
    async fn bound_route_fails_closed_on_a_missing_resource_or_memo() {
        let x402 = X402::new(config()).unwrap();
        let bound = |memo| ExactOptions {
            resource: Some("/route-a"),
            memo,
            ..ExactOptions::default()
        };
        let requirements = x402
            .exact_requirements("0.01", bound(Some("GET route-a")))
            .unwrap();
        let payer = test_client();
        let tx = exact_transaction(&requirements, &payer, &payer);
        let verify = |header: String, options: ExactOptions<'static>| {
            let x402 = &x402;
            async move { x402.process_payment(&header, "0.01", options).await }
        };
        let accepted = |result: Result<VerifiedExactPayment, Error>| {
            assert!(
                matches!(result, Ok(VerifiedExactPayment::Transaction(_))),
                "{result:?}"
            );
        };
        let rejected = |result: Result<VerifiedExactPayment, Error>, reason: &str| {
            let err = result.unwrap_err();
            assert!(err.to_string().contains(reason), "{err}");
        };

        // v2 must echo `accepted`, and (tested above) the resource.
        rejected(
            verify(
                bare_header(X402_VERSION_V2, requirements.resource_info(), &tx),
                bound(Some("GET route-a")),
            )
            .await,
            "missing accepted",
        );

        // v1 carries no resource: the signed memo binds it, so a bound route
        // without a memo refuses it and one with a memo requires it.
        rejected(
            verify(bare_header(X402_VERSION_V1, None, &tx), bound(None)).await,
            "Resource binding missing",
        );
        accepted(
            verify(
                bare_header(X402_VERSION_V1, None, &tx),
                bound(Some("GET route-a")),
            )
            .await,
        );
        let unmemoed = exact_transaction(
            &x402.exact_requirements("0.01", bound(None)).unwrap(),
            &payer,
            &payer,
        );
        rejected(
            verify(
                bare_header(X402_VERSION_V1, None, &unmemoed),
                bound(Some("GET route-a")),
            )
            .await,
            "memo",
        );
    }

    #[tokio::test]
    async fn unscoped_route_accepts_v2_credential_without_resource() {
        let mut cfg = config();
        cfg.resource = String::new();
        let x402 = X402::new(cfg).unwrap();
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let payer = test_client();
        let tx = exact_transaction(&requirements, &payer, &payer);
        let header = transaction_header(&requirements, None, &tx);
        assert!(matches!(
            x402.process_payment(&header, "0.01", ExactOptions::default())
                .await,
            Ok(VerifiedExactPayment::Transaction(_))
        ));
    }

    fn now_unix() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// Verify and settle a signature proof the way a gate does.
    async fn verify_and_settle(x402: &X402, header: &str) -> Result<String, Error> {
        let verified = x402
            .process_payment(header, "0.01", ExactOptions::default())
            .await?;
        x402.settle_exact(verified, memory_signer(1).as_ref()).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn confirmed_signature_settles_exactly_once() {
        let requirements = X402::new(config())
            .unwrap()
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let payer = test_client();
        let confirmed = confirmed_transfer(&requirements, &payer, 10_000, 6, Some(now_unix()));
        let x402 = with_rpc(
            X402::new(config()).unwrap(),
            mock_rpc_with_transactions(&[confirmed.clone(), confirmed.clone(), confirmed]),
        );
        let signature = solana_signature::Signature::from([3u8; 64]).to_string();
        let header = signature_header(&requirements, &signature);

        assert_eq!(verify_and_settle(&x402, &header).await.unwrap(), signature);
        let replay = verify_and_settle(&x402, &header).await.unwrap_err();
        // Typed, so servers report the canonical signature_consumed code.
        assert!(matches!(replay, Error::SignatureConsumed), "{replay:?}");

        // A different payment is unaffected by the consumed one.
        let other = solana_signature::Signature::from([4u8; 64]).to_string();
        assert_eq!(
            verify_and_settle(&x402, &signature_header(&requirements, &other))
                .await
                .unwrap(),
            other
        );
    }

    #[tokio::test]
    async fn replicas_sharing_a_store_reject_a_settled_signature() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let replica_a = X402::new(config()).unwrap().with_store(store.clone());
        let replica_b = X402::new(config()).unwrap().with_store(store);
        let isolated = X402::new(config()).unwrap();
        let signature = solana_signature::Signature::from([5u8; 64]).to_string();
        let signer = memory_signer(1);

        replica_a
            .settle_exact(
                VerifiedExactPayment::Signature(signature.clone()),
                signer.as_ref(),
            )
            .await
            .unwrap();
        let err = replica_b
            .settle_exact(
                VerifiedExactPayment::Signature(signature.clone()),
                signer.as_ref(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already consumed"), "{err}");
        // Without a shared store a separate process cannot know.
        assert!(isolated
            .settle_exact(VerifiedExactPayment::Signature(signature), signer.as_ref())
            .await
            .is_ok());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sponsored_transaction_settles_exactly_once() {
        let sponsor = memory_signer(9);
        let mut cfg = config();
        cfg.fee_payer_key = Some(sponsor.pubkey().to_string());
        let x402 = with_rpc(X402::new(cfg).unwrap(), RpcClient::new_mock("succeeds"));
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let payer = test_client();
        let tx = exact_transaction(&requirements, &payer, &sponsor.pubkey());

        let settled = x402
            .settle_exact(
                VerifiedExactPayment::Transaction(tx.clone()),
                sponsor.as_ref(),
            )
            .await
            .unwrap();
        let err = x402
            .settle_exact(VerifiedExactPayment::Transaction(tx), sponsor.as_ref())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already consumed"), "{err}");
        // The broadcast transaction's signature cannot be replayed as a push proof.
        let err = x402
            .settle_exact(VerifiedExactPayment::Signature(settled), sponsor.as_ref())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already consumed"), "{err}");
    }

    /// JSON-RPC stub whose `sendTransaction` is accepted. `status` selects
    /// `getSignatureStatuses`: 0 errors (outcome unknown), 1 landed, other
    /// values not found; `blockhash_valid` answers `isBlockhashValid`.
    async fn accepting_rpc(
        status: Arc<std::sync::atomic::AtomicU8>,
        blockhash_valid: Arc<std::sync::atomic::AtomicBool>,
    ) -> RpcClient {
        stub_rpc(
            Arc::new(std::sync::atomic::AtomicU8::new(0)),
            status,
            blockhash_valid,
        )
        .await
    }

    /// [`accepting_rpc`] whose `sendTransaction` answer is selected by `send`:
    /// 0 accepts it, 1 is a preflight rejection, 2 another JSON-RPC refusal
    /// (node unhealthy).
    async fn stub_rpc(
        send: Arc<std::sync::atomic::AtomicU8>,
        status: Arc<std::sync::atomic::AtomicU8>,
        blockhash_valid: Arc<std::sync::atomic::AtomicBool>,
    ) -> RpcClient {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::Ordering;
        let app = Router::new().route(
            "/",
            post(move |Json(request): Json<serde_json::Value>| {
                let (send, status, blockhash_valid) =
                    (send.clone(), status.clone(), blockhash_valid.clone());
                async move {
                    let id = request["id"].clone();
                    let context = serde_json::json!({ "slot": 1 });
                    let refusal = match send.load(Ordering::SeqCst) {
                        1 => Some(serde_json::json!({
                            "code": -32002,
                            "message": "Transaction simulation failed: Blockhash not found",
                            "data": { "err": "BlockhashNotFound", "logs": [] },
                        })),
                        2 => Some(serde_json::json!({
                            "code": -32005,
                            "message": "Node is unhealthy",
                            "data": { "numSlotsBehind": 100 },
                        })),
                        _ => None,
                    };
                    let result = match request["method"].as_str() {
                        Some("sendTransaction") if refusal.is_some() => {
                            return Json(serde_json::json!({
                                "jsonrpc": "2.0", "id": id, "error": refusal,
                            }))
                        }
                        Some("sendTransaction") => {
                            let tx =
                                crate::core::tx::decode(request["params"][0].as_str().unwrap())
                                    .unwrap();
                            serde_json::json!(tx.signatures[0].to_string())
                        }
                        Some("isBlockhashValid") => serde_json::json!({
                            "context": context,
                            "value": blockhash_valid.load(Ordering::SeqCst),
                        }),
                        Some("getSignatureStatuses") => match status.load(Ordering::SeqCst) {
                            0 => {
                                return Json(serde_json::json!({
                                    "jsonrpc": "2.0", "id": id,
                                    "error": { "code": -32603, "message": "node behind" },
                                }))
                            }
                            1 => serde_json::json!({ "context": context, "value": [{
                                "slot": 1, "confirmations": null, "err": null,
                                "status": { "Ok": null }, "confirmationStatus": "confirmed",
                            }] }),
                            _ => serde_json::json!({ "context": context, "value": [null] }),
                        },
                        other => panic!("unexpected RPC method {other:?}"),
                    };
                    Json(serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        RpcClient::new_with_commitment(url, solana_commitment_config::CommitmentConfig::confirmed())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unknown_broadcast_outcome_keeps_the_claim_until_reconciled() {
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        let sponsor = memory_signer(9);
        let mut cfg = config();
        cfg.fee_payer_key = Some(sponsor.pubkey().to_string());
        let status = Arc::new(AtomicU8::new(0));
        let blockhash_valid = Arc::new(AtomicBool::new(true));
        let x402 = with_rpc(
            X402::new(cfg).unwrap(),
            accepting_rpc(status.clone(), blockhash_valid.clone()).await,
        );
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let tx = exact_transaction(&requirements, &test_client(), &sponsor.pubkey());
        let settle = || {
            x402.settle_exact(
                VerifiedExactPayment::Transaction(tx.clone()),
                sponsor.as_ref(),
            )
        };

        // Accepted for broadcast, then the status read fails: it may land.
        for _ in 0..2 {
            let err = settle().await.unwrap_err();
            assert!(matches!(err, Error::SettlementPending(_)), "{err:?}");
        }

        // It landed: the same payment settles once, then is consumed.
        status.store(1, Ordering::SeqCst);
        let signature = settle().await.unwrap();
        assert_eq!(signature, {
            let mut signed = tx.clone();
            crate::core::signing::cosign_versioned_fee_payer(
                sponsor.as_ref(),
                &sponsor.pubkey(),
                &mut signed,
            )
            .await
            .unwrap();
            signed.signatures[0].to_string()
        });
        assert!(matches!(
            settle().await.unwrap_err(),
            Error::SignatureConsumed
        ));
    }

    /// A pending payment is resumed only for the route it was verified
    /// against: `settle_exact` takes a `VerifiedExactPayment`, which a route
    /// obtains by verifying the credential against its own requirements. The
    /// same bytes presented to a pricier route with that route's `accepted`
    /// are refused before the pending claim is read, and the honest retry
    /// still settles (x402 #9: a pending reconcile keyed on the transaction
    /// alone settled any requirements).
    #[tokio::test(flavor = "multi_thread")]
    async fn pending_payment_is_not_resumed_for_another_route() {
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        let sponsor = memory_signer(9);
        let mut cfg = config();
        cfg.fee_payer_key = Some(sponsor.pubkey().to_string());
        cfg.resource = String::new();
        let status = Arc::new(AtomicU8::new(0));
        let x402 = with_rpc(
            X402::new(cfg).unwrap(),
            accepting_rpc(status.clone(), Arc::new(AtomicBool::new(true))).await,
        );
        let cheap = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let tx = exact_transaction(&cheap, &test_client(), &sponsor.pubkey());
        let header = transaction_header(&cheap, None, &tx);
        let verify_and_settle = |header: String, amount: &'static str| {
            let x402 = &x402;
            let sponsor = &sponsor;
            async move {
                let verified = x402
                    .process_payment(&header, amount, ExactOptions::default())
                    .await?;
                x402.settle_exact(verified, sponsor.as_ref()).await
            }
        };

        let err = verify_and_settle(header.clone(), "0.01").await.unwrap_err();
        assert!(matches!(err, Error::SettlementPending(_)), "{err:?}");

        status.store(1, Ordering::SeqCst);
        let expensive = x402
            .exact_requirements("100", ExactOptions::default())
            .unwrap();
        let replay = transaction_header(&expensive, None, &tx);
        let err = verify_and_settle(replay, "100").await.unwrap_err();
        assert!(
            matches!(&err, Error::Other(code) if code == "invalid_exact_svm_payload_amount_mismatch"),
            "refused by verification, before the pending claim is read: {err:?}"
        );

        verify_and_settle(header.clone(), "0.01").await.unwrap();
        assert!(matches!(
            verify_and_settle(header, "0.01").await.unwrap_err(),
            Error::SignatureConsumed
        ));
    }

    /// A status still missing once the blockhash expired is not proof that
    /// the transaction never landed (the node may lag or lack its history):
    /// the claim is kept and the same payment settles once it shows up.
    #[tokio::test(flavor = "multi_thread")]
    async fn expired_broadcast_with_no_status_keeps_the_claim() {
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        let sponsor = memory_signer(9);
        let mut cfg = config();
        cfg.fee_payer_key = Some(sponsor.pubkey().to_string());
        let status = Arc::new(AtomicU8::new(2));
        let blockhash_valid = Arc::new(AtomicBool::new(false));
        let x402 = with_rpc(
            X402::new(cfg).unwrap(),
            accepting_rpc(status.clone(), blockhash_valid).await,
        );
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let tx = exact_transaction(&requirements, &test_client(), &sponsor.pubkey());
        let settle = || {
            x402.settle_exact(
                VerifiedExactPayment::Transaction(tx.clone()),
                sponsor.as_ref(),
            )
        };

        for _ in 0..2 {
            let err = settle().await.unwrap_err();
            assert!(matches!(err, Error::SettlementPending(_)), "{err:?}");
        }
        status.store(1, Ordering::SeqCst);
        settle().await.unwrap();
        assert!(matches!(
            settle().await.unwrap_err(),
            Error::SignatureConsumed
        ));
    }

    /// Only a preflight rejection of the first broadcast releases the claim.
    /// Another refusal, or a preflight rejection of a resumed settlement whose
    /// earlier send may have been forwarded, is followed by a missing status
    /// that proves nothing, so the claim is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn refused_broadcast_releases_the_claim_only_on_first_preflight_rejection() {
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        let sponsor = memory_signer(9);
        let mut cfg = config();
        cfg.fee_payer_key = Some(sponsor.pubkey().to_string());
        let send = Arc::new(AtomicU8::new(0));
        let status = Arc::new(AtomicU8::new(2));
        let x402 = with_rpc(
            X402::new(cfg).unwrap(),
            stub_rpc(
                send.clone(),
                status.clone(),
                Arc::new(AtomicBool::new(true)),
            )
            .await,
        );
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let settle = |tx: VersionedTransaction| {
            x402.settle_exact(VerifiedExactPayment::Transaction(tx), sponsor.as_ref())
        };

        // Positive control: a first broadcast refused at preflight was never
        // forwarded, so the payer may present it again.
        let first = exact_transaction(&requirements, &test_client(), &sponsor.pubkey());
        send.store(1, Ordering::SeqCst);
        let err = settle(first.clone()).await.unwrap_err();
        assert!(err.to_string().contains("not landed"), "{err}");
        send.store(0, Ordering::SeqCst);
        status.store(1, Ordering::SeqCst);
        settle(first).await.unwrap();

        // A refusal that is not a preflight rejection proves nothing.
        status.store(2, Ordering::SeqCst);
        let unhealthy = exact_transaction(&requirements, &test_client(), &sponsor.pubkey());
        send.store(2, Ordering::SeqCst);
        let err = settle(unhealthy.clone()).await.unwrap_err();
        assert!(matches!(err, Error::SettlementPending(_)), "{err:?}");
        // Resumed, its earlier send may have landed: a preflight rejection
        // now (the blockhash expired meanwhile) keeps the claim too.
        send.store(1, Ordering::SeqCst);
        let err = settle(unhealthy.clone()).await.unwrap_err();
        assert!(matches!(err, Error::SettlementPending(_)), "{err:?}");
        // It had landed: the same payment settles once.
        status.store(1, Ordering::SeqCst);
        settle(unhealthy.clone()).await.unwrap();
        assert!(matches!(
            settle(unhealthy).await.unwrap_err(),
            Error::SignatureConsumed
        ));
    }

    /// A transaction another server already landed (each holding its own
    /// ledger): the first broadcast here is refused at preflight and the
    /// signature has a successful status, so the payment is consumed rather
    /// than served a second time. Positive control: the same transaction
    /// accepted for broadcast and landed settles.
    #[tokio::test(flavor = "multi_thread")]
    async fn transaction_landed_elsewhere_is_consumed_not_served() {
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        let sponsor = memory_signer(9);
        let mut cfg = config();
        cfg.fee_payer_key = Some(sponsor.pubkey().to_string());
        let send = Arc::new(AtomicU8::new(1));
        let status = Arc::new(AtomicU8::new(1));
        let rpc = || {
            stub_rpc(
                send.clone(),
                status.clone(),
                Arc::new(AtomicBool::new(true)),
            )
        };
        let x402 = with_rpc(X402::new(cfg.clone()).unwrap(), rpc().await);
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let tx = exact_transaction(&requirements, &test_client(), &sponsor.pubkey());
        let err = x402
            .settle_exact(
                VerifiedExactPayment::Transaction(tx.clone()),
                sponsor.as_ref(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::SignatureConsumed), "{err:?}");

        send.store(0, Ordering::SeqCst);
        let fresh = with_rpc(X402::new(cfg).unwrap(), rpc().await);
        fresh
            .settle_exact(VerifiedExactPayment::Transaction(tx), sponsor.as_ref())
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_broadcast_releases_the_claim() {
        let sponsor = memory_signer(9);
        let mut cfg = config();
        cfg.fee_payer_key = Some(sponsor.pubkey().to_string());
        let requirements = X402::new(cfg.clone())
            .unwrap()
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let tx = exact_transaction(&requirements, &test_client(), &sponsor.pubkey());
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());

        let failing = with_rpc(
            X402::new(cfg.clone()).unwrap().with_store(store.clone()),
            RpcClient::new_mock("instruction_error"),
        );
        assert!(failing
            .settle_exact(
                VerifiedExactPayment::Transaction(tx.clone()),
                sponsor.as_ref()
            )
            .await
            .is_err());

        let healthy = with_rpc(
            X402::new(cfg).unwrap().with_store(store),
            RpcClient::new_mock("succeeds"),
        );
        assert!(healthy
            .settle_exact(VerifiedExactPayment::Transaction(tx), sponsor.as_ref())
            .await
            .is_ok());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn confirmed_transfer_at_another_precision_is_rejected() {
        let requirements = X402::new(config())
            .unwrap()
            .exact_requirements("1.00", ExactOptions::default())
            .unwrap();
        assert_eq!(requirements.amount, "1000000");
        let payer = test_client();
        // 1_000_000 raw units of a nine-decimal mint is 0.001 tokens, not 1.00.
        let nine = confirmed_transfer(&requirements, &payer, 1_000_000, 9, Some(now_unix()));
        let six = confirmed_transfer(&requirements, &payer, 1_000_000, 6, Some(now_unix()));
        let x402 = with_rpc(
            X402::new(config()).unwrap(),
            mock_rpc_with_transactions(&[nine, six]),
        );
        let header = signature_header(
            &requirements,
            &solana_signature::Signature::from([6u8; 64]).to_string(),
        );

        assert!(x402
            .process_payment(&header, "1.00", ExactOptions::default())
            .await
            .is_err());
        assert!(matches!(
            x402.process_payment(&header, "1.00", ExactOptions::default())
                .await,
            Ok(VerifiedExactPayment::Signature(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn confirmed_signature_older_than_max_age_is_rejected() {
        // `config()` advertises `maxTimeoutSeconds: 60`.
        let requirements = X402::new(config())
            .unwrap()
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        assert_eq!(requirements.to_accepted_value()["maxTimeoutSeconds"], 60);
        let payer = test_client();
        let now = now_unix();
        let cases = [
            (Some(now - 3_600), false),
            (Some(now - 70), false),
            (None, false),
            (Some(now - 50), true),
            (Some(now), true),
        ];
        let confirmed: Vec<_> = cases
            .iter()
            .map(|(block_time, _)| {
                confirmed_transfer(&requirements, &payer, 10_000, 6, *block_time)
            })
            .collect();
        let x402 = with_rpc(
            X402::new(config()).unwrap(),
            mock_rpc_with_transactions(&confirmed),
        );
        let header = signature_header(
            &requirements,
            &solana_signature::Signature::from([8u8; 64]).to_string(),
        );

        for (block_time, fresh) in cases {
            let result = x402
                .process_payment(&header, "0.01", ExactOptions::default())
                .await;
            assert_eq!(result.is_ok(), fresh, "{block_time:?}: {result:?}");
        }
    }

    // ── is_loopback_rpc ────────────────────────────────────────────────────

    #[test]
    fn is_loopback_rpc_recognizes_common_local_hosts() {
        assert!(is_loopback_rpc("http://127.0.0.1:8899"));
        assert!(is_loopback_rpc("http://localhost:8899"));
        assert!(is_loopback_rpc("http://[::1]:8899"));
        assert!(is_loopback_rpc("http://0.0.0.0:8899"));
        assert!(is_loopback_rpc("ws://localhost:8900"));
        assert!(is_loopback_rpc("https://127.0.0.1/rpc"));
    }

    #[test]
    fn is_loopback_rpc_rejects_real_clusters() {
        assert!(!is_loopback_rpc("https://api.devnet.solana.com"));
        assert!(!is_loopback_rpc("https://api.mainnet-beta.solana.com"));
        assert!(!is_loopback_rpc("https://example.com:8899"));
        assert!(!is_loopback_rpc("https://127.0.0.1.attacker.com"));
    }

    // ── check_network_blockhash ────────────────────────────────────────────
    //
    // Pure function — no I/O, no async, no fixtures. The check is asymmetric:
    // a Surfpool-prefixed blockhash is only valid on `localnet`, but a
    // non-prefixed blockhash is accepted on any network (we can't tell
    // from a non-prefixed hash what real cluster it came from).

    #[test]
    fn network_check_localnet_with_surfpool_hash_ok() {
        assert!(
            check_network_blockhash("localnet", "SURFNETxSAFEHASHxxxxxxxxxxxxxxxxxxx1892bcad")
                .is_ok()
        );
    }

    #[test]
    fn network_check_localnet_with_real_hash_ok() {
        assert!(check_network_blockhash("localnet", "11111111111111111111111111111111").is_ok());
    }

    #[test]
    fn network_check_mainnet_with_real_hash_ok() {
        assert!(
            check_network_blockhash("mainnet", "9zrUHnA1nCByPksy3aL8tQ47vqdaG2vnFs4HrxgcZj4F")
                .is_ok()
        );
    }

    #[test]
    fn network_check_devnet_with_real_hash_ok() {
        assert!(
            check_network_blockhash("devnet", "EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N")
                .is_ok()
        );
    }

    #[test]
    fn network_check_mainnet_rejects_surfpool_hash() {
        let err = check_network_blockhash("mainnet", "SURFNETxSAFEHASHxxxxxxxxxxxxxxxxxxx1892bcad")
            .unwrap_err();
        match &err {
            Error::WrongNetwork { expected, received } => {
                assert_eq!(expected, "mainnet");
                assert_eq!(received, "localnet");
            }
            other => panic!("expected WrongNetwork, got {other:?}"),
        }
        // The Display impl must name both sides of the mismatch and give
        // an actionable next step.
        let displayed = err.to_string();
        assert!(
            displayed.contains("Signed against localnet"),
            "missing received-side: {displayed}"
        );
        assert!(
            displayed.contains("server expects mainnet"),
            "missing expected-side: {displayed}"
        );
        assert!(
            displayed.contains("re-sign"),
            "missing actionable hint: {displayed}"
        );
    }

    #[test]
    fn network_check_devnet_rejects_surfpool_hash() {
        let err = check_network_blockhash("devnet", "SURFNETxSAFEHASHxxxxxxxxxxxxxxxxxxx1892bcad")
            .unwrap_err();
        assert!(matches!(err, Error::WrongNetwork { ref expected, .. } if expected == "devnet"));
        assert!(err.to_string().contains("server expects devnet"));
    }

    #[test]
    fn network_check_partial_prefix_does_not_match() {
        // "SURFNETx" alone (8 chars) is NOT the full prefix and must not
        // be misclassified as a Surfpool blockhash.
        assert!(check_network_blockhash("mainnet", "SURFNETx9zrUHnA1nCByPksy").is_ok());
    }

    #[test]
    fn network_check_exact_prefix_only_is_treated_as_surfpool() {
        assert!(check_network_blockhash("localnet", SURFPOOL_BLOCKHASH_PREFIX).is_ok());
        assert!(check_network_blockhash("mainnet", SURFPOOL_BLOCKHASH_PREFIX).is_err());
    }

    #[test]
    fn network_check_non_surfpool_hash_passes_anywhere() {
        // The check is asymmetric: a real-cluster-looking blockhash is
        // accepted on every network because we can't tell from a
        // non-prefixed hash which real cluster it came from.
        assert!(check_network_blockhash("mainnet", "11111111111111111111111111111111").is_ok());
        assert!(check_network_blockhash("devnet", "11111111111111111111111111111111").is_ok());
        assert!(check_network_blockhash("localnet", "11111111111111111111111111111111").is_ok());
    }

    // ── payment-identifier extension (RULINGS S4) ──

    /// An honest exact transaction header carrying `extensions`.
    fn header_with_extensions(x402: &X402, extensions: Option<serde_json::Value>) -> String {
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let payer = test_client();
        let tx = exact_transaction(&requirements, &payer, &payer);
        let envelope = PaymentSignatureEnvelope {
            scheme: None,
            network: None,
            x402_version: X402_VERSION_V2,
            accepted: Some(requirements.to_accepted_value()),
            resource: requirements.resource_info(),
            payload: PaymentProof::Transaction {
                transaction: crate::core::tx::encode(&tx).unwrap(),
            },
            extensions: extensions.map(|value| serde_json::from_value(value).unwrap()),
        };
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        )
    }

    fn with_id(id: &str) -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "payment-identifier": { "info": { "required": true, "id": id } }
        }))
    }

    fn x402_with_policy(policy: PaymentIdentifierPolicy) -> X402 {
        X402::new(Config {
            payment_identifier: policy,
            ..config()
        })
        .unwrap()
    }

    #[test]
    fn payment_identifier_advertised_per_policy() {
        let none = x402_with_policy(PaymentIdentifierPolicy::NotAdvertised);
        assert!(none.exact("0.01").unwrap().extensions.is_none());

        for (policy, required) in [
            (PaymentIdentifierPolicy::Optional, false),
            (PaymentIdentifierPolicy::Required, true),
        ] {
            let envelope = x402_with_policy(policy).exact("0.01").unwrap();
            let extensions = envelope.extensions.unwrap();
            assert_eq!(
                extensions["payment-identifier"]["info"]["required"],
                serde_json::json!(required)
            );
            assert_eq!(
                extensions["payment-identifier"]["schema"]["properties"]["id"]["maxLength"],
                128
            );
        }
    }

    // Regression: a required route used to accept a payload without an id.
    #[tokio::test]
    async fn required_payment_identifier_rejects_missing_or_invalid_id() {
        let x402 = x402_with_policy(PaymentIdentifierPolicy::Required);
        let cases = [
            None,
            Some(serde_json::json!({ "payment-identifier": { "info": { "required": true } } })),
            with_id(""),
            with_id("short_id_15char"),
            with_id(&"a".repeat(129)),
            with_id("pay_has space_0123456789"),
            with_id("pay_has.dot.0123456789"),
        ];
        for extensions in cases {
            let header = header_with_extensions(&x402, extensions.clone());
            let err = x402
                .process_payment(&header, "0.01", ExactOptions::default())
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::PaymentIdentifierRequired(_)),
                "{extensions:?}: {err:?}"
            );
            assert_eq!(err.http_status(), 400);
        }
    }

    // Control: a valid id (both length bounds) passes and the payment verifies.
    #[tokio::test]
    async fn required_payment_identifier_accepts_valid_id() {
        let x402 = x402_with_policy(PaymentIdentifierPolicy::Required);
        for id in [
            "pay_7d5d747be160e280504c099d984bcfe0".to_string(),
            "abcdefghij-_0123".to_string(),
            "A".repeat(128),
        ] {
            let header = header_with_extensions(&x402, with_id(&id));
            let verified = x402
                .process_payment(&header, "0.01", ExactOptions::default())
                .await;
            assert!(
                matches!(verified, Ok(VerifiedExactPayment::Transaction(_))),
                "{id}: {verified:?}"
            );
        }
    }

    #[tokio::test]
    async fn optional_payment_identifier_allows_absent_but_rejects_malformed_id() {
        let x402 = x402_with_policy(PaymentIdentifierPolicy::Optional);
        let header = header_with_extensions(&x402, None);
        assert!(x402
            .process_payment(&header, "0.01", ExactOptions::default())
            .await
            .is_ok());
        let header = header_with_extensions(&x402, with_id("bad"));
        assert!(matches!(
            x402.process_payment(&header, "0.01", ExactOptions::default())
                .await,
            Err(Error::PaymentIdentifierRequired(_))
        ));
    }

    #[tokio::test]
    async fn unadvertised_payment_identifier_is_not_checked() {
        let x402 = x402_with_policy(PaymentIdentifierPolicy::NotAdvertised);
        let header = header_with_extensions(&x402, with_id("bad"));
        assert!(x402
            .process_payment(&header, "0.01", ExactOptions::default())
            .await
            .is_ok());
    }

    // ── non-spec extra hints (RULINGS S1) ──

    /// The canonical spec-shaped `accepted` for `requirements`: `extra` holds
    /// only the spec's fields.
    fn spec_accepted(requirements: &PaymentRequirements) -> serde_json::Value {
        let mut accepted = requirements.to_accepted_value();
        let extra = accepted["extra"].as_object_mut().unwrap();
        for key in NON_SPEC_EXTRA_HINTS {
            extra.remove(*key);
        }
        accepted
    }

    fn header_with_accepted(
        requirements: &PaymentRequirements,
        accepted: serde_json::Value,
    ) -> String {
        let payer = test_client();
        let tx = exact_transaction(requirements, &payer, &payer);
        let envelope = PaymentSignatureEnvelope {
            scheme: None,
            network: None,
            x402_version: X402_VERSION_V2,
            accepted: Some(accepted),
            resource: requirements.resource_info(),
            payload: PaymentProof::Transaction {
                transaction: crate::core::tx::encode(&tx).unwrap(),
            },
            extensions: None,
        };
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&envelope).unwrap(),
        )
    }

    // Regression: an `accepted` without the server's non-spec hints was
    // rejected as a structural mismatch.
    // RULINGS SIG1: the client's signature verifies over this message
    // before the sponsor co-signs; a copied or missing one is refused.
    #[tokio::test]
    async fn a_client_signature_that_does_not_verify_is_refused() {
        use ed25519_dalek::Signer;
        let sponsor = Pubkey::new_unique();
        let mut server_config = config();
        server_config.fee_payer_key = Some(sponsor.to_string());
        let x402 = X402::new(server_config).unwrap();
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let honest = exact_transaction(&requirements, &test_client(), &sponsor);
        let verify = |tx: &VersionedTransaction| {
            let header = transaction_header(&requirements, requirements.resource_info(), tx);
            let x402 = &x402;
            let requirements = &requirements;
            async move {
                x402.verify_payment_signature_for_requirements(&header, requirements)
                    .await
            }
        };
        verify(&honest).await.unwrap();

        let client = honest
            .message
            .static_account_keys()
            .iter()
            .position(|key| *key == test_client())
            .unwrap();
        let mut forged = honest.clone();
        forged.signatures[client] = solana_signature::Signature::from(
            ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                .sign(b"a transaction that already landed")
                .to_bytes(),
        );
        assert!(verify(&forged).await.is_err(), "a copied signature passed");

        let mut truncated = honest.clone();
        truncated.signatures.truncate(1);
        assert!(
            verify(&truncated).await.is_err(),
            "a short signature list passed"
        );
    }

    #[tokio::test]
    async fn spec_shaped_accepted_without_server_hints_matches() {
        let x402 = X402::new(config()).unwrap();
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        assert!(requirements.to_accepted_value()["extra"]
            .get("decimals")
            .is_some());
        let accepted = spec_accepted(&requirements);
        assert!(accepted["extra"].get("decimals").is_none());
        let header = header_with_accepted(&requirements, accepted);

        let direct = x402
            .verify_payment_signature_for_requirements(&header, &requirements)
            .await;
        assert!(
            matches!(direct, Ok(VerifiedExactPayment::Transaction(_))),
            "{direct:?}"
        );
        let matched = x402
            .process_payment(&header, "0.01", ExactOptions::default())
            .await;
        assert!(
            matches!(matched, Ok(VerifiedExactPayment::Transaction(_))),
            "{matched:?}"
        );
    }

    /// §1.5: the server copies the facilitator's transactionVersions into
    /// the offer unchanged, so a credential echoing `[0]` or `[1, 0, 1]`
    /// matches the route (the default `TxV1Mode` advertises nothing or
    /// `[0, 1]`, and either echo would mismatch).
    #[tokio::test]
    async fn facilitator_transaction_versions_are_advertised_verbatim() {
        for versions in [
            vec![TxVersion::V0],
            vec![TxVersion::V1, TxVersion::V0, TxVersion::V1],
        ] {
            let x402 = X402::new(config())
                .unwrap()
                .with_transaction_versions(versions.clone())
                .unwrap();
            let requirements = x402
                .exact_requirements("0.01", ExactOptions::default())
                .unwrap();
            let accepted = requirements.to_accepted_value();
            assert_eq!(
                accepted["extra"]["transactionVersions"],
                serde_json::to_value(&versions).unwrap()
            );
            let header = header_with_accepted(&requirements, accepted);
            let verified = x402
                .verify_payment_signature_for_requirements(&header, &requirements)
                .await;
            assert!(
                matches!(verified, Ok(VerifiedExactPayment::Transaction(_))),
                "{versions:?}: {verified:?}"
            );
        }
        assert!(X402::new(config())
            .unwrap()
            .with_transaction_versions(vec![])
            .is_err());
    }

    // Control: a hint the credential does echo must equal the route's.
    #[tokio::test]
    async fn echoed_server_hint_must_match() {
        let x402 = X402::new(config()).unwrap();
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let mut accepted = requirements.to_accepted_value();
        accepted["extra"]["decimals"] = serde_json::json!(9);
        let header = header_with_accepted(&requirements, accepted);
        let err = x402
            .verify_payment_signature_for_requirements(&header, &requirements)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("structurally match"), "{err}");
    }

    // Control: a spec field (feePayer) is never optional.
    #[tokio::test]
    async fn dropped_spec_extra_field_still_mismatches() {
        let x402 = X402::new(Config {
            fee_payer_key: Some(Pubkey::new_unique().to_string()),
            ..config()
        })
        .unwrap();
        let requirements = x402
            .exact_requirements("0.01", ExactOptions::default())
            .unwrap();
        let mut accepted = spec_accepted(&requirements);
        accepted["extra"]
            .as_object_mut()
            .unwrap()
            .remove("feePayer");
        let header = header_with_accepted(&requirements, accepted);
        assert!(x402
            .verify_payment_signature_for_requirements(&header, &requirements)
            .await
            .is_err());
    }
}
