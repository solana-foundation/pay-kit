//! Permissioned, payment-aware HTTP client.
//!
//! [`PayKitClient`](crate::client::PayKitClient) sends an HTTP request, recognizes MPP `charge` and x402
//! `exact` challenges, checks every offer against
//! [`ClientPermissions`](crate::client::ClientPermissions), signs
//! the first permitted option, and retries the request once. Permission checks
//! happen before transaction construction and wallet invocation.
//!
//! When a server offers both protocols, offers are tried in the order given to
//! [`PayKitClientBuilder::accept`](crate::client::PayKitClientBuilder::accept),
//! x402 first by default: an MPP offer is signed only when no x402 offer is
//! both permitted and buildable. Nothing is paid over a second protocol once a
//! credential was sent (RULINGS PAY1).
//!
//! # Defaults
//!
//! Unless replaced on [`PayKitClientBuilder`](crate::client::PayKitClientBuilder), permissions allow known PayKit
//! stablecoins on the configured Solana cluster with a USD 1.00 per-payment
//! cap. Any HTTP(S) origin is accepted by default. Production clients can pin
//! exact origins and replace the global cap for a particular origin.
//!
//! # Example
//!
//! ```no_run
//! use std::error::Error;
//! use solana_pay_kit::{
//!     client::{
//!         ClientPermissions, ClientProtocol, OriginPermissionOverride,
//!         PayKitClient, SolanaNetwork,
//!     },
//!     solana_keychain::TransactionSigner,
//! };
//!
//! async fn fetch_report(
//!     signer: impl TransactionSigner + 'static,
//! ) -> Result<(), Box<dyn Error>> {
//!     let origin = "https://api.example.com";
//!     let permissions = ClientPermissions::builder()
//!         .allow_origin(origin)?
//!         .only_network(SolanaNetwork::Mainnet)
//!         .max_amount_per_payment("$1.00".parse()?)
//!         .override_origin(
//!             OriginPermissionOverride::builder(origin)
//!                 .max_amount_per_payment("$5.00".parse()?)
//!                 .build()?,
//!         )
//!         .build()?;
//!
//!     let client = PayKitClient::builder()
//!         .signer(signer)
//!         .rpc_url("https://api.mainnet-beta.solana.com")
//!         .network(SolanaNetwork::Mainnet)
//!         .accept([ClientProtocol::X402, ClientProtocol::Mpp])
//!         .permissions(permissions)
//!         .build()?;
//!
//!     client.get(format!("{origin}/report")).send().await?;
//!     Ok(())
//! }
//! ```
//!
//! Global and exact-origin cap precedence is documented on
//! [`ClientPermissions`](crate::client::ClientPermissions). Stateful x402 `upto` and `batch-settlement` flows
//! remain available through [`crate::x402::client`].

mod permissions;

use std::sync::Arc;

use reqwest::{header::HeaderValue, Method, Request, Response, Url};
use serde::Serialize;
use solana_keychain::TransactionSigner;
use solana_rpc_client::rpc_client::RpcClient;

use crate::{
    mpp::{
        client::{build_credential_header_with_options, is_solana_charge_challenge},
        parse_www_authenticate_all,
        protocol::{intents::ChargeRequest, solana::MethodDetails},
        resolve_stablecoin_mint, WWW_AUTHENTICATE_HEADER,
    },
    x402::{
        client::exact::{build_payment_header, parse_x402_accepts},
        exact::{cluster_for_caip2_network, PaymentRequirements},
    },
};

pub use permissions::{
    AssetPermission, AuthorizedPayment, ClientPermissions, ClientPermissionsBuilder,
    OriginPermissionOverride, OriginPermissionOverrideBuilder, PaymentCandidate,
    PaymentDestination, PermissionConfigError, PermissionDenied, PermissionDeniedCode,
    PermissionRejection, SolanaNetwork, UsdAmount,
};

/// Payment protocols the high-level client can answer automatically.
///
/// The client's preference between them is the order passed to
/// [`PayKitClientBuilder::accept`], not the order of this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClientProtocol {
    /// Machine Payments Protocol `charge` challenges.
    Mpp,
    /// x402 `exact` payment requirements.
    X402,
}

/// A payment-aware HTTP client with mandatory pre-signing permission checks.
#[derive(Clone)]
pub struct PayKitClient {
    inner: Arc<PayKitClientInner>,
}

struct PayKitClientInner {
    http: reqwest::Client,
    signer: Arc<dyn TransactionSigner>,
    rpc_url: String,
    permissions: ClientPermissions,
    /// Accepted protocols in preference order, each at most once.
    protocols: Vec<ClientProtocol>,
}

/// The protocols a client answers when [`PayKitClientBuilder::accept`] is not
/// called, in preference order (docs/paykit-interface.md: "order is the
/// advertised preference order").
const DEFAULT_ACCEPT: [ClientProtocol; 2] = [ClientProtocol::X402, ClientProtocol::Mpp];

impl PayKitClient {
    /// Start a client builder.
    pub fn builder() -> PayKitClientBuilder {
        PayKitClientBuilder::default()
    }

    /// Start a permissioned GET request.
    pub fn get(&self, url: impl reqwest::IntoUrl) -> PayKitRequestBuilder {
        self.request(Method::GET, url)
    }

    /// Start a permissioned POST request.
    pub fn post(&self, url: impl reqwest::IntoUrl) -> PayKitRequestBuilder {
        self.request(Method::POST, url)
    }

    /// Start a permissioned request with an arbitrary HTTP method.
    pub fn request(&self, method: Method, url: impl reqwest::IntoUrl) -> PayKitRequestBuilder {
        PayKitRequestBuilder {
            client: self.clone(),
            request: self.inner.http.request(method, url),
        }
    }

    async fn execute(&self, request: Request) -> Result<Response, ClientError> {
        let request_url = request.url().clone();
        let mut retry = request
            .try_clone()
            .ok_or(ClientError::RequestBodyNotReplayable)?;
        let response = self.inner.http.execute(request).await?;
        if response.status() != reqwest::StatusCode::PAYMENT_REQUIRED {
            return Ok(response);
        }

        let response_url = response.url().clone();
        // The HTTP client never follows redirects (see `build`), so this only
        // fires if that invariant is broken. Replaying the original request
        // at another URL could leak caller credentials or turn a 303's
        // effective GET back into a POST; fail closed.
        if response_url != request_url {
            return Err(ClientError::RedirectedChallenge {
                from: request_url.to_string(),
                to: response_url.to_string(),
            });
        }
        let origin = response_url.origin().ascii_serialization();
        let headers = response_headers(response.headers());
        let body = read_challenge_body(response).await?;
        let body = body
            .as_deref()
            .and_then(|body| std::str::from_utf8(body).ok());
        let (offers, mut rejections) = self.collect_offers(&headers, body, &origin);
        if offers.is_empty() {
            return if rejections.is_empty() {
                Err(ClientError::NoSupportedChallenge)
            } else {
                Err(ClientError::PermissionDenied(PermissionDenied {
                    rejections,
                }))
            };
        }

        // Offers are in preference order. Each is authorized, then built and
        // signed; the authorization is what `credential_header` takes, so
        // nothing is signed past the permission layer. Building only reads
        // chain state and signs locally, so an offer that is denied or cannot
        // be built falls through to the next one before anything is sent
        // (RULINGS PAY1).
        let mut first_build_error = None;
        let mut credential = None;
        for offer in offers {
            let authorization = match self.inner.permissions.authorize(&offer.candidate()) {
                Ok(authorization) => authorization,
                Err(rejection) => {
                    rejections.push(rejection);
                    continue;
                }
            };
            match self.credential_header(&offer, authorization).await {
                Ok(header) => {
                    credential = Some(header);
                    break;
                }
                Err(error) => {
                    tracing::warn!(error = %error, "payment offer could not be built; trying the next one");
                    first_build_error.get_or_insert(error);
                }
            }
        }
        let Some((header_name, header_value)) = credential else {
            if !rejections.is_empty() {
                return Err(ClientError::PermissionDenied(PermissionDenied {
                    rejections,
                }));
            }
            // Every offer was either denied or failed to build, and none
            // was denied.
            return Err(first_build_error.expect("an unpaid offer was denied or failed to build"));
        };
        *retry.url_mut() = response_url.clone();
        retry.headers_mut().insert(header_name, header_value);
        // The paid retry goes to exactly the challenged URL. A 3xx answer is
        // handed back to the caller unfollowed, so the credential, caller
        // headers and body never reach a location the challenge did not name.
        let paid = self.inner.http.execute(retry).await?;
        if paid.url() != &response_url {
            return Err(ClientError::RedirectedPaidRetry {
                from: response_url.to_string(),
                to: paid.url().to_string(),
            });
        }
        Ok(paid)
    }

    /// The signed credential header for one authorized offer. Never sends.
    async fn credential_header(
        &self,
        offer: &PaymentOffer,
        authorization: AuthorizedPayment,
    ) -> Result<(reqwest::header::HeaderName, HeaderValue), ClientError> {
        let (header_name, header_value) = self.payment_header(offer, authorization).await?;
        let mut header_value = HeaderValue::from_str(&header_value)?;
        header_value.set_sensitive(true);
        Ok((header_name, header_value))
    }

    fn collect_offers(
        &self,
        headers: &[(String, String)],
        body: Option<&str>,
        origin: &str,
    ) -> (Vec<PaymentOffer>, Vec<PermissionRejection>) {
        // Offers are collected in preference order, so the first permitted
        // one belongs to the most preferred protocol that can be paid.
        let mut offers = Vec::new();
        let mut rejections = Vec::new();
        for protocol in &self.inner.protocols {
            match protocol {
                ClientProtocol::Mpp => {
                    let values = headers
                        .iter()
                        .filter(|(name, _)| name.eq_ignore_ascii_case(WWW_AUTHENTICATE_HEADER))
                        .map(|(_, value)| value.as_str());
                    for challenge in parse_www_authenticate_all(values)
                        .into_iter()
                        .filter_map(Result::ok)
                    {
                        match PaymentOffer::from_mpp(challenge, origin) {
                            Ok(Some(offer)) => offers.push(offer),
                            Ok(None) => {}
                            Err(rejection) => rejections.push(rejection),
                        }
                    }
                }
                ClientProtocol::X402 => {
                    for requirement in parse_x402_accepts(headers, body) {
                        match PaymentOffer::from_x402(requirement, origin) {
                            Ok(Some(offer)) => offers.push(offer),
                            Ok(None) => {}
                            Err(rejection) => rejections.push(rejection),
                        }
                    }
                }
            }
        }
        (offers, rejections)
    }

    async fn payment_header(
        &self,
        offer: &PaymentOffer,
        authorization: AuthorizedPayment,
    ) -> Result<(reqwest::header::HeaderName, String), ClientError> {
        let rpc = RpcClient::new(self.inner.rpc_url.clone());
        match &offer.source {
            PaymentSource::Mpp(challenge) => {
                let value = build_credential_header_with_options(
                    self.inner.signer.as_ref(),
                    &rpc,
                    challenge,
                    crate::mpp::client::BuildChargeTransactionOptions {
                        max_amount_base_units: authorization.max_amount_atomic(),
                        expected_network: Some(offer.terms.network.to_string()),
                        // The spend cap covers `request.amount` only, so split
                        // ATA rent the wallet would fund sits outside it.
                        payer_funded_ata_creation:
                            crate::mpp::client::PayerFundedAtaCreation::Decline,
                        ..Default::default()
                    },
                )
                .await?;
                Ok((reqwest::header::AUTHORIZATION, value))
            }
            PaymentSource::X402(requirement) => {
                let value =
                    build_payment_header(self.inner.signer.as_ref(), &rpc, requirement, None, None)
                        .await?;
                Ok((
                    reqwest::header::HeaderName::from_static("payment-signature"),
                    value,
                ))
            }
        }
    }
}

/// Largest 402 body the client reads, after content decoding. Only x402 v1
/// carries its offers in the body, and a challenge set is a few KiB; a body
/// past this is dropped unread and the offers in the headers still apply.
const MAX_CHALLENGE_BODY_BYTES: usize = 64 * 1024;

/// The 402 body, or `None` when it is larger than
/// [`MAX_CHALLENGE_BODY_BYTES`]. Counting decoded chunks bounds a compressed
/// body by what it inflates to, not by what crossed the wire.
async fn read_challenge_body(mut response: Response) -> Result<Option<Vec<u8>>, reqwest::Error> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_CHALLENGE_BODY_BYTES as u64)
    {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_CHALLENGE_BODY_BYTES {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// Builder for [`PayKitClient`].
#[derive(Default)]
pub struct PayKitClientBuilder {
    http: Option<reqwest::ClientBuilder>,
    signer: Option<Arc<dyn TransactionSigner>>,
    rpc_url: Option<String>,
    permissions: Option<ClientPermissions>,
    network: Option<SolanaNetwork>,
    protocols: Option<Vec<ClientProtocol>>,
}

impl PayKitClientBuilder {
    /// Set an owned transaction signer.
    pub fn signer<S>(mut self, signer: S) -> Self
    where
        S: TransactionSigner + 'static,
    {
        self.signer = Some(Arc::new(signer));
        self
    }

    /// Set a shared transaction signer.
    pub fn shared_signer(mut self, signer: Arc<dyn TransactionSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Set the Solana RPC used to build payment transactions.
    pub fn rpc_url(mut self, rpc_url: impl Into<String>) -> Self {
        self.rpc_url = Some(rpc_url.into());
        self
    }

    /// Set the client's Solana cluster. Defaults to `mainnet`.
    pub fn network(mut self, network: SolanaNetwork) -> Self {
        self.network = Some(network);
        self
    }

    /// Replace the default client permissions.
    pub fn permissions(mut self, permissions: ClientPermissions) -> Self {
        self.permissions = Some(permissions);
        self
    }

    /// Set the payment protocols this client may answer, in preference order.
    ///
    /// When a server offers more than one, the client pays the first protocol
    /// whose offer is permitted and can be built, and tries the next only when
    /// none of the earlier one's offers is. Defaults to `[X402, Mpp]`; pass
    /// `[ClientProtocol::Mpp, ClientProtocol::X402]` to prefer MPP. Each
    /// protocol may appear once; [`Self::build`] rejects a repeat.
    pub fn accept(mut self, protocols: impl IntoIterator<Item = ClientProtocol>) -> Self {
        self.protocols = Some(protocols.into_iter().collect());
        self
    }

    /// Configure the underlying HTTP client (timeouts, proxies, TLS, ...).
    ///
    /// The paid retry carries the payment credential, the caller's headers
    /// and the request body, so `build` replaces any redirect policy on this
    /// builder with one that never follows redirects. A 3xx response is
    /// returned to the caller as is.
    pub fn http_client(mut self, client: reqwest::ClientBuilder) -> Self {
        self.http = Some(client);
        self
    }

    /// Validate the configuration and build the client.
    pub fn build(self) -> Result<PayKitClient, ClientBuildError> {
        let signer = self.signer.ok_or(ClientBuildError::MissingSigner)?;
        let rpc_url = self.rpc_url.ok_or(ClientBuildError::MissingRpcUrl)?;
        Url::parse(&rpc_url).map_err(|_| ClientBuildError::InvalidRpcUrl)?;
        let network = self.network.unwrap_or(SolanaNetwork::Mainnet);
        let permissions = self.permissions.unwrap_or_else(|| {
            ClientPermissions::builder()
                .only_network(network)
                .build()
                .expect("default client permissions are valid")
        });
        let protocols = self.protocols.unwrap_or_else(|| DEFAULT_ACCEPT.to_vec());
        if protocols.is_empty() {
            return Err(ClientBuildError::NoAcceptedProtocols);
        }
        for (index, protocol) in protocols.iter().enumerate() {
            if protocols[..index].contains(protocol) {
                return Err(ClientBuildError::RepeatedProtocol(*protocol));
            }
        }
        debug_assert!(protocols.len() <= DEFAULT_ACCEPT.len());
        // The redirect policy is not caller-configurable: it is applied last
        // so it overrides whatever the supplied builder set.
        let http = self
            .http
            .unwrap_or_default()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(ClientBuildError::HttpClient)?;
        Ok(PayKitClient {
            inner: Arc::new(PayKitClientInner {
                http,
                signer,
                rpc_url,
                permissions,
                protocols,
            }),
        })
    }
}

/// Builder for one payment-aware HTTP request.
pub struct PayKitRequestBuilder {
    client: PayKitClient,
    request: reqwest::RequestBuilder,
}

impl PayKitRequestBuilder {
    /// Add one request header.
    pub fn header(mut self, key: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        self.request = self.request.header(key.as_ref(), value.as_ref());
        self
    }

    /// Set a replayable request body.
    pub fn body<T: Into<reqwest::Body>>(mut self, body: T) -> Self {
        self.request = self.request.body(body);
        self
    }

    /// Serialize a JSON request body.
    pub fn json<T: Serialize + ?Sized>(mut self, value: &T) -> Self {
        self.request = self.request.json(value);
        self
    }

    /// Send the request, answer one permitted 402 challenge, and retry once.
    pub async fn send(self) -> Result<Response, ClientError> {
        let request = self.request.build()?;
        self.client.execute(request).await
    }
}

enum PaymentSource {
    Mpp(Box<crate::mpp::PaymentChallenge>),
    X402(Box<PaymentRequirements>),
}

/// The canonical economic terms of one payment offer: who is paid, how much,
/// in which asset and on which network.
///
/// This is what [`ClientPermissions::authorize`] approves and what the signing
/// path pays, so callers that run their own negotiation (for example an MCP
/// server) should derive it with [`Self::from_mpp_charge`] or
/// [`Self::from_x402_exact`] rather than re-reading the challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentTerms {
    origin: String,
    network: SolanaNetwork,
    mint: String,
    amount: u64,
    destinations: Vec<PaymentDestination>,
}

impl PaymentTerms {
    /// Terms of an MPP Solana `charge` challenge, or `None` for a challenge
    /// this client does not answer (another method or intent, native SOL).
    ///
    /// Destinations are the primary `recipient` (paid `amount` minus the
    /// splits) followed by every `methodDetails.splits` entry in order.
    pub fn from_mpp_charge(
        challenge: &crate::mpp::PaymentChallenge,
        origin: &str,
    ) -> Result<Option<Self>, PermissionRejection> {
        if !is_solana_charge_challenge(challenge) {
            return Ok(None);
        }
        let request = challenge
            .request
            .decode::<ChargeRequest>()
            .map_err(|_| PermissionRejection::invalid_terms("invalid MPP charge request"))?;
        if request.currency.eq_ignore_ascii_case("SOL") {
            return Ok(None);
        }
        let details: MethodDetails = request
            .method_details
            .clone()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| PermissionRejection::invalid_terms("invalid MPP method details"))?
            .unwrap_or_default();
        let network = parse_network(details.network.as_deref().unwrap_or("mainnet"))
            .ok_or_else(|| PermissionRejection::invalid_terms("unsupported MPP network"))?;
        let mint = canonical_mint(&request.currency, network, "MPP")?;
        let amount: u64 = request
            .amount
            .parse()
            .map_err(|_| PermissionRejection::invalid_terms("invalid MPP payment amount"))?;

        let mut splits = Vec::new();
        let mut splits_total = 0u64;
        for split in details.splits.as_deref().unwrap_or_default() {
            let destination = PaymentDestination::new(
                parse_recipient(&split.recipient, "MPP split recipient")?,
                split
                    .amount
                    .parse()
                    .map_err(|_| PermissionRejection::invalid_terms("invalid MPP split amount"))?,
            );
            splits_total = splits_total
                .checked_add(destination.amount)
                .ok_or_else(|| PermissionRejection::invalid_terms("MPP splits overflow"))?;
            splits.push(destination);
        }
        let primary = amount
            .checked_sub(splits_total)
            .filter(|primary| *primary > 0)
            .ok_or_else(|| {
                PermissionRejection::invalid_terms("MPP splits leave nothing for the recipient")
            })?;
        let mut destinations = vec![PaymentDestination::new(
            parse_recipient(
                request.recipient.as_deref().ok_or_else(|| {
                    PermissionRejection::invalid_terms("MPP charge names no recipient")
                })?,
                "MPP recipient",
            )?,
            primary,
        )];
        destinations.extend(splits);

        Ok(Some(Self {
            origin: origin.to_string(),
            network,
            mint,
            amount,
            destinations,
        }))
    }

    /// Terms of an x402 `exact` requirement, or `None` for one this client
    /// does not answer (another scheme, native SOL). Destinations match the
    /// primary remainder and every split the exact builder signs.
    pub fn from_x402_exact(
        requirement: &PaymentRequirements,
        origin: &str,
    ) -> Result<Option<Self>, PermissionRejection> {
        if requirement.currency.eq_ignore_ascii_case("SOL") || !requirement.is_exact_scheme() {
            return Ok(None);
        }
        let network = cluster_for_caip2_network(&requirement.network)
            .and_then(parse_network)
            .ok_or_else(|| PermissionRejection::invalid_terms("unsupported x402 network"))?;
        if let Some(value) = requirement.cluster.as_deref() {
            let cluster = parse_network(value).ok_or_else(|| {
                PermissionRejection::invalid_terms("unsupported explicit x402 cluster")
            })?;
            if cluster != network {
                return Err(PermissionRejection::invalid_terms(
                    "x402 cluster does not match network",
                ));
            }
        }
        let mint = canonical_mint(&requirement.currency, network, "x402")?;
        let amount = requirement
            .amount
            .parse()
            .map_err(|_| PermissionRejection::invalid_terms("invalid x402 payment amount"))?;
        let destinations = if crate::x402::exact::uses_split_terms(requirement) {
            crate::x402::exact::payment_legs(requirement)
                .map_err(|error| PermissionRejection::invalid_terms(error.to_string()))?
                .into_iter()
                .map(|leg| PaymentDestination::new(leg.owner, leg.amount))
                .collect()
        } else {
            vec![PaymentDestination::new(
                parse_recipient(&requirement.recipient, "x402 payTo")?,
                amount,
            )]
        };
        Ok(Some(Self {
            origin: origin.to_string(),
            network,
            mint,
            amount,
            destinations,
        }))
    }

    /// Origin that issued the challenge.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Canonical Solana cluster.
    pub fn network(&self) -> SolanaNetwork {
        self.network
    }

    /// Base58 mint address of the paid asset.
    pub fn mint(&self) -> &str {
        &self.mint
    }

    /// Total amount in the asset's atomic units.
    pub fn amount(&self) -> u64 {
        self.amount
    }

    /// Every account the payment transfers to, primary recipient first. The
    /// amounts sum to [`Self::amount`].
    pub fn destinations(&self) -> &[PaymentDestination] {
        &self.destinations
    }

    /// The view presented to [`ClientPermissions::authorize`].
    pub fn candidate(&self) -> PaymentCandidate<'_> {
        PaymentCandidate::new(
            &self.origin,
            self.network,
            &self.mint,
            self.amount,
            &self.destinations,
        )
    }
}

fn canonical_mint(
    currency: &str,
    network: SolanaNetwork,
    protocol: &str,
) -> Result<String, PermissionRejection> {
    let mint = resolve_stablecoin_mint(currency, Some(network.as_str()))
        .ok_or_else(|| PermissionRejection::invalid_terms(format!("unsupported {protocol} asset")))?
        .parse::<solana_pubkey::Pubkey>()
        .map_err(|_| PermissionRejection::invalid_terms(format!("invalid {protocol} asset mint")))?
        .to_string();
    if is_other_cluster_mint(&mint, network) {
        return Err(PermissionRejection::invalid_terms(format!(
            "{protocol} asset mint belongs to another network"
        )));
    }
    Ok(mint)
}

fn parse_recipient(value: &str, label: &str) -> Result<solana_pubkey::Pubkey, PermissionRejection> {
    value
        .parse()
        .map_err(|_| PermissionRejection::invalid_terms(format!("invalid {label}")))
}

/// A permitted offer and the challenge its terms were derived from.
struct PaymentOffer {
    terms: PaymentTerms,
    source: PaymentSource,
}

impl PaymentOffer {
    fn from_mpp(
        challenge: crate::mpp::PaymentChallenge,
        origin: &str,
    ) -> Result<Option<Self>, PermissionRejection> {
        Ok(
            PaymentTerms::from_mpp_charge(&challenge, origin)?.map(|terms| Self {
                terms,
                source: PaymentSource::Mpp(Box::new(challenge)),
            }),
        )
    }

    fn from_x402(
        mut requirement: PaymentRequirements,
        origin: &str,
    ) -> Result<Option<Self>, PermissionRejection> {
        // An `exact` offer without the required `extra.feePayer` (RULINGS
        // S1) names no sponsor to co-sign and broadcast, so a self-paid
        // transaction would reach a server that cannot settle it. Skip it so
        // the next offer or protocol answers before anything is signed.
        if requirement.fee_payer_key.is_none() {
            return Ok(None);
        }
        let Some(terms) = PaymentTerms::from_x402_exact(&requirement, origin)? else {
            return Ok(None);
        };
        // The signing path must consume the same canonical cluster that was
        // authorized; never retain an unchecked wire value.
        requirement.cluster = Some(terms.network.as_str().to_string());
        Ok(Some(Self {
            terms,
            source: PaymentSource::X402(Box::new(requirement)),
        }))
    }

    fn candidate(&self) -> PaymentCandidate<'_> {
        self.terms.candidate()
    }
}

/// True when `mint` is a known stablecoin deployed on a different cluster than
/// `network`. Approving "devnet USDC" must not sign a transfer of the mainnet
/// mint. Localnet forks mainnet, so mainnet mints are valid there.
fn is_other_cluster_mint(mint: &str, network: SolanaNetwork) -> bool {
    use crate::core::mints;
    const MAINNET: &[&str] = &[
        mints::USDC_MAINNET,
        mints::USDT_MAINNET,
        mints::USDG_MAINNET,
        mints::PYUSD_MAINNET,
        mints::CASH_MAINNET,
        mints::USDPT_MAINNET,
    ];
    const DEVNET: &[&str] = &[
        mints::USDC_DEVNET,
        mints::USDTEST_DEVNET,
        mints::USDG_DEVNET,
        mints::PYUSD_DEVNET,
    ];
    match network {
        SolanaNetwork::Mainnet => DEVNET.contains(&mint),
        SolanaNetwork::Devnet => MAINNET.contains(&mint),
        SolanaNetwork::Localnet => false,
    }
}

fn parse_network(value: &str) -> Option<SolanaNetwork> {
    match value {
        "mainnet" | "mainnet-beta" => Some(SolanaNetwork::Mainnet),
        "devnet" => Some(SolanaNetwork::Devnet),
        "localnet" => Some(SolanaNetwork::Localnet),
        _ => cluster_for_caip2_network(value)
            .filter(|cluster| *cluster != value)
            .and_then(parse_network),
    }
}

fn response_headers(headers: &reqwest::header::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect()
}

/// Invalid high-level client construction.
#[derive(Debug, thiserror::Error)]
pub enum ClientBuildError {
    /// No transaction signer was configured.
    #[error("PayKitClient requires a transaction signer")]
    MissingSigner,
    /// No Solana RPC URL was configured.
    #[error("PayKitClient requires an RPC URL")]
    MissingRpcUrl,
    /// The configured Solana RPC URL is not an absolute URL.
    #[error("PayKitClient RPC URL is invalid")]
    InvalidRpcUrl,
    /// The accepted-protocol set was explicitly configured as empty.
    #[error("PayKitClient must accept at least one payment protocol")]
    NoAcceptedProtocols,
    /// A protocol was listed more than once in the accepted preference order.
    #[error("PayKitClient accepts {0:?} more than once")]
    RepeatedProtocol(ClientProtocol),
    /// The underlying HTTP client could not be built.
    #[error("PayKitClient HTTP client is invalid: {0}")]
    HttpClient(#[source] reqwest::Error),
}

/// Failure while sending or paying a client request.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Sending the initial or paid HTTP request failed.
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// A generated payment credential was not a valid HTTP header value.
    #[error("payment header is invalid: {0}")]
    InvalidHeader(#[from] reqwest::header::InvalidHeaderValue),
    /// The request body cannot be cloned for the paid retry.
    #[error("request body cannot be replayed after payment")]
    RequestBodyNotReplayable,
    /// The 402 was reached through a redirect whose effective request state is
    /// unavailable for a safe replay.
    #[error("refusing to pay redirected challenge from {from} to {to}")]
    RedirectedChallenge {
        /// Original request URL.
        from: String,
        /// Final URL that returned the 402.
        to: String,
    },
    /// The paid retry was answered from a URL other than the one that
    /// issued the challenge.
    #[error("paid retry to {from} was answered from {to}")]
    RedirectedPaidRetry {
        /// URL the paid retry was sent to.
        from: String,
        /// Final URL that answered it.
        to: String,
    },
    /// The 402 did not contain a supported MPP charge or x402 exact offer.
    #[error("402 response contains no supported Solana payment challenge")]
    NoSupportedChallenge,
    /// Every supported offer was rejected by the configured permissions.
    #[error(transparent)]
    PermissionDenied(#[from] PermissionDenied),
    /// MPP challenge parsing or payment construction failed.
    #[error("MPP payment failed: {0}")]
    Mpp(#[from] crate::mpp::Error),
    /// x402 challenge parsing or payment construction failed.
    #[error("x402 payment failed: {0}")]
    X402(#[from] crate::x402::Error),
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };

    use async_trait::async_trait;
    use axum::{
        extract::State,
        http::{HeaderMap, StatusCode},
        response::{IntoResponse, Redirect},
        routing::get,
        Router,
    };
    use base64::Engine;
    use solana_hash::Hash;
    use solana_keychain::{memory::MemorySigner, SignTransactionResult, SignerError, SolanaSigner};
    use solana_pubkey::Pubkey;
    use solana_signature::Signature;
    use solana_transaction::versioned::VersionedTransaction;

    use super::*;
    use crate::{
        core::mints::USDC_MAINNET,
        mpp::{
            protocol::{
                core::Base64UrlJson,
                solana::{programs::TOKEN_PROGRAM, Split},
            },
            PaymentChallenge,
        },
        x402::exact::{SOLANA_DEVNET, SOLANA_MAINNET},
    };

    /// The sponsor every x402 test offer names in `extra.feePayer` (RULINGS S1).
    const TEST_FEE_PAYER: &str = "EwWqGE4ZFKLofuestmU4LDdK7XM1N4ALgdZccwYugwGd";

    #[derive(Clone)]
    struct ChallengeState {
        payment_required: String,
        saw_payment: Arc<AtomicBool>,
    }

    #[derive(Clone)]
    struct DualChallengeState {
        mpp: String,
        x402: String,
        saw_x402_payment: Arc<AtomicBool>,
        saw_mpp_payment: Arc<AtomicBool>,
    }

    /// A server offering an MPP charge and an x402 `exact` payment for one
    /// resource, recording which rail paid.
    struct DualServer {
        url: String,
        saw_x402_payment: Arc<AtomicBool>,
        saw_mpp_payment: Arc<AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    async fn paid_resource(
        State(state): State<ChallengeState>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        if headers.contains_key("payment-signature") {
            state.saw_payment.store(true, Ordering::SeqCst);
            return (StatusCode::OK, "paid").into_response();
        }
        (
            StatusCode::PAYMENT_REQUIRED,
            [("payment-required", state.payment_required)],
            "payment required",
        )
            .into_response()
    }

    async fn challenge_server(
        amount: u64,
        recipient: Pubkey,
    ) -> (String, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
        let envelope = serde_json::json!({
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": SOLANA_MAINNET,
                "amount": amount.to_string(),
                "asset": USDC_MAINNET,
                "payTo": recipient.to_string(),
                "maxTimeoutSeconds": 300,
                "extra": {
                    "feePayer": TEST_FEE_PAYER,
                    "decimals": 6,
                    "tokenProgram": TOKEN_PROGRAM,
                    "recentBlockhash": Hash::new_unique().to_string(),
                }
            }]
        });
        let payment_required = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&envelope).unwrap());
        let saw_payment = Arc::new(AtomicBool::new(false));
        let app = Router::new()
            .route("/report", get(paid_resource))
            .with_state(ChallengeState {
                payment_required,
                saw_payment: saw_payment.clone(),
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/report"), saw_payment, task)
    }

    async fn mpp_paid_resource(
        State(state): State<ChallengeState>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        if headers.contains_key(reqwest::header::AUTHORIZATION) {
            state.saw_payment.store(true, Ordering::SeqCst);
            return (StatusCode::OK, "paid").into_response();
        }
        (
            StatusCode::PAYMENT_REQUIRED,
            [(WWW_AUTHENTICATE_HEADER, state.payment_required)],
            "payment required",
        )
            .into_response()
    }

    async fn mpp_challenge_server(
        amount: u64,
        recipient: Pubkey,
    ) -> (String, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
        mpp_challenge_server_with_network(amount, recipient, Some("mainnet")).await
    }

    async fn mpp_challenge_server_with_network(
        amount: u64,
        recipient: Pubkey,
        network: Option<&str>,
    ) -> (String, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
        let details = MethodDetails {
            network: network.map(str::to_string),
            decimals: Some(6),
            token_program: Some(TOKEN_PROGRAM.to_string()),
            recent_blockhash: Some(Hash::new_unique().to_string()),
            ..Default::default()
        };
        mpp_challenge_server_with_details(amount, "USDC", recipient, details).await
    }

    async fn mpp_challenge_server_with_details(
        amount: u64,
        currency: &str,
        recipient: Pubkey,
        details: MethodDetails,
    ) -> (String, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
        let request = ChargeRequest {
            amount: amount.to_string(),
            currency: currency.to_string(),
            recipient: Some(recipient.to_string()),
            method_details: Some(serde_json::to_value(details).unwrap()),
            ..Default::default()
        };
        let challenge = PaymentChallenge::new(
            "permission-test",
            "127.0.0.1",
            "solana",
            "charge",
            Base64UrlJson::from_typed(&request).unwrap(),
        );
        let saw_payment = Arc::new(AtomicBool::new(false));
        let app = Router::new()
            .route("/report", get(mpp_paid_resource))
            .with_state(ChallengeState {
                payment_required: challenge.to_header().unwrap(),
                saw_payment: saw_payment.clone(),
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/report"), saw_payment, task)
    }

    async fn malformed_x402_server() -> (String, tokio::task::JoinHandle<()>) {
        let envelope = serde_json::json!({
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": SOLANA_MAINNET,
                "amount": "not-an-integer",
                "asset": USDC_MAINNET,
                "payTo": Pubkey::new_unique().to_string(),
                "maxTimeoutSeconds": 300,
                "extra": {
                    "feePayer": TEST_FEE_PAYER, "decimals": 6, "tokenProgram": TOKEN_PROGRAM }
            }]
        });
        let payment_required = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&envelope).unwrap());
        let app = Router::new().route(
            "/report",
            get(move || {
                let payment_required = payment_required.clone();
                async move {
                    (
                        StatusCode::PAYMENT_REQUIRED,
                        [("payment-required", payment_required)],
                        "payment required",
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/report"), task)
    }

    async fn explicit_cluster_x402_server(
        cluster: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let envelope = serde_json::json!({
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": SOLANA_DEVNET,
                "cluster": cluster,
                "amount": "500000",
                "asset": "USDC",
                "payTo": Pubkey::new_unique().to_string(),
                "maxTimeoutSeconds": 300,
                "extra": {
                    "feePayer": TEST_FEE_PAYER,
                    "decimals": 6,
                    "tokenProgram": TOKEN_PROGRAM,
                    "recentBlockhash": Hash::new_unique().to_string(),
                }
            }]
        });
        let payment_required = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&envelope).unwrap());
        let app = Router::new().route(
            "/report",
            get(move || {
                let payment_required = payment_required.clone();
                async move {
                    (
                        StatusCode::PAYMENT_REQUIRED,
                        [("payment-required", payment_required)],
                        "payment required",
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/report"), task)
    }

    async fn redirected_challenge_server(
        recipient: Pubkey,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let envelope = serde_json::json!({
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": SOLANA_MAINNET,
                "amount": "500000",
                "asset": USDC_MAINNET,
                "payTo": recipient.to_string(),
                "maxTimeoutSeconds": 300,
                "extra": {
                    "feePayer": TEST_FEE_PAYER,
                    "decimals": 6,
                    "tokenProgram": TOKEN_PROGRAM,
                    "recentBlockhash": Hash::new_unique().to_string(),
                }
            }]
        });
        let payment_required = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&envelope).unwrap());
        let app = Router::new()
            .route("/start", get(|| async { Redirect::temporary("/report") }))
            .route(
                "/report",
                get(move || {
                    let payment_required = payment_required.clone();
                    async move {
                        (
                            StatusCode::PAYMENT_REQUIRED,
                            [("payment-required", payment_required)],
                            "payment required",
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/start"), task)
    }

    async fn dual_paid_resource(
        State(state): State<DualChallengeState>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        let x402_paid = headers.contains_key("payment-signature");
        let mpp_paid = headers.contains_key(reqwest::header::AUTHORIZATION);
        assert!(
            !(x402_paid && mpp_paid),
            "a paid retry carries one credential"
        );
        if x402_paid {
            state.saw_x402_payment.store(true, Ordering::SeqCst);
            return (StatusCode::OK, "paid").into_response();
        }
        if mpp_paid {
            state.saw_mpp_payment.store(true, Ordering::SeqCst);
            return (StatusCode::OK, "paid").into_response();
        }
        (
            StatusCode::PAYMENT_REQUIRED,
            [
                (WWW_AUTHENTICATE_HEADER, state.mpp),
                ("payment-required", state.x402),
            ],
            "payment required",
        )
            .into_response()
    }

    /// MPP over the default USD 1.00 cap (denied), x402 under it.
    async fn dual_challenge_server(
        recipient: Pubkey,
    ) -> (String, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
        let server = dual_server(2_000_000, 500_000, recipient).await;
        (server.url, server.saw_x402_payment, server.task)
    }

    async fn dual_server(mpp_amount: u64, x402_amount: u64, recipient: Pubkey) -> DualServer {
        let extra = serde_json::json!({
            "feePayer": TEST_FEE_PAYER,
            "decimals": 6,
            "tokenProgram": TOKEN_PROGRAM,
            "recentBlockhash": Hash::new_unique().to_string(),
        });
        dual_server_with_x402_extra(mpp_amount, x402_amount, recipient, extra).await
    }

    /// A [`dual_server`] whose x402 offer carries `x402_extra` as its `extra`.
    async fn dual_server_with_x402_extra(
        mpp_amount: u64,
        x402_amount: u64,
        recipient: Pubkey,
        x402_extra: serde_json::Value,
    ) -> DualServer {
        let mpp_request = ChargeRequest {
            amount: mpp_amount.to_string(),
            currency: "USDC".to_string(),
            recipient: Some(recipient.to_string()),
            method_details: Some(
                serde_json::to_value(MethodDetails {
                    network: Some("mainnet".to_string()),
                    decimals: Some(6),
                    token_program: Some(TOKEN_PROGRAM.to_string()),
                    recent_blockhash: Some(Hash::new_unique().to_string()),
                    ..Default::default()
                })
                .unwrap(),
            ),
            ..Default::default()
        };
        let mpp = PaymentChallenge::new(
            "fallback-test",
            "127.0.0.1",
            "solana",
            "charge",
            Base64UrlJson::from_typed(&mpp_request).unwrap(),
        )
        .to_header()
        .unwrap();
        let envelope = serde_json::json!({
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": SOLANA_MAINNET,
                "amount": x402_amount.to_string(),
                "asset": USDC_MAINNET,
                "payTo": recipient.to_string(),
                "maxTimeoutSeconds": 300,
                "extra": x402_extra,
            }]
        });
        let x402 = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&envelope).unwrap());
        let saw_x402_payment = Arc::new(AtomicBool::new(false));
        let saw_mpp_payment = Arc::new(AtomicBool::new(false));
        let app = Router::new()
            .route("/report", get(dual_paid_resource))
            .with_state(DualChallengeState {
                mpp,
                x402,
                saw_x402_payment: saw_x402_payment.clone(),
                saw_mpp_payment: saw_mpp_payment.clone(),
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        DualServer {
            url: format!("http://{address}/report"),
            saw_x402_payment,
            saw_mpp_payment,
            task,
        }
    }

    fn test_signer() -> MemorySigner {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let mut keypair = [0u8; 64];
        keypair[..32].copy_from_slice(signing_key.as_bytes());
        keypair[32..].copy_from_slice(signing_key.verifying_key().as_bytes());
        MemorySigner::from_bytes(&keypair).unwrap()
    }

    struct CountingSigner {
        calls: Arc<AtomicUsize>,
        pubkey: Pubkey,
    }

    #[async_trait]
    impl SolanaSigner for CountingSigner {
        fn pubkey(&self) -> Pubkey {
            self.pubkey
        }

        async fn sign_message(&self, _message: &[u8]) -> Result<Signature, SignerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(SignerError::SigningFailed("must not sign".to_string()))
        }

        async fn is_available(&self) -> bool {
            true
        }
    }

    #[async_trait]
    impl TransactionSigner for CountingSigner {
        async fn sign_transaction(
            &self,
            _transaction: &mut VersionedTransaction,
        ) -> Result<SignTransactionResult, SignerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(SignerError::SigningFailed("must not sign".to_string()))
        }
    }

    #[test]
    fn client_builder_requires_signer_rpc_and_protocol() {
        assert!(matches!(
            PayKitClient::builder()
                .rpc_url("http://localhost:8899")
                .build(),
            Err(ClientBuildError::MissingSigner)
        ));
        assert!(matches!(
            PayKitClient::builder().signer(test_signer()).build(),
            Err(ClientBuildError::MissingRpcUrl)
        ));
        assert!(matches!(
            PayKitClient::builder()
                .signer(test_signer())
                .rpc_url("http://localhost:8899")
                .accept([])
                .build(),
            Err(ClientBuildError::NoAcceptedProtocols)
        ));
    }

    #[tokio::test]
    async fn permitted_x402_challenge_is_signed_and_retried() {
        let signer = test_signer();
        let (url, saw_payment, task) = challenge_server(500_000, Pubkey::new_unique()).await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap();

        let response = client.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(saw_payment.load(Ordering::SeqCst));
        task.abort();
    }

    #[tokio::test]
    async fn permitted_mpp_challenge_is_signed_and_retried() {
        let signer = test_signer();
        let (url, saw_payment, task) = mpp_challenge_server(500_000, Pubkey::new_unique()).await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::Mpp])
            .build()
            .unwrap();

        let response = client.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(saw_payment.load(Ordering::SeqCst));
        task.abort();
    }

    #[tokio::test]
    async fn payer_funded_split_ata_rent_is_declined_before_signing() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingSigner {
            calls: calls.clone(),
            pubkey: Pubkey::new_unique(),
        };
        let splits = (0..8)
            .map(|_| Split {
                recipient: Pubkey::new_unique().to_string(),
                amount: "1".to_string(),
                ata_creation_required: Some(true),
                label: None,
                memo: None,
            })
            .collect();
        let details = MethodDetails {
            network: Some("mainnet".to_string()),
            decimals: Some(6),
            token_program: Some(TOKEN_PROGRAM.to_string()),
            recent_blockhash: Some(Hash::new_unique().to_string()),
            splits: Some(splits),
            ..Default::default()
        };
        let (url, saw_payment, task) =
            mpp_challenge_server_with_details(500_000, USDC_MAINNET, Pubkey::new_unique(), details)
                .await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url("http://127.0.0.1:1")
            .accept([ClientProtocol::Mpp])
            .build()
            .unwrap();

        let error = client.get(url).send().await.unwrap_err();
        assert!(
            matches!(
                error,
                ClientError::Mpp(crate::mpp::Error::PayerFundedAtaCreationDeclined)
            ),
            "{error:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!saw_payment.load(Ordering::SeqCst));
        task.abort();
    }

    #[tokio::test]
    async fn omitted_mpp_network_uses_the_mainnet_default_at_signing() {
        let signer = test_signer();
        let (url, saw_payment, task) =
            mpp_challenge_server_with_network(500_000, Pubkey::new_unique(), None).await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::Mpp])
            .build()
            .unwrap();

        let response = client.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(saw_payment.load(Ordering::SeqCst));
        task.abort();
    }

    #[tokio::test]
    async fn malformed_supported_offer_returns_structured_denial() {
        let (url, task) = malformed_x402_server().await;
        let client = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap();

        let error = client.get(url).send().await.unwrap_err();
        let ClientError::PermissionDenied(denial) = error else {
            panic!("expected permission denial");
        };
        assert_eq!(
            denial.rejections[0].code,
            PermissionDeniedCode::InvalidChallengeTerms
        );
        task.abort();
    }

    #[tokio::test]
    async fn unsupported_explicit_x402_cluster_is_denied_before_signing() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingSigner {
            calls: calls.clone(),
            pubkey: Pubkey::new_unique(),
        };
        let (url, task) = explicit_cluster_x402_server("bogus").await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .network(SolanaNetwork::Devnet)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap();

        let error = client.get(url).send().await.unwrap_err();
        let ClientError::PermissionDenied(denial) = error else {
            panic!("expected permission denial");
        };
        assert_eq!(
            denial.rejections[0].code,
            PermissionDeniedCode::InvalidChallengeTerms
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        task.abort();
    }

    #[tokio::test]
    async fn conflicting_x402_cluster_is_denied_before_signing() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingSigner {
            calls: calls.clone(),
            pubkey: Pubkey::new_unique(),
        };
        let (url, task) = explicit_cluster_x402_server("localnet").await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .network(SolanaNetwork::Localnet)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap();

        let error = client.get(url).send().await.unwrap_err();
        let ClientError::PermissionDenied(denial) = error else {
            panic!("expected permission denial");
        };
        assert_eq!(
            denial.rejections[0].code,
            PermissionDeniedCode::InvalidChallengeTerms
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        task.abort();
    }

    #[tokio::test]
    async fn redirect_to_a_402_is_not_followed_or_signed() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingSigner {
            calls: calls.clone(),
            pubkey: Pubkey::new_unique(),
        };
        let (url, task) = redirected_challenge_server(Pubkey::new_unique()).await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap();

        let response = client.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        task.abort();
    }

    #[tokio::test]
    async fn denied_mpp_offer_falls_back_to_permitted_x402_offer() {
        let signer = test_signer();
        let (url, saw_x402_payment, task) = dual_challenge_server(Pubkey::new_unique()).await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::Mpp, ClientProtocol::X402])
            .build()
            .unwrap();

        let response = client.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(saw_x402_payment.load(Ordering::SeqCst));
        task.abort();
    }

    /// Which rail paid a [`DualServer`] request; panics unless exactly one did.
    fn paid_rail(server: &DualServer) -> ClientProtocol {
        let x402 = server.saw_x402_payment.load(Ordering::SeqCst);
        let mpp = server.saw_mpp_payment.load(Ordering::SeqCst);
        assert!(x402 != mpp, "exactly one rail pays: x402={x402} mpp={mpp}");
        if x402 {
            ClientProtocol::X402
        } else {
            ClientProtocol::Mpp
        }
    }

    #[tokio::test]
    async fn default_client_pays_over_x402_when_both_are_permitted() {
        let server = dual_server(500_000, 500_000, Pubkey::new_unique()).await;
        let client = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .build()
            .unwrap();

        let response = client.get(&server.url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(paid_rail(&server), ClientProtocol::X402);
        server.task.abort();
    }

    #[tokio::test]
    async fn denied_x402_offer_falls_back_to_permitted_mpp_offer() {
        // x402 over the default USD 1.00 cap, MPP under it.
        let server = dual_server(500_000, 2_000_000, Pubkey::new_unique()).await;
        let client = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .build()
            .unwrap();

        let response = client.get(&server.url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(paid_rail(&server), ClientProtocol::Mpp);
        server.task.abort();
    }

    #[tokio::test]
    async fn x402_offer_without_fee_payer_falls_back_to_mpp() {
        // A gate with no sponsor cannot settle a self-paid x402 transaction,
        // so the client skips the offer and pays the permitted MPP one.
        let extra = serde_json::json!({
            "decimals": 6,
            "tokenProgram": TOKEN_PROGRAM,
            "recentBlockhash": Hash::new_unique().to_string(),
        });
        let server =
            dual_server_with_x402_extra(500_000, 500_000, Pubkey::new_unique(), extra).await;
        let client = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .build()
            .unwrap();

        let response = client.get(&server.url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(paid_rail(&server), ClientProtocol::Mpp);
        server.task.abort();
    }

    #[tokio::test]
    async fn x402_offer_without_fee_payer_is_not_signed_alone() {
        let (url, saw_payment, task) = x402_offer_server(serde_json::json!({
            "scheme": "exact",
            "network": SOLANA_MAINNET,
            "amount": "500000",
            "asset": USDC_MAINNET,
            "payTo": Pubkey::new_unique().to_string(),
            "maxTimeoutSeconds": 300,
            "extra": {
                "decimals": 6,
                "tokenProgram": TOKEN_PROGRAM,
                "recentBlockhash": Hash::new_unique().to_string(),
            }
        }))
        .await;
        let client = x402_test_client().await;

        let error = client.get(url).send().await.unwrap_err();
        assert!(
            matches!(error, ClientError::NoSupportedChallenge),
            "{error:?}"
        );
        assert!(!saw_payment.load(Ordering::SeqCst));
        task.abort();
    }

    /// An x402 offer that passes permissions but cannot be built: its
    /// `extra.feePayer` is not a public key.
    fn unbuildable_x402_extra() -> serde_json::Value {
        serde_json::json!({
            "feePayer": "not-a-pubkey",
            "decimals": 6,
            "tokenProgram": TOKEN_PROGRAM,
            "recentBlockhash": Hash::new_unique().to_string(),
        })
    }

    #[tokio::test]
    async fn x402_offer_that_cannot_be_built_falls_back_to_mpp() {
        // RULINGS PAY1: before anything is sent, an offer that cannot be
        // built hands the 402 to the next protocol.
        let server = dual_server_with_x402_extra(
            500_000,
            500_000,
            Pubkey::new_unique(),
            unbuildable_x402_extra(),
        )
        .await;
        let client = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .build()
            .unwrap();

        let response = client.get(&server.url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(paid_rail(&server), ClientProtocol::Mpp);
        server.task.abort();
    }

    #[tokio::test]
    async fn build_error_is_returned_when_no_other_offer_can_pay() {
        let server = dual_server_with_x402_extra(
            500_000,
            500_000,
            Pubkey::new_unique(),
            unbuildable_x402_extra(),
        )
        .await;
        let client = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap();

        let error = client.get(&server.url).send().await.unwrap_err();
        assert!(matches!(error, ClientError::X402(_)), "{error:?}");
        assert!(!server.saw_x402_payment.load(Ordering::SeqCst));
        assert!(!server.saw_mpp_payment.load(Ordering::SeqCst));
        server.task.abort();
    }

    #[tokio::test]
    async fn accept_order_puts_mpp_first() {
        let server = dual_server(500_000, 500_000, Pubkey::new_unique()).await;
        let client = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::Mpp, ClientProtocol::X402])
            .build()
            .unwrap();

        let response = client.get(&server.url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(paid_rail(&server), ClientProtocol::Mpp);
        server.task.abort();
    }

    #[tokio::test]
    async fn default_client_pays_the_only_offered_protocol() {
        let rpc_url = live_rpc().await;
        let client = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(rpc_url)
            .build()
            .unwrap();

        let (url, saw_mpp_payment, task) =
            mpp_challenge_server(500_000, Pubkey::new_unique()).await;
        assert_eq!(
            client.get(url).send().await.unwrap().status(),
            StatusCode::OK
        );
        assert!(saw_mpp_payment.load(Ordering::SeqCst));
        task.abort();

        let (url, saw_x402_payment, task) = challenge_server(500_000, Pubkey::new_unique()).await;
        assert_eq!(
            client.get(url).send().await.unwrap().status(),
            StatusCode::OK
        );
        assert!(saw_x402_payment.load(Ordering::SeqCst));
        task.abort();
    }

    #[test]
    fn client_builder_rejects_a_repeated_protocol() {
        assert!(matches!(
            PayKitClient::builder()
                .signer(test_signer())
                .rpc_url("http://localhost:8899")
                .accept([
                    ClientProtocol::X402,
                    ClientProtocol::Mpp,
                    ClientProtocol::X402
                ])
                .build(),
            Err(ClientBuildError::RepeatedProtocol(ClientProtocol::X402))
        ));
    }

    #[tokio::test]
    async fn denied_challenge_never_invokes_the_signer() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingSigner {
            calls: calls.clone(),
            pubkey: Pubkey::new_unique(),
        };
        let (url, saw_payment, task) = challenge_server(1_000_001, Pubkey::new_unique()).await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap();

        let error = client.get(url).send().await.unwrap_err();
        let ClientError::PermissionDenied(denial) = error else {
            panic!("expected permission denial");
        };
        assert_eq!(
            denial.rejections[0].code,
            PermissionDeniedCode::AmountExceedsLimit
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!saw_payment.load(Ordering::SeqCst));
        task.abort();
    }

    /// A response body that never ends.
    struct EndlessBody;

    impl http_body::Body for EndlessBody {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(Some(Ok(http_body::Frame::data(
                axum::body::Bytes::from_static(&[b' '; 16 * 1024]),
            ))))
        }
    }

    /// Serve a 402 whose body is `body`, plus the x402 offer in the
    /// `PAYMENT-REQUIRED` header when `header` is set.
    async fn challenge_body_server(
        header: Option<String>,
        body: fn() -> axum::body::Body,
    ) -> (String, Arc<AtomicBool>) {
        let saw_payment = Arc::new(AtomicBool::new(false));
        let seen = saw_payment.clone();
        let app = Router::new().route(
            "/report",
            get(move |headers: HeaderMap| {
                let header = header.clone();
                let seen = seen.clone();
                async move {
                    if headers.contains_key("payment-signature") {
                        seen.store(true, Ordering::SeqCst);
                        return (StatusCode::OK, "paid").into_response();
                    }
                    let mut response = axum::response::Response::new(body());
                    *response.status_mut() = StatusCode::PAYMENT_REQUIRED;
                    if let Some(header) = header {
                        response
                            .headers_mut()
                            .insert("payment-required", header.parse().unwrap());
                    }
                    response
                }
            }),
        );
        (format!("{}/report", serve(app).await), saw_payment)
    }

    async fn x402_test_client() -> PayKitClient {
        PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap()
    }

    fn endless() -> axum::body::Body {
        axum::body::Body::new(EndlessBody)
    }

    #[tokio::test]
    async fn an_endless_challenge_body_is_not_buffered() {
        let (url, saw_payment) = challenge_body_server(None, endless).await;
        let client = x402_test_client().await;
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(10), client.get(url).send())
                .await
                .expect("the client stops reading an oversized 402 body");
        assert!(matches!(result, Err(ClientError::NoSupportedChallenge)));
        assert!(!saw_payment.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn header_offers_are_paid_past_an_oversized_body() {
        let (url, saw_payment) =
            challenge_body_server(Some(x402_challenge_header()), endless).await;
        let client = x402_test_client().await;
        let response =
            tokio::time::timeout(std::time::Duration::from_secs(10), client.get(url).send())
                .await
                .expect("the client stops reading an oversized 402 body")
                .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(saw_payment.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn an_oversized_body_offer_is_ignored_and_a_small_one_is_paid() {
        fn body_offer(padding: usize) -> axum::body::Body {
            let header = x402_challenge_header();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(header)
                .unwrap();
            let mut envelope: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
            envelope["padding"] = serde_json::json!(" ".repeat(padding));
            axum::body::Body::from(serde_json::to_vec(&envelope).unwrap())
        }
        let (url, saw_payment) = challenge_body_server(None, || body_offer(0)).await;
        let response = x402_test_client().await.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(saw_payment.load(Ordering::SeqCst));

        let (url, saw_payment) =
            challenge_body_server(None, || body_offer(MAX_CHALLENGE_BODY_BYTES)).await;
        let error = x402_test_client().await.get(url).send().await.unwrap_err();
        assert!(
            matches!(error, ClientError::NoSupportedChallenge),
            "{error}"
        );
        assert!(!saw_payment.load(Ordering::SeqCst));
    }

    /// Serve a single-offer x402 402 whose paid retry is recorded.
    async fn x402_offer_server(
        accept: serde_json::Value,
    ) -> (String, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
        let envelope = serde_json::json!({ "x402Version": 2, "accepts": [accept] });
        let payment_required = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&envelope).unwrap());
        let saw_payment = Arc::new(AtomicBool::new(false));
        let app = Router::new()
            .route("/report", get(paid_resource))
            .with_state(ChallengeState {
                payment_required,
                saw_payment: saw_payment.clone(),
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/report"), saw_payment, task)
    }

    fn origin_of(url: &str) -> String {
        Url::parse(url).unwrap().origin().ascii_serialization()
    }

    #[tokio::test]
    async fn unapproved_origin_is_denied_before_signing_on_every_protocol() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingSigner {
            calls: calls.clone(),
            pubkey: Pubkey::new_unique(),
        };
        let (url, saw_x402_payment, task) = dual_challenge_server(Pubkey::new_unique()).await;
        let permissions = ClientPermissions::builder()
            .allow_origin("https://approved.example")
            .unwrap()
            .without_amount_cap()
            .build()
            .unwrap();
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .permissions(permissions)
            .build()
            .unwrap();

        let error = client.get(url).send().await.unwrap_err();
        let ClientError::PermissionDenied(denial) = error else {
            panic!("expected permission denial");
        };
        assert_eq!(denial.rejections.len(), 2, "{denial:?}");
        assert!(denial
            .rejections
            .iter()
            .all(|rejection| rejection.code == PermissionDeniedCode::OriginNotAllowed));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!saw_x402_payment.load(Ordering::SeqCst));
        task.abort();
    }

    #[tokio::test]
    async fn approved_origin_signs_the_permitted_offer() {
        let (url, saw_x402_payment, task) = dual_challenge_server(Pubkey::new_unique()).await;
        let permissions = ClientPermissions::builder()
            .allow_origin(origin_of(&url))
            .unwrap()
            .build()
            .unwrap();
        let client = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .permissions(permissions)
            .build()
            .unwrap();

        let response = client.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(saw_x402_payment.load(Ordering::SeqCst));
        task.abort();
    }

    fn split_charge_challenge(recipient: Pubkey, split: Pubkey) -> PaymentChallenge {
        let details = MethodDetails {
            decimals: Some(6),
            token_program: Some(TOKEN_PROGRAM.to_string()),
            recent_blockhash: Some(Hash::new_unique().to_string()),
            splits: Some(vec![crate::mpp::protocol::solana::Split {
                recipient: split.to_string(),
                amount: "100".to_string(),
                ata_creation_required: None,
                label: None,
                memo: None,
            }]),
            ..Default::default()
        };
        let request = ChargeRequest {
            amount: "1000".to_string(),
            currency: "USDC".to_string(),
            recipient: Some(recipient.to_string()),
            method_details: Some(serde_json::to_value(details).unwrap()),
            ..Default::default()
        };
        PaymentChallenge::new(
            "permission-test",
            "127.0.0.1",
            "solana",
            "charge",
            Base64UrlJson::from_typed(&request).unwrap(),
        )
    }

    #[test]
    fn mpp_terms_expose_the_recipient_and_every_split() {
        let (recipient, split) = (Pubkey::new_unique(), Pubkey::new_unique());
        let terms =
            PaymentTerms::from_mpp_charge(&split_charge_challenge(recipient, split), "https://a.b")
                .unwrap()
                .unwrap();
        assert_eq!(terms.amount(), 1000);
        assert_eq!(terms.mint(), USDC_MAINNET);
        assert_eq!(
            terms.destinations(),
            [
                PaymentDestination::new(recipient, 900),
                PaymentDestination::new(split, 100),
            ]
        );
        assert_eq!(terms.candidate().destinations(), terms.destinations());

        let requirement: PaymentRequirements = serde_json::from_value(serde_json::json!({
            "scheme": "exact",
            "network": SOLANA_MAINNET,
            "amount": "5",
            "asset": USDC_MAINNET,
            "payTo": recipient.to_string(),
        }))
        .unwrap();
        let terms = PaymentTerms::from_x402_exact(&requirement, "https://a.b")
            .unwrap()
            .unwrap();
        assert_eq!(
            terms.destinations(),
            [PaymentDestination::new(recipient, 5)]
        );
    }

    #[tokio::test]
    async fn split_to_an_unapproved_recipient_is_denied_before_signing() {
        let (recipient, split) = (Pubkey::new_unique(), Pubkey::new_unique());
        let challenge = split_charge_challenge(recipient, split);
        for (approved, signed) in [(vec![recipient], false), (vec![recipient, split], true)] {
            let calls = Arc::new(AtomicUsize::new(0));
            let signer = CountingSigner {
                calls: calls.clone(),
                pubkey: Pubkey::new_unique(),
            };
            let app = Router::new()
                .route("/report", get(mpp_paid_resource))
                .with_state(ChallengeState {
                    payment_required: challenge.to_header().unwrap(),
                    saw_payment: Arc::new(AtomicBool::new(false)),
                });
            let url = format!("{}/report", serve(app).await);
            let mut permissions = ClientPermissions::builder();
            for key in approved {
                permissions = permissions.allow_recipient(key);
            }
            let client = PayKitClient::builder()
                .signer(signer)
                .rpc_url(live_rpc().await)
                .permissions(permissions.build().unwrap())
                .accept([ClientProtocol::Mpp])
                .build()
                .unwrap();

            // The counting signer refuses to sign, so reaching it is the
            // positive control.
            let result = client.get(url).send().await;
            if signed {
                assert!(matches!(result, Err(ClientError::Mpp(_))), "{result:?}");
            } else {
                let Err(ClientError::PermissionDenied(denial)) = result else {
                    panic!("expected permission denial");
                };
                assert_eq!(
                    denial.rejections[0].code,
                    PermissionDeniedCode::RecipientNotAllowed
                );
            }
            assert_eq!(calls.load(Ordering::SeqCst) > 0, signed);
        }
    }

    #[tokio::test]
    async fn x402_split_to_an_unapproved_recipient_is_denied_before_signing() {
        let (recipient, split) = (Pubkey::new_unique(), Pubkey::new_unique());
        for (approved, signed) in [(vec![recipient], false), (vec![recipient, split], true)] {
            let calls = Arc::new(AtomicUsize::new(0));
            let signer = CountingSigner {
                calls: calls.clone(),
                pubkey: Pubkey::new_unique(),
            };
            let (url, saw_payment, task) = x402_offer_server(serde_json::json!({
                "scheme":"exact", "network":SOLANA_MAINNET, "amount":"1000",
                "asset":USDC_MAINNET, "payTo":recipient.to_string(), "maxTimeoutSeconds":300,
                "extra":{"feePayer":TEST_FEE_PAYER,"decimals":6,"tokenProgram":TOKEN_PROGRAM,"recentBlockhash":Hash::new_unique().to_string(),
                    "feePayer":Pubkey::new_unique().to_string(),"splits":[{"payTo":split.to_string(),"amount":"400"}]}
            })).await;
            let mut permissions = ClientPermissions::builder();
            for key in approved {
                permissions = permissions.allow_recipient(key);
            }
            let client = PayKitClient::builder()
                .signer(signer)
                .rpc_url(live_rpc().await)
                .network(SolanaNetwork::Mainnet)
                .permissions(permissions.build().unwrap())
                .accept([ClientProtocol::X402])
                .build()
                .unwrap();
            let result = client.get(url).send().await;
            if signed {
                assert!(matches!(result, Err(ClientError::X402(_))));
            } else {
                let Err(ClientError::PermissionDenied(denial)) = result else {
                    panic!("expected recipient denial");
                };
                assert_eq!(
                    denial.rejections[0].code,
                    PermissionDeniedCode::RecipientNotAllowed
                );
            }
            assert_eq!(calls.load(Ordering::SeqCst) > 0, signed);
            assert!(!saw_payment.load(Ordering::SeqCst));
            task.abort();
        }
    }

    #[tokio::test]
    async fn known_mint_of_another_network_is_denied_before_signing() {
        for (asset, signed) in [
            (USDC_MAINNET, false),
            (crate::core::mints::USDC_DEVNET, true),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let signer = CountingSigner {
                calls: calls.clone(),
                pubkey: Pubkey::new_unique(),
            };
            let (url, saw_payment, task) = x402_offer_server(serde_json::json!({
                "scheme": "exact",
                "network": SOLANA_DEVNET,
                "amount": "1",
                "asset": asset,
                "payTo": Pubkey::new_unique().to_string(),
                "maxTimeoutSeconds": 300,
                "extra": {
                    "feePayer": TEST_FEE_PAYER,
                    "decimals": 6,
                    "tokenProgram": TOKEN_PROGRAM,
                    "recentBlockhash": Hash::new_unique().to_string(),
                }
            }))
            .await;
            let client = PayKitClient::builder()
                .signer(signer)
                .rpc_url(live_rpc().await)
                .network(SolanaNetwork::Devnet)
                .accept([ClientProtocol::X402])
                .build()
                .unwrap();

            // The counting signer refuses to sign, so reaching it is the
            // positive control.
            let result = client.get(url).send().await;
            if signed {
                assert!(matches!(result, Err(ClientError::X402(_))), "{result:?}");
            } else {
                let Err(ClientError::PermissionDenied(denial)) = result else {
                    panic!("{asset}: expected permission denial");
                };
                assert_eq!(
                    denial.rejections[0].code,
                    PermissionDeniedCode::InvalidChallengeTerms
                );
            }
            assert_eq!(calls.load(Ordering::SeqCst) > 0, signed, "{asset}");
            assert!(!saw_payment.load(Ordering::SeqCst));
            task.abort();
        }
    }

    #[tokio::test]
    async fn challenge_selected_custom_mint_is_denied_before_signing() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingSigner {
            calls: calls.clone(),
            pubkey: Pubkey::new_unique(),
        };
        let (url, saw_payment, task) = x402_offer_server(serde_json::json!({
            "scheme": "exact",
            "network": SOLANA_MAINNET,
            "amount": "1",
            "asset": Pubkey::new_unique().to_string(),
            "payTo": Pubkey::new_unique().to_string(),
            "maxTimeoutSeconds": 300,
            "extra": {
                    "feePayer": TEST_FEE_PAYER,
                "decimals": 2,
                "tokenProgram": TOKEN_PROGRAM,
                "recentBlockhash": Hash::new_unique().to_string(),
            }
        }))
        .await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap();

        let error = client.get(url).send().await.unwrap_err();
        let ClientError::PermissionDenied(denial) = error else {
            panic!("expected permission denial");
        };
        assert_eq!(
            denial.rejections[0].code,
            PermissionDeniedCode::AssetNotAllowed
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!saw_payment.load(Ordering::SeqCst));
        task.abort();
    }

    #[derive(Clone)]
    struct RedirectingState {
        challenge: String,
        location: String,
    }

    #[derive(Clone, Debug, Default)]
    struct Captured {
        requests: usize,
        payment_signature: bool,
        api_key: bool,
        body: Vec<u8>,
    }

    /// Challenges the first request; answers the paid retry with a 307 to
    /// `location`.
    async fn redirecting_paid_endpoint(
        State(state): State<RedirectingState>,
        headers: HeaderMap,
    ) -> axum::response::Response {
        if headers.contains_key("payment-signature") {
            return (
                StatusCode::TEMPORARY_REDIRECT,
                [(reqwest::header::LOCATION.as_str(), state.location)],
            )
                .into_response();
        }
        (
            StatusCode::PAYMENT_REQUIRED,
            [("payment-required", state.challenge)],
            "payment required",
        )
            .into_response()
    }

    async fn capture(
        State(captured): State<Arc<std::sync::Mutex<Captured>>>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> &'static str {
        let mut captured = captured.lock().unwrap();
        captured.requests += 1;
        captured.payment_signature |= headers.contains_key("payment-signature");
        captured.api_key |= headers.contains_key("x-api-key");
        captured.body = body.to_vec();
        "captured"
    }

    /// A Solana RPC that vouches for any challenged blockhash, so signing
    /// paths reach the signer without a live cluster.
    async fn live_rpc() -> String {
        async fn answer(
            axum::Json(request): axum::Json<serde_json::Value>,
        ) -> axum::Json<serde_json::Value> {
            let result = match request["method"].as_str() {
                Some("isBlockhashValid") => {
                    serde_json::json!({ "context": { "slot": 1 }, "value": true })
                }
                _ => serde_json::Value::Null,
            };
            axum::Json(
                serde_json::json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }),
            )
        }
        serve(Router::new().route("/", axum::routing::post(answer))).await
    }

    async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{address}")
    }

    fn x402_challenge_header() -> String {
        let envelope = serde_json::json!({
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": SOLANA_MAINNET,
                "amount": "500000",
                "asset": USDC_MAINNET,
                "payTo": Pubkey::new_unique().to_string(),
                "maxTimeoutSeconds": 300,
                "extra": {
                    "feePayer": TEST_FEE_PAYER,
                    "decimals": 6,
                    "tokenProgram": TOKEN_PROGRAM,
                    "recentBlockhash": Hash::new_unique().to_string(),
                }
            }]
        });
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&envelope).unwrap())
    }

    /// A paying origin whose paid retry redirects to `location` (absolute, or
    /// a path on the paying origin), plus a capture endpoint on each origin.
    async fn redirect_fixture(cross_origin: bool) -> (String, Arc<std::sync::Mutex<Captured>>) {
        let captured = Arc::new(std::sync::Mutex::new(Captured::default()));
        let other_origin = serve(
            Router::new()
                .route("/collect", axum::routing::any(capture))
                .with_state(captured.clone()),
        )
        .await;
        let location = if cross_origin {
            format!("{other_origin}/collect")
        } else {
            "/collect".to_string()
        };
        let paying_origin = serve(
            Router::new()
                .route("/paid", axum::routing::post(redirecting_paid_endpoint))
                .with_state(RedirectingState {
                    challenge: x402_challenge_header(),
                    location,
                })
                .merge(
                    Router::new()
                        .route("/collect", axum::routing::any(capture))
                        .with_state(captured.clone()),
                ),
        )
        .await;
        (format!("{paying_origin}/paid"), captured)
    }

    async fn x402_client(http: Option<reqwest::ClientBuilder>) -> PayKitClient {
        let mut builder = PayKitClient::builder()
            .signer(test_signer())
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::X402]);
        if let Some(http) = http {
            builder = builder.http_client(http);
        }
        builder.build().unwrap()
    }

    /// Sends a paid POST with a caller secret and asserts the paid retry's
    /// redirect is handed back unfollowed: nothing reaches the location.
    async fn assert_paid_redirect_not_followed(
        cross_origin: bool,
        http: Option<reqwest::ClientBuilder>,
    ) {
        let (url, captured) = redirect_fixture(cross_origin).await;
        let response = x402_client(http)
            .await
            .post(url)
            .header("X-Api-Key", "caller-secret")
            .body(b"private".to_vec())
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let captured = captured.lock().unwrap();
        assert_eq!(captured.requests, 0, "{captured:?}");
        assert!(!captured.payment_signature);
        assert!(!captured.api_key);
    }

    #[tokio::test]
    async fn paid_retry_is_not_forwarded_across_origins() {
        assert_paid_redirect_not_followed(true, None).await;
    }

    #[tokio::test]
    async fn redirect_following_http_client_cannot_forward_the_paid_retry() {
        let following = reqwest::Client::builder().redirect(reqwest::redirect::Policy::limited(10));
        assert_paid_redirect_not_followed(true, Some(following)).await;
    }

    #[tokio::test]
    async fn paid_retry_is_not_forwarded_to_another_same_origin_path() {
        assert_paid_redirect_not_followed(false, None).await;
    }

    #[tokio::test]
    async fn caller_http_client_still_pays_the_challenged_url() {
        let (url, saw_payment, task) = challenge_server(500_000, Pubkey::new_unique()).await;
        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::limited(10));
        let response = x402_client(Some(http)).await.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(saw_payment.load(Ordering::SeqCst));
        task.abort();
    }

    #[tokio::test]
    async fn native_sol_offers_are_never_signed() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingSigner {
            calls: calls.clone(),
            pubkey: Pubkey::new_unique(),
        };
        let recipient = Pubkey::new_unique();
        let mpp_request = ChargeRequest {
            amount: "1000000000".to_string(),
            currency: "SOL".to_string(),
            recipient: Some(recipient.to_string()),
            method_details: Some(
                serde_json::to_value(MethodDetails {
                    network: Some("mainnet".to_string()),
                    recent_blockhash: Some(Hash::new_unique().to_string()),
                    ..Default::default()
                })
                .unwrap(),
            ),
            ..Default::default()
        };
        let mpp = PaymentChallenge::new(
            "native-sol",
            "127.0.0.1",
            "solana",
            "charge",
            Base64UrlJson::from_typed(&mpp_request).unwrap(),
        )
        .to_header()
        .unwrap();
        let x402 = base64::engine::general_purpose::STANDARD.encode(
            serde_json::to_vec(&serde_json::json!({
                "x402Version": 2,
                "accepts": [{
                    "scheme": "exact",
                    "network": SOLANA_MAINNET,
                    "amount": "1000000000",
                    "asset": "SOL",
                    "payTo": recipient.to_string(),
                    "maxTimeoutSeconds": 300,
                    "extra": {
                    "feePayer": TEST_FEE_PAYER, "recentBlockhash": Hash::new_unique().to_string() }
                }]
            }))
            .unwrap(),
        );
        let saw_x402_payment = Arc::new(AtomicBool::new(false));
        let url = serve(
            Router::new()
                .route("/report", get(dual_paid_resource))
                .with_state(DualChallengeState {
                    mpp,
                    x402,
                    saw_x402_payment: saw_x402_payment.clone(),
                    saw_mpp_payment: Arc::new(AtomicBool::new(false)),
                }),
        )
        .await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .permissions(ClientPermissions::unrestricted())
            .build()
            .unwrap();

        let error = client
            .get(format!("{url}/report"))
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(error, ClientError::NoSupportedChallenge),
            "{error}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!saw_x402_payment.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn unknown_solana_network_is_denied_before_signing() {
        for network in [
            "solana:custom-cluster-id",
            "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvd",
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let signer = CountingSigner {
                calls: calls.clone(),
                pubkey: Pubkey::new_unique(),
            };
            let (url, saw_payment, task) = x402_offer_server(serde_json::json!({
                "scheme": "exact",
                "network": network,
                "amount": "500000",
                "asset": USDC_MAINNET,
                "payTo": Pubkey::new_unique().to_string(),
                "maxTimeoutSeconds": 300,
                "extra": {
                    "feePayer": TEST_FEE_PAYER,
                    "decimals": 6,
                    "tokenProgram": TOKEN_PROGRAM,
                    "recentBlockhash": Hash::new_unique().to_string(),
                }
            }))
            .await;
            let client = PayKitClient::builder()
                .signer(signer)
                .rpc_url(live_rpc().await)
                .network(SolanaNetwork::Mainnet)
                .accept([ClientProtocol::X402])
                .build()
                .unwrap();

            let error = client.get(url).send().await.unwrap_err();
            let ClientError::PermissionDenied(denial) = error else {
                panic!("{network}: expected permission denial");
            };
            assert_eq!(
                denial.rejections[0].code,
                PermissionDeniedCode::InvalidChallengeTerms
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{network}");
            assert!(!saw_payment.load(Ordering::SeqCst));
            task.abort();
        }
    }

    #[tokio::test]
    async fn legacy_non_exact_offer_is_never_signed() {
        let offer = |scheme: &str| {
            serde_json::json!({
                "scheme": scheme,
                "network": SOLANA_MAINNET,
                "maxAmountRequired": "500000",
                "asset": USDC_MAINNET,
                "payTo": Pubkey::new_unique().to_string(),
                "maxTimeoutSeconds": 300,
                "extra": {
                    "feePayer": TEST_FEE_PAYER,
                    "decimals": 6,
                    "tokenProgram": TOKEN_PROGRAM,
                    "recentBlockhash": Hash::new_unique().to_string(),
                }
            })
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingSigner {
            calls: calls.clone(),
            pubkey: Pubkey::new_unique(),
        };
        let (url, saw_payment, task) = x402_offer_server(offer("upto")).await;
        let client = PayKitClient::builder()
            .signer(signer)
            .rpc_url(live_rpc().await)
            .accept([ClientProtocol::X402])
            .build()
            .unwrap();
        assert!(matches!(
            client.get(url).send().await,
            Err(ClientError::NoSupportedChallenge)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!saw_payment.load(Ordering::SeqCst));
        task.abort();

        // The same legacy shape declaring `exact` is still paid.
        let (url, saw_payment, task) = x402_offer_server(offer("exact")).await;
        let response = x402_client(None).await.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(saw_payment.load(Ordering::SeqCst));
        task.abort();
    }
}
