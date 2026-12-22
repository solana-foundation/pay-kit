<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://github.com/solana-foundation/pay-kit/raw/main/docs/assets/banner-rust-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="https://github.com/solana-foundation/pay-kit/raw/main/docs/assets/banner-rust-light.png">
    <img alt="Solana pay-kit — Rust" width="100%" style="border-top-left-radius: 8px; border-top-right-radius: 8px; margin-bottom: 16px;" src="https://github.com/solana-foundation/pay-kit/raw/main/docs/assets/banner-rust-light.png">
  </picture>
</div>

Charge stablecoins (USDC, USDT, PYUSD, …) for any HTTP endpoint, in Rust. One
surface (`solana-pay-kit`) over both the
[Machine Payments Protocol](https://paymentauth.org) and
[x402](https://x402.org): a gated route advertises both, and the client pays
with whichever it supports. It is the Rust sibling of the TypeScript, Go,
Python, Ruby, PHP, Lua, Kotlin, and Swift SDKs and speaks the same wire format.

You do not need to know anything about Solana to use this library: pick a
currency, give it your wallet address, and gate a route.

For explicitly configured V2 channel callbacks on one-time MPP payments, see
[Atomic V2 channel charges](docs/channel-charge.md).

[![Rust](https://img.shields.io/badge/rust-2021-orange)]()
[![axum](https://img.shields.io/badge/axum-0.8-blue)]()

---

## Quick start

Three progressively-realistic snippets. [axum](https://github.com/tokio-rs/axum)
is the framework here.

### 1. Smallest possible app

Gate one route with an inline price. Zero-config beyond the RPC: pass a published
demo recipient and the hosted Surfpool sandbox at `https://402.surfnet.dev:8899`.

```rust
use axum::Router;
use solana_pay_kit::mpp::store::MemoryStore;
use solana_pay_kit::{paid_get, PayKit, PayKitConfig, Payment};
use std::sync::Arc;

async fn report(payment: Payment) -> String {
    format!("premium content (paid {} via {})", payment.amount, payment.protocol)
}

#[tokio::main]
async fn main() {
    let pay = PayKit::new(PayKitConfig {
        recipient: "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY".to_string(),
        realm: Some("my-service".to_string()),
        store: Some(Arc::new(MemoryStore::new())),
        network: "localnet".to_string(),
        rpc_url: Some("https://402.surfnet.dev:8899".to_string()),
        ..Default::default()
    })
    .expect("valid config");

    let app = Router::new().route("/report", paid_get(report, "0.10", &pay));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:4567").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

The gate halts the request with a 402 challenge if no valid payment was sent;
when one was, it verifies and settles it, sets the settlement header on the
response, and hands control to your handler. Hit `/report` with
[`pay curl`](#run-the-example) and the customer walks through Touch ID and a
USDC payment.

Unpaid requests include a [payment hint](docs/payment-hints.md) by default: CLI and
agent clients get Pay installation and `pay setup` instructions; browser
navigations get a link to `https://connect.pay.sh/mcp` carrying the endpoint URL
in `resource_uri`. Set `PayKitConfig.disable_hint` to `true` to retain the previous plain-text
402 body. Payment challenge headers are unchanged.

### 2. Multiple gates

Each route names its own price. There is no catalogue type — `paid_get` /
`paid_post` take the price inline, fixed or per-request.

```rust
use solana_pay_kit::{paid_get, Price};

let app = Router::new()
    .route("/report", paid_get(report, "0.10", &pay))
    .route("/api/data", paid_get(api_data, "0.001", &pay))
    // Per-request pricing: ?tier=premium costs more.
    .route(
        "/quote",
        paid_get(
            quote,
            Price::dynamic(|ctx| match ctx.query_param("tier").as_deref() {
                Some("premium") => "5.00".to_string(),
                _ => "0.10".to_string(),
            }),
            &pay,
        ),
    );
```

### 3. Production-shape config

Snippet 1's demo recipient and public sandbox are fine for poking around.
Production wants your own wallet, a dedicated RPC, a stable challenge secret,
and — if you sponsor the network fee — a signer. The route handlers are
unchanged; only `PayKitConfig` grows.

```rust
use solana_pay_kit::mpp::store::MemoryStore;
use solana_pay_kit::{PayKit, PayKitConfig};
use solana_pay_kit::solana_keychain::memory::MemorySigner;
use std::sync::Arc;

let pay = PayKit::new(PayKitConfig {
    recipient: "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY".to_string(),
    realm: Some("my-service".to_string()),
    store: Some(Arc::new(MemoryStore::new())),
    network: "mainnet".to_string(),
    rpc_url: Some("https://mainnet.helius-rpc.com/?api-key=YOUR_KEY".to_string()),
    challenge_binding_secret: Some(std::env::var("MPP_SECRET_KEY")?),
    // Sponsor the customer's network fee: drives MPP fee-sponsored mode and
    // supplies x402's fee-payer address from the same key.
    fee_payer_signer: Some(Arc::new(MemorySigner::from_bytes(&operator_key)?)),
    ..Default::default()
})?;
```

Safety rails fire at boot:

- A `challenge_binding_secret` shorter than 32 bytes (or empty) is rejected —
  generate one with `openssl rand -base64 32`. When it is `None`, the MPP layer
  reads `MPP_SECRET_KEY`.
- An unknown `network` slug is rejected; the canonical slugs are `mainnet`,
  `devnet`, and `localnet`.

---

## Run the example

```bash
cargo run -p solana-pay-kit --example axum_quickstart --features axum   # listens on :4567

# Fail with 402 — payment required (carries both protocol challenges)
curl -i http://127.0.0.1:4567/report

# Succeed with 200 — payment provided
pay curl -i http://127.0.0.1:4567/report     # brew install pay
```

Set `MPP_SECRET_KEY` to override the demo challenge secret.

---

## How a 402 carries both protocols

An unpaid request gets a single `402 Payment Required` that advertises both
protocols, so any pay-kit client can pay:

- `WWW-Authenticate: Payment …` — the MPP charge challenge.
- `PAYMENT-REQUIRED: …` — the x402 challenge.

The headers are disjoint, so the paid retry is unambiguous: an
`Authorization: Payment` credential is verified as MPP; a `PAYMENT-SIGNATURE`
(or `X-PAYMENT`) header is verified as x402. Either way the resolved price is
pinned during verification, so a credential minted for a cheaper route on the
same server is rejected.

## MPP

The [Machine Payments Protocol](https://paymentauth.org) is a `402 Payment
Required` handshake whose challenge carries a rich intent shape supporting
multi-recipient splits, server-side fee accounting, and a separate fee-payer
signer. Use it when your gate has a platform/gateway fee, you want the server to
subsidize the network fee, or you want one challenge per gate.

Supported in Rust (`solana-pay-kit::mpp`):

| Intent         | Client | Server |
|----------------|:------:|:------:|
| `charge/pull`  | ✅      | ✅      |
| `charge/push`  | ✅      | ✅      |
| `session`      | ✅      | ✅      |
| `subscription` | ✅      | ✅      |

For `charge/pull` the server owns the full lifecycle: it issues signed
challenges with a fresh `recentBlockhash`, validates the `Authorization:
Payment` credential, decodes the client-signed transaction and checks recipient,
amount, mint, splits, ATA, memos, and compute budget, optionally co-signs as fee
payer, broadcasts, polls to `confirmed`, and emits `Payment-Receipt`.

**Upgrading with pending session opens.** A session open is adopted only if it
landed after a slot this ledger recorded before its first broadcast. Pending
rows written by earlier releases have no such slot; they use the finalized slot
they recorded before broadcasting instead, a slightly coarser bound. A pending
row that recorded neither (version 1 intents, or opens whose finalized
observation failed) is refused with "no recorded broadcast floor" and stays
pending. Resolve those before upgrading, or refund them out of band.

### MCP with `rmcp`

Enable the `rmcp` feature to use the Payment Auth MCP transport with the
official Rust MCP SDK. The adapter reads payment credentials from the metadata
that `rmcp` places on `RequestContext`, returns the standard JSON-RPC `-32042`
or `-32043` payment errors, and attaches the receipt to the normal tool result:

```rust
use rmcp::{
    model::{CallToolRequestParams, CallToolResult, ErrorCode},
    service::{RequestContext, RoleServer},
    ErrorData,
};
use solana_pay_kit::mpp::{mcp::rmcp as payment_mcp, server::Mpp};

async fn paid_tool(
    payment: &Mpp,
    request: CallToolRequestParams,
    context: RequestContext<RoleServer>,
) -> Result<CallToolResult, ErrorData> {
    let receipt = payment_mcp::gate_charge(payment, &request, &context.meta, "0.001").await?;

    let mut result = CallToolResult::success(vec![]);
    payment_mcp::attach_receipt(&mut result, &receipt).map_err(|error| {
        ErrorData::new(ErrorCode::INTERNAL_ERROR, error.to_string(), None)
    })?;
    Ok(result)
}
```

Client code can use `payment_mcp::challenges`, `set_credential`, and `receipt`
to implement the challenge, paid retry, and receipt flow with `rmcp` request and
result types. The transport-neutral `mpp::mcp` module also exposes the same
native-JSON mapping for custom MCP runtimes and session lifecycle handlers.

## x402

[x402](https://x402.org) revives HTTP `402 Payment Required`. The Rust
implementation (`solana_pay_kit::x402`, gated by the `x402` feature) ships the
single-recipient `exact` scheme and the usage-based `upto` scheme — both server
and client — plus SIWX.

| Scheme         | Client | Server |
|----------------|:------:|:------:|
| `exact`        | ✅      | ✅      |
| `upto`         | ✅      | ✅      |
| `batch-settlement` | ✅      | ✅      |

`upto` charges for actual usage up to a ceiling: it settles on a payment channel
after the handler runs, so it needs a `fee_payer_signer` (the fee payer signs
the settlement as the channel's zero-share payee, and doubles as receiver
authorizer — the voucher signer — by default) and is gated with `paid_upto_get`
/ `paid_upto_post` rather than `paid_get` / `paid_post`. The recipient's token
account for each offered currency must already exist: opens are refused until
it does, and settlement never creates it at the fee payer's expense.

The `upto` gate reads the meter only once the response body is complete, so it
buffers the whole body before answering: a streaming handler reaches the client
in one piece at the end. Bodies over 16 MiB, or bodies that fail mid-stream, are
not delivered; the request settles at what was metered so far and answers 502.
If settlement is still being retried in the background when the body is ready,
the response is served without a `PAYMENT-RESPONSE` header. A request dropped
after its channel opened (a client disconnect, a timeout layer) still settles
what was metered. A settlement that lands within the program's open-slot
window (1,500 slots) leaves the channel account `Distributed`, holding the
fee payer's rent until a permissionless `reclaim`; the `upto` server does not
run one. When the payer's token account can no longer take its refund (closed
or frozen since the open), settlement only seals the channel: `distribute`
would send that refund to the protocol treasury. Run `distribute_sealed`
periodically; it finds those channels on chain and distributes each once the
account is usable again, or once `withdraw_delay` has passed since the open,
when the refund goes to the treasury and the seller is paid.

`batch-settlement` is for high-throughput APIs: the client opens one channel and
signs a cumulative voucher per request, which the gate (`paid_batch_get` /
`paid_batch_post`) verifies off-chain and serves immediately. The operator
redeems vouchers on-chain later in batches via `pay.x402_batch()` (`claim`,
`settle`, `finalize_close`, and `reclaim`). It also needs a `fee_payer_signer`.
The client can also use upstream's server-signed (operator-metered) mode, but
only through an explicit `ServerSignedChannelsPolicy` that allowlists the
operator and caps its total channel escrow; the bundled server currently offers
client-signed vouchers. When a payer force-closes a channel,
`finalize_close` applies the server's latest voucher with `settle_and_seal`
during the grace period rather than forfeiting it, then finalizes
permissionlessly once the grace period has run out. A channel whose payer refund
account cannot take its refund is sealed without its `distribute`; later
`finalize_close` passes distribute it once the account is usable, or once the
channel has been sealed for its grace period, when the refund goes to the
treasury.

## Client

Rust ships a high-level HTTP client that detects MPP and x402 challenges,
checks one shared permission policy, signs a permitted payment, and retries the
request once. Enable the `client`, `mpp`, and `x402` features:

```rust
use solana_pay_kit::client::{
    ClientPermissions, ClientProtocol, OriginPermissionOverride, PayKitClient,
    SolanaNetwork,
};
use solana_pay_kit::solana_keychain::memory::MemorySigner;

let permissions = ClientPermissions::builder()
    .allow_origin("https://api.example.com")?
    .only_network(SolanaNetwork::Mainnet)
    .max_amount_per_payment("$1.00".parse()?)
    .override_origin(
        OriginPermissionOverride::builder("https://api.example.com")
            .max_amount_per_payment("$5.00".parse()?)
            .build()?,
    )
    .build()?;

let client = PayKitClient::builder()
    .signer(MemorySigner::from_bytes(&payer_keypair)?)
    .rpc_url("https://api.mainnet-beta.solana.com")
    .network(SolanaNetwork::Mainnet)
    .accept([ClientProtocol::X402, ClientProtocol::Mpp])
    .permissions(permissions)
    .build()?;

let response = client
    .get("https://api.example.com/report")
    .send()
    .await?;
```

`accept` is the preference order. When a server offers both protocols the
client pays over x402 by default and signs an MPP offer only when no x402
offer is permitted; nothing is paid over a second protocol once a credential
was sent. Pass `[ClientProtocol::Mpp, ClientProtocol::X402]` to prefer MPP.

Caps are global by default and can be replaced for an exact origin. The default
policy allows known stablecoins on the configured network up to USD 1.00 per
payment; unknown mints require an explicit asset permission. Permission checks
run before transaction construction and wallet invocation. The high-level
client currently handles MPP charge and x402 exact offers; stateful x402
`upto` and `batch-settlement` clients remain available through `x402::client`.

The lower-level protocol APIs remain public for callers that manage HTTP
themselves. For example, MPP exposes `parse_challenge` and
`build_credential_header`, while `build_charge_transaction_with_options` keeps
its amount, network, and Token-2022 guardrails.

See [the permission architecture](https://github.com/solana-foundation/pay-kit/blob/main/docs/client-permissions-design.md)
for cap precedence, defaults, and the proposed TypeScript counterpart.

---

## Vocabulary

| Term | Meaning |
|------|---------|
| **recipient** | The wallet address that receives payment. |
| **amount** | The price a route charges, as a dollar string (`"0.10"`). |
| **currency** | The stablecoin symbol or mint address (`"USDC"`). |
| **challenge** | The 402 body the server issues (`PaymentChallenge`). |
| **credential** | The proof the client submits (`Authorization: Payment` / `PAYMENT-SIGNATURE`). |
| **payment** | The verified result handed to your handler (`Payment`). |
| **reference** | The settlement reference — MPP receipt reference or x402 signature. |
| **protocol** | `mpp` or `x402` (top-level dispatch). |
| **scheme** | MPP sub-form: `charge`. x402 sub-form: `exact`. |
| **fee payer** | Who pays the network fee; the server sponsors it when `fee_payer_signer` is set. |
| **network** | `mainnet`, `devnet`, or `localnet`. |

## Primitives

| Item | Purpose |
|------|---------|
| `paid_get(handler, price, &pay)` / `paid_post(…)` | Gate a route; returns a `MethodRouter`. |
| `Payment` | Handler argument: the verified payment (`amount`, `protocol`, `reference`). |
| `Price` | A fixed amount (`"0.10".into()`) or `Price::dynamic(closure)`. |

Dropping a layer, `PayKit` exposes the per-protocol handlers — `pay.mpp()` and
`pay.x402()` — and `Mpp::verify_payment_for_amount(credential, amount)` is the
amount-pinned verify the gate builds on.

## Pricing

```rust
use solana_pay_kit::{paid_get, Price};

// Fixed: a &str or String converts straight into a price.
let route = paid_get(handler, "0.10", &pay);

// Per-request: the closure sees the request (method, URI, headers).
let route = paid_get(
    handler,
    Price::dynamic(|ctx| match ctx.query_param("tier").as_deref() {
        Some("premium") => "5.00".to_string(),
        _ => "0.10".to_string(),
    }),
    &pay,
);
```

The resolved amount is what the credential is pinned against, so dynamic pricing
is replay-safe too.

`ctx.uri` is the public URI (including any `Router::nest` prefix), and query
names and values are form-decoded. Dynamically priced routes answer `400` to
query strings with malformed percent-escapes or a repeated parameter name, so
the price and the handler can't read different values.

## Signers

Key handling is built on
[Solana Keychain](https://github.com/solana-foundation/solana-keychain),
re-exported as `solana_pay_kit::solana_keychain` (the older protocol-scoped
paths remain compatibility aliases). Local key material rides on `MemorySigner`;
remote backends (AWS KMS, GCP KMS, Vault, …) implement `SolanaSigner`:

```rust
use solana_pay_kit::solana_keychain::memory::MemorySigner;

let signer = MemorySigner::from_bytes(&secret_key_bytes)?; // 64-byte keypair
```

Set `fee_payer_signer` on `PayKitConfig` to sponsor the network fee — one key
drives MPP fee-sponsored mode and supplies x402's fee-payer address. The
`gcp_kms` feature wires the GCP KMS backend and `ledger` the Ledger USB-HID
backend.

---

## Install

```toml
# Gate routes with the unified dual-protocol axum gate (this guide):
solana-pay-kit = { version = "0.1", features = ["axum"] }

# Single protocol:
solana-pay-kit = { version = "0.1", default-features = false, features = ["mpp"] }

# Payment Auth MCP transport with the official Rust MCP SDK:
solana-pay-kit = { version = "0.1", default-features = false, features = ["rmcp"] }
```

Feature flags:

| Feature | Default | Enables |
|---------|:-------:|---------|
| `mpp` | ✅ | the MPP module, re-exported as `solana_pay_kit::mpp` |
| `x402` | ✅ | the x402 module, re-exported as `solana_pay_kit::x402` |
| `server` | — | server-side verification for the enabled protocols |
| `client` | — | client-side payment building for the enabled protocols |
| `axum` | — | the `paid_get` / `paid_post` gate (implies `server` + both protocols) |
| `rmcp` | — | Payment Auth MCP adapters for the official Rust MCP SDK (implies `mpp` + `server`) |
| `gcp_kms` | — | GCP KMS signing backend |
| `ledger` | — | Ledger hardware-wallet signing over USB-HID (`solana_keychain::ledger`; links hidapi) |

## Test

```bash
cd rust
cargo test -p solana-pay-kit --features axum
cargo test --workspace

# Single protocol module:
cargo test -p solana-pay-kit --lib mpp
cargo test -p solana-pay-kit --lib x402
```

## Harness

The cross-language harness lives in [`../harness`](../harness). The unpublished
`paykit-harness-bins` crate ships the `mpp_harness_*` / `x402_harness_*`
binaries used by the cross-language conformance suite.

```bash
cd ../harness
pnpm test
```

## Spec

This SDK implements the
[Solana Charge Intent](https://paymentauth.org/draft-solana-charge-00.html) for
the [HTTP Payment Authentication Scheme](https://paymentauth.org), and the x402
`exact` scheme. The cross-language surface is specified in
[`docs/paykit-interface.md`](../docs/paykit-interface.md).

---

## Layout

```text
rust/
├── Cargo.toml                     # workspace root
├── crates/
│   ├── kit/                       # solana-pay-kit: the ONE publishable crate
│   │   └── src/
│   │       ├── lib.rs             # feature-gated: pub mod core/mpp/x402/generated
│   │       ├── core/              # shared Solana primitives
│   │       ├── mpp/               # MPP charge/session/subscription (client + server)
│   │       ├── x402/              # x402 exact + upto + SIWX
│   │       ├── generated/         # inlined Codama program clients
│   │       │   ├── payment_channels/generated/
│   │       │   └── subscriptions/generated/
│   │       ├── gate.rs            # PayKit, paid_get/paid_post, Payment, Price
│   │       └── select.rs          # cross-protocol balance-aware selection
│   ├── harness-bins/              # paykit-harness-bins: conformance bins (unpublished)
│   └── integration-tests/         # paykit-integration-tests: surfpool/litesvm (unpublished)
```

## Coding convention

This SDK follows the per-language style notes in the repo-level
`pay-sdk-implementation` skill, which remains the protocol source of truth: Rust
/ spec wire format first.

## License

MIT


### Prepare an unsigned x402 exact payment

`x402::client::exact::prepare_unsigned_payment(&payer, &rpc, &requirements,
max_tx_version).await` exposes the transaction-building stage used by
`build_payment`. It takes a buyer public key rather than a signer and returns a
`VersionedTransaction` with zeroed signature slots, including a sponsor slot when
present. Existing signed builders keep their signatures and behavior.

This seam lets a host inspect the exact message before its own signing and
submission boundary. The host owns authorization, evidence, submission and
recovery; preparing a transaction grants no spending authority. RPC reads remain asynchronous: supplied blockhashes are checked against the
configured RPC, missing blockhashes are fetched, and missing mint decimals are
resolved on-chain. Preparation does not submit a transaction.
