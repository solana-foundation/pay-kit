<div align="center">
  <h1>Solana pay-kit — Blood</h1>
</div>

Charge stablecoins (USDC, USDT, PYUSD, ...) for an HTTP endpoint, in
[Blood](https://github.com/anomalyco/blood). The `paykit` package implements the
[x402](https://x402.org) `exact` scheme on Solana: the client builds and signs the payment a 402
asks for, and the server verifies it against the route's own price, pays the network fee and
settles it. It speaks the same wire format as the TypeScript, Rust, Go, Python, Ruby, PHP, Lua,
Kotlin and Swift SDKs, and its package layout follows the Rust kit's.

You do not need to know anything about Solana to use this library: pick a currency, give it your
wallet address, and charge for a route.

[![Blood](https://img.shields.io/badge/blood-0.0.20-darkred)]()
[![x402 exact vectors](https://img.shields.io/badge/x402%20exact%20vectors-131%2F131-brightgreen)]()

> **Experimental.** Blood is pre-alpha (toolchain 0.0.20, no compatibility promise before 1.0) and
> this SDK is new. It covers x402 `exact` only: no MPP, no `upto`, no batch settlement. Blood's
> own cryptography and TLS libraries are unaudited; this SDK signs and verifies with libsodium
> instead (see [Signing with libsodium](#signing-with-libsodium)), but its HTTPS client for RPC
> runs on Blood's TLS. Do not move real money with it without your own review.

---

## Quick start

Both examples below are in [`examples/`](examples/): `blood check` compiles them and `blood test`
runs the client against the server's 402 on an in-memory chain.

### Server

Configure a route once, answer an unpaid request with a 402, then verify and settle the paid
retry:

```blood
/// The wallet that receives payments.
pub const RECIPIENT: str = "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY"
/// The operator key that co-signs as fee payer and pays the network fee.
pub const FEE_PAYER: str = "J2xccRtuG43drESLYznHhLhQkLTdfepcKYbiQ9BsJVaf"
/// The route's price: 0.01 USDC in base units (USDC has 6 decimals).
pub const PRICE: str = "10000"

/// One server, configured once.
pub fn route(rpc_url: str) -> paykit.x402.Exact fails { paykit.x402.Error } {
    paykit.x402.Exact.new(paykit.x402.ExactConfig {
        recipient: RECIPIENT
        currencies: [paykit.x402.CurrencyConfig { currency: "USDC", decimals: 6 }]
        network: "devnet"
        rpc_url: rpc_url.clone()
        fee_payer_key: .Some(FEE_PAYER)
    })?
}

/// The `PAYMENT-REQUIRED` header value of the 402 for an unpaid request.
pub fn payment_required(server: paykit.x402.Exact) -> str fails { paykit.x402.Error } {
    server.payment_required(paykit.x402.RouteTerms { amount: PRICE })?.encode()
}

/// Verifies the `PAYMENT-SIGNATURE` header of the retry against this route's own terms, then
/// settles it. Returns the transaction signature, for the `PAYMENT-RESPONSE` header. `Signer` is
/// the fee payer's key.
pub fn charge(server: paykit.x402.Exact, header: str) -> str
    needs { paykit.core.Verifier, paykit.core.Signer, paykit.core.Rpc, paykit.core.ReplayStore, std.sys.Clock }
    fails { paykit.x402.Error }
{
    let requirements = server.requirements(paykit.x402.RouteTerms { amount: PRICE })?
    let verified = server.verify(header, requirements)?
    server.settle(verified)?
}
```

`charge` names the services it needs and leaves the choice of each one to the caller.
`charge_live` in [`examples/server.blood`](examples/server.blood) provides the real ones: the
HTTP RPC, libsodium with the fee payer's key, and the in-memory replay store.

`verify` checks the payment against the route's own requirements, never against the `accepted`
object the payer sent: the x402 version, the network, `accepted` equal to the offer, the payment
identifier, the transaction version and size, the transaction layout of scheme_exact_svm.md §3.1
and §5.7 (compute budget caps, one `TransferChecked` to the recipient's token account for at least
the amount at the mint's decimals, Lighthouse assertions only, the memo, the fee payer in no
instruction, no extra signer) and the client's signatures. `settle` co-signs as fee payer, records
the signature in the `ReplayStore` so one payment serves one request, sends the transaction and
waits for confirmation.

Errors are one enum, `paykit.x402.Error`. The scheme's canonical reasons are the closed
`paykit.x402.Reason` enum, `Error.http_status()` is the status to answer with, and
`Error.message()` uses the Rust kit's wording. A failed settlement says what the payer should do:
`SettlementFailed` (it did not land; pay again), `SettlementPending` (it may still land; retry the
same payment, do not pay again) or `SignatureConsumed` (already settled).

### Client

Pick an offer from a 402 and build the `PAYMENT-SIGNATURE` header for the retry:

```blood
/// Picks a USDC offer on devnet from a 402 response and builds the header that pays it.
/// `.None` when the 402 offers nothing this client takes.
pub fn pay(headers: Vec<(str, str)>, body: str) -> Option<str>
    needs { paykit.core.Signer, paykit.core.Rpc, std.sys.Random }
    fails { paykit.x402.Error }
{
    let selection = paykit.x402.ChallengeSelection { network: .Some("devnet"), currencies: .Some(["USDC"]) }
    let .Some(offer) = paykit.x402.select_offer(headers, .Some(body.clone()), selection) else { return .None }
    .Some(paykit.x402.build_payment_header(offer, .None, .None)?)
}

/// The same, over a real RPC endpoint, signing with a local key: the 64 bytes of a Solana
/// keypair file.
pub fn pay_live(headers: Vec<(str, str)>, body: str, rpc_url: str, keypair: [u8]) -> Option<str>
    needs { paykit.core.Ed25519, paykit.core.Network }
    fails { paykit.x402.Error }
{
    let .Some(seed) = paykit.core.seed_of_keypair(keypair) else { fail .Config { detail: "a keypair is 64 bytes" } }
    provide { http.ClientFetch(paykit.core.fetch_config(rpc_url)), paykit.core.Rpc.Http(rpc_url.clone()), paykit.core.Signer.Sodium(seed) } {
        pay(headers, body)?
    }
}
```

The client:

- refuses an offer without `extra.feePayer`: the server pays the network fee and co-signs, the
  client never does;
- refuses to pay for creating a recipient's token account itself;
- reads the mint's decimals and token program from the mint account unless the offer carries both;
- builds the highest transaction version that both the offer (`extra.transactionVersions`, `[0]`
  when absent) and the signer support;
- uses the offer's `extra.recentBlockhash` only once its own RPC confirms it is live, and fetches
  one when the hint is absent or malformed (see [Security notes](#security-notes));
- adds a token account creation only for split recipients marked `ataCreationRequired` whose
  account its RPC does not confirm as initialized, a compute unit limit sized to the payment, and a memo
  (`extra.memo`, or a random 16-byte hex value so two identical payments stay distinct).

`paykit.x402.echo_extensions(advertised, application_id)` echoes the 402's `extensions` and fills
in a required `payment-identifier` id. `paykit.x402.build_payment_header_v1` builds the v1
`X-PAYMENT` header.

### Run the example

```sh
cd blood
blood test examples    # the client example pays the server example's 402, once
```

---

## Services

Everything outside the program is a Blood service, so tests and operators swap in their own
layer without touching protocol code:

| Service | What it is | Layer this SDK ships |
| --- | --- | --- |
| `paykit.core.Signer` | one Ed25519 key that signs: a local key, a KMS, a wallet | `Signer.Sodium(seed)` |
| `paykit.core.Verifier` | Ed25519 signature checks | `Verifier.Sodium`, in the `paykit.core.Ed25519` bundle |
| `paykit.core.Rpc` | the Solana JSON-RPC calls the SDK makes | `Rpc.Http(url)`, over `pkg/http` |
| `paykit.core.ReplayStore` | the signatures of settled payments | `ReplayStore.Memory`, one process |

`paykit.core.Network` bundles the host services `Rpc.Http` runs on (sockets, DNS, TLS roots,
clock, randomness). `paykit.core.Ed25519` provides libsodium and `Verifier.Sodium`.

## Configuration

| Setting | Where | Values |
| --- | --- | --- |
| Network | `ExactConfig.network`; `ChallengeSelection.network` on the client | `mainnet` (or `mainnet-beta`), `devnet`, `testnet`, `localnet`, or a CAIP-2 id (`solana:...`). `localnet` is advertised as devnet. |
| Currency | `CurrencyConfig.currency` | `USDC`, `USDT`, `USDG`, `PYUSD`, `CASH`, `USDtest` (devnet only), or a mint address. Symbols resolve to the mint for the network; the addresses are in `core/mints.blood`. |
| Decimals | `CurrencyConfig.decimals` | The mint's decimals. `CurrencyConfig.from_chain(mint)` reads them from the mint account instead. |
| Token program | `CurrencyConfig.token_program` | `.None` picks Token-2022 for USDG, PYUSD, CASH and USDtest and the original Token program otherwise. |
| Recipient | `ExactConfig.recipient` | The wallet address that receives payments. |
| Fee payer | `ExactConfig.fee_payer_key`, and the `Signer` provided to `settle` | The operator key that pays the network fee and co-signs. `settle` refuses a `Signer` that is not this key. |
| RPC URL | `ExactConfig.rpc_url`; `Rpc.Http(url)` and `fetch_config(url)` | `https://` for every remote endpoint. Plain `http://` and private addresses are allowed only for a loopback URL (`127.0.0.1`, `localhost`, `[::1]`), which also turns off the check that refuses local-validator blockhashes off localnet. |
| Payment identifier | `ExactConfig.payment_identifier` | `.NotAdvertised` (default), `.Optional` or `.Required`. |
| Splits | `Exact.with_split_policy(SplitPolicy { max_splits, ata_creation_sponsored })` | Off by default. Per-route split terms go in `RouteTerms.splits`. |
| Transaction versions | `Exact.with_transaction_versions([.V0, .V1])` | Version 0 by default. Version 1 is SIMD-0385. |

Each wait has a fixed bound: RPC calls time out (`CONNECT_TIMEOUT_MS`, `TOTAL_TIMEOUT_MS`),
settlement polls the signature status at most `MAX_CONFIRM_POLLS` times, and headers and offer
lists are refused past `MAX_PAYMENT_HEADER_BYTES` and `MAX_ACCEPTS`.

## What is supported

### x402

| Scheme | Client | Server |
| --- | :---: | :---: |
| `exact` | ✅ | ✅ |
| `upto` | — | — |
| `batch-settlement` | — | — |

Within `exact`:

| Feature | Status |
| --- | :---: |
| x402 v2 (`PAYMENT-SIGNATURE`) and v1 (`X-PAYMENT`) envelopes | ✅ |
| SPL Token and Token-2022 mints; native SOL offers on the client | ✅ |
| Splits and server-paid token account creation (scheme_exact_svm.md §5) | ✅ |
| Transaction versions: legacy (verify only), version 0 and version 1 | ✅ |
| `payment-identifier` extension; unknown extensions echoed unchanged | ✅ |
| Settlement: co-sign as fee payer, replay protection, send and confirm | ✅ |
| Payments the client broadcasts itself (a signature instead of a transaction) | — |
| Smart wallets (verification by simulation) | — |
| Several currencies offered on one route | — |
| A replay store shared by several server replicas | — |

### MPP

| Intent | Client | Server |
| --- | :---: | :---: |
| `charge/pull` | — | — |
| `charge/push` | — | — |
| `session` | — | — |
| `subscription` | — | — |

There is no HTTP middleware or gate yet: the examples above are the calls a handler makes.

---

## Install

### Blood toolchain

The workspace pins Blood **0.0.20** (`toolchain` in `workspace.blood`). Blood needs Clang 16 or
newer and runs on macOS 15+ (Apple silicon) and Linux x86-64 (x86-64-v3, glibc 2.27+). Install it
with the installer from the [Blood releases](https://github.com/anomalyco/blood/releases), then:

```sh
export PATH="$HOME/.blood/bin:$PATH"
blood --version    # 0.0.20
```

CI installs the same version through [`.github/actions/setup-blood`](../.github/actions/setup-blood/action.yml),
which checks the installer by its SHA-256.

### libsodium

```sh
brew install libsodium              # macOS
sudo apt-get install libsodium-dev  # Debian, Ubuntu
```

The package links `-lsodium` and, on macOS, adds Homebrew's library folders (`/opt/homebrew/lib`,
`/usr/local/lib`) to the search path.

## Adding it to your package

The SDK is not published yet. Depend on it from this repository, and on `pkg/http` for the RPC
client:

```blood
Package {
    name: "app"
    entry: "app.main"
    deps: [
        Dep {
            name: "paykit"
            source: .Git { url: "https://github.com/solana-foundation/pay-kit", branch: "main", path: "blood/paykit" }
            allow_ffi: true
            caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler]
        }
        Dep { name: "http", source: .Blood, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
    ]
    // Needed by any function that provides `paykit.core.Signer.Sodium`.
    ffi: Ffi {}
}
```

```blood
Workspace {
    members: ["app"]
    grants: [
        Grant { via: ["http", "schedule"], caps: [.Clock] }
        Grant { via: ["http", "tls"], caps: [.Fs] }
        Grant { via: ["http", "tls.io"], caps: [.Fs, .Net] }
    ]
}
```

- `allow_ffi: true` lets the package call libsodium through its C shim.
- `caps` must cover what `paykit` asks for: it inherits the capabilities of `pkg/http`.
- `ffi: Ffi {}` is required in the package whose functions provide `Signer.Sodium`; without it
  `blood check` refuses them. [`examples/package.blood`](examples/package.blood) and
  [`conformance/package.blood`](conformance/package.blood) are working manifests.
- The `grants` let `pkg/http`'s own dependencies use the clock, files (TLS roots) and network.
  `blood pkg add` prints the exact lines for your setup; run `blood pkg lock` afterwards.

## Signing with libsodium

Signing and signature checks go through the `Signer` and `Verifier` services. The default
implementation is libsodium (1.0.18 or newer), because Blood's own `std.crypto` Ed25519 is
unaudited: libsodium is a widely reviewed C library, and this SDK only uses its Ed25519 sign and
verify calls. It is called through Blood's FFI (`extern service` in
[`paykit/native/sodium.blood`](paykit/native/sodium.blood)) and a small C shim,
[`paykit/native/sodium_shim.c`](paykit/native/sodium_shim.c), which checks every buffer length
before libsodium reads or writes it and wipes the expanded secret key after each signature.
`std.crypto` Ed25519 runs only in tests, to cross-check libsodium.

To sign with a KMS or a hardware wallet, write a layer for `paykit.core.Signer` (two operations:
`public_key` and `sign`) and provide it instead of `Signer.Sodium`.

## Security notes

- **Blood's standard library is unaudited.** That includes its TLS, which the RPC client uses.
  Signing does not depend on Blood's cryptography (see above).
- **The replay store has a fixed size.** `ReplayStore.Memory` keeps at most `MAX_REPLAY_ENTRIES`
  (1,000,000) signatures in one process. Once full it refuses new payments rather than forget a
  settled one. It is not shared: two server replicas each need a `ReplayStore` layer backed by
  shared storage, or a payment settled on one can be presented again on the other.
- **`recentBlockhash` differs from the Rust kit on purpose.** When an offer's
  `extra.recentBlockhash` is malformed, this client fetches a fresh blockhash from its own RPC, as
  the scheme text says; the Rust kit refuses the offer. A well-formed hint is used only once the
  client's RPC confirms it is live, so a hint from another network is refused.
- **The server never trusts the payer's copy of the terms.** It verifies against requirements it
  builds itself for the route, and checks that the fee payer appears in no instruction before it
  co-signs.

## Conformance

The shared conformance vectors run against this SDK in CI: **131/131** x402 `exact` vectors pass,
with no known failures and nothing declared unsupported
([`harness/expectations/blood.toml`](../harness/expectations/blood.toml)). Client builds are
checked against the Rust kit's verifier. The testee in [`conformance/`](conformance/) passes each
vector's input to the SDK unchanged and reports what it returned.

```sh
cd rust
cargo build -p paykit-conformance
./target/debug/pkc run --sdk blood --tier offline --require     # what CI runs
./target/debug/pkc case run --sdk blood x402-exact-v2-build     # one case
```

The runner manifest is [`harness/runners/blood.json`](../harness/runners/blood.json); see
[`harness/AGENTS.md`](../harness/AGENTS.md) for the loop.

## Development

```sh
cd blood
blood check                              # types, ownership and capabilities, every package
blood lint paykit conformance examples
blood test                               # unit tests and the examples
blood test paykit/core/tx                # one folder
```

CI runs these steps and the conformance vectors in
[`.github/workflows/blood.yml`](../.github/workflows/blood.yml).

## Spec

This SDK implements the x402 `exact` scheme on Solana (`scheme_exact_svm.md` in the
[x402 specs](https://github.com/x402-foundation/x402/tree/main/specs)), with message version 1 from
SIMD-0385.

---

## Layout

Each file sits where its counterpart sits in the Rust kit (`rust/crates/kit/src`). Folders do not
create namespaces in Blood: everything under `core/` is `paykit.core` (base58 is
`paykit.core.base58`), everything under `x402/` is `paykit.x402`.

```text
blood/
├── workspace.blood                     toolchain pin, members, grants
├── paykit/                             the SDK (library package)
│   ├── core/                           paykit.core — Rust core/
│   │   ├── base58.blood                base58 text form of keys and signatures
│   │   ├── keys.blood                  Pubkey, Blockhash, Signature, program ids (Rust: solana-pubkey)
│   │   ├── curve.blood                 on-curve check for derived addresses
│   │   ├── pda.blood                   derived addresses and token account addresses
│   │   ├── mints.blood                 stablecoin mint addresses
│   │   ├── rpc.blood                   the Rpc service and its HTTP layer
│   │   ├── signing.blood               the Signer and Verifier services, sign_slot
│   │   ├── store.blood                 ReplayStore
│   │   └── tx/                         Rust core/tx/
│   │       ├── budget.blood            compute budget, both encodings
│   │       ├── build.blood             compile and build_unsigned
│   │       ├── error.blood             TxError
│   │       ├── message.blood           instructions and messages (Rust: solana-message)
│   │       ├── policy.blood            checks every verifier runs first, version negotiation
│   │       ├── version.blood           TxVersion and wire limits
│   │       └── wire.blood              wire codec, all versions
│   ├── native/                         the only C: the libsodium shim
│   └── x402/                           paykit.x402 — Rust x402/
│       ├── constants.blood
│       ├── error.blood                 Error and Reason
│       ├── client/exact/payment.blood  select an offer, build and sign the payment
│       ├── server/exact.blood          Exact: 402, verify, settle
│       └── protocol/
│           ├── json.blood              JSON helpers (Rust: serde_json)
│           └── schemes/exact/
│               ├── types.blood         networks, PaymentRequirements, envelopes
│               ├── splits.blood        split payments
│               └── verify.blood        the transaction checks
├── examples/                           the client and server above
└── conformance/                        the harness testee
```

Tests sit next to the code they test, in `*_tests.blood` files.

## Coding convention

This SDK follows Blood's style guide (`blood guide style`) and the repo's
[CONTRIBUTING.md](../CONTRIBUTING.md): a named limit on every loop and input, closed enums for
outcomes, and the Rust kit's wire format and error wording first.

## License

MIT
