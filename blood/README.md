# pay-kit for Blood

Charge stablecoins for an HTTP endpoint with [x402](https://x402.org) `exact` payments on
Solana, in [Blood](https://blood-lang.org). The `paykit` package builds the payment a client
sends, and verifies and settles it on the server.

> **Pre-alpha, twice over.** Blood itself is pre-alpha (toolchain 0.0.20, no compatibility promise
> before 1.0) and this SDK is new. Blood's own cryptography and TLS (`std.crypto`, `pkg/tls`) are
> unaudited; this SDK signs and verifies with libsodium instead (see [Ed25519](#ed25519)), but the
> HTTPS client it uses for RPC is Blood's `pkg/http` on `pkg/tls`. Do not move real money with it
> without your own review.

## What is supported

| | Status |
| --- | --- |
| x402 v2 `exact` on Solana: client and server | yes |
| x402 v1 (`X-PAYMENT`) envelopes | yes |
| SPL Token and Token-2022 mints; native SOL offers on the client | yes |
| Splits and sponsor-funded ATA creation (scheme_exact_svm.md §5) | yes |
| Transaction versions: legacy (verify only), version 0 and version 1 (SIMD-0385) | yes |
| `payment-identifier` extension; unknown extensions echoed verbatim | yes |
| Settlement: co-sign as fee payer, replay protection, send and confirm | yes |
| Signature-mode proofs (a client that broadcasts and sends a signature) | no |
| Smart-wallet verification (Path 2: simulation, inner instructions) | no |
| MPP (charge, session, subscription), x402 `upto`, x402 batch settlement | no |

The conformance harness runs all 131 shared x402 `exact` vectors against this SDK
(`pkc run --sdk blood --tier offline --require`), with no known failures and nothing declared
unsupported. Client builds are checked against the Rust reference kit's verifier and its own
build of the same case.

## Layout

```
blood/
  workspace.blood
  paykit/                  the SDK (library package)
    base58.blood
    solana/                keys, curve check, PDAs and ATAs, message codec, compute budget, policy
    crypto/ed25519.blood   the Signer and Verifier services
    native/                the only C: a length-checked libsodium shim
    rpc/rpc.blood          the Rpc service and its JSON-RPC-over-HTTP layer
    x402/                  wire types, splits, verifier, client, server, settlement
  conformance/             the harness testee (testee ABI v2)
```

## Requirements

- Blood 0.0.20 (`blood --version`), with Clang 16 or newer.
- libsodium: `brew install libsodium` on macOS, `apt-get install libsodium-dev` on Debian and
  Ubuntu.

```sh
cd blood
blood check
blood test
```

## The services

Everything outside the program is a Blood service, so tests swap in their own layer:

| Service | What it is | Real layer |
| --- | --- | --- |
| `paykit.crypto.Signer` | one Ed25519 key that signs | `Signer.Sodium(seed)` |
| `paykit.crypto.Verifier` | Ed25519 verification | `Verifier.Sodium` (in the `Ed25519` bundle) |
| `paykit.rpc.Rpc` | the Solana JSON-RPC calls the SDK makes | `Rpc.Http(url)` over `pkg/http` |
| `paykit.x402.ReplayStore` | settled payment signatures | `ReplayStore.Memory` (one process) |

`paykit.rpc.Network` bundles the host services `Rpc.Http` runs on. `paykit.rpc.fetch_config(url)`
allows plain `http://` only for a loopback RPC.

## Client

Pick an offer from a 402, then build the `PAYMENT-SIGNATURE` header:

```blood
pub fn pay(headers: Vec<(str, str)>, body: str, rpc_url: str, seed: [u8; 32]) -> Option<str>
    needs { paykit.crypto.Ed25519, paykit.rpc.Network }
{
    let selection = paykit.x402.ChallengeSelection { network: .Some("devnet"), currencies: .Some(["USDC"]) }
    let .Some(offer) = paykit.x402.select_offer(headers, .Some(body.clone()), selection) else { return .None }
    provide { http.ClientFetch(paykit.rpc.fetch_config(rpc_url)), paykit.rpc.Rpc.Http(rpc_url.clone()), paykit.crypto.Signer.Sodium(seed) } {
        (try paykit.x402.build_payment_header(offer, .None, .None)).ok()
    }
}
```

The client:

- refuses an offer without `extra.feePayer`: the sponsor pays the network fee and co-signs, the
  client never pays it;
- refuses to fund ATA creation itself (an offer naming the client as its own fee payer and marking a
  recipient `ataCreationRequired`);
- reads decimals and the token program from the mint account unless the offer carries both;
- builds the highest transaction version both the offer (`extra.transactionVersions`, `[0]` when
  absent) and the signer support;
- uses `extra.recentBlockhash` only once its own RPC confirms it is live, and fetches one when the
  hint is absent or malformed;
- adds `CreateIdempotent` only for marked recipients whose token account is not confirmed
  initialized, a `SetComputeUnitLimit` sized to the legs, and a Memo (`extra.memo`, or a random
  16-byte hex nonce).

`paykit.x402.echo_extensions(advertised, application_id)` echoes the 402's `extensions` and fills in a
required `payment-identifier` id.

## Server

Configure a route, answer 402, verify, then settle:

```blood
pub fn route() -> paykit.x402.Exact fails { paykit.x402.Error } {
    paykit.x402.Exact.new(paykit.x402.ExactConfig {
        recipient: "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY"
        currencies: [paykit.x402.CurrencyConfig { currency: "USDC", decimals: 6 }]
        network: "devnet"
        rpc_url: "https://api.devnet.solana.com"
        fee_payer_key: .Some("J2xccRtuG43drESLYznHhLhQkLTdfepcKYbiQ9BsJVaf")
    })?
}

/// `Signer` is the fee payer's key.
pub fn charge(header: str) -> str
    needs { paykit.crypto.Ed25519, paykit.crypto.Signer, paykit.rpc.Rpc, paykit.x402.ReplayStore, std.sys.Clock }
    fails { paykit.x402.Error }
{
    let server = route()?
    let requirements = server.requirements(paykit.x402.RouteTerms { amount: "10000" })?
    let verified = server.verify(header, requirements)?
    server.settle(verified)?
}
```

`server.payment_required(terms)?.encode()` is the `PAYMENT-REQUIRED` header value for the same
route. `verify` checks the credential against the route's own requirements, never against the
`accepted` object the payer sent: the version, the network, `accepted` equal to the offer (field by
field, then structurally), the payment identifier, the transaction version and size, the static
layout of scheme_exact_svm.md §3.1 and §5.7 (compute budget caps, one `TransferChecked` to the
right ATA for at least the amount at the mint's decimals, Lighthouse assertions only, the memo, the
fee payer in no instruction, no extra signer) and the client's signatures. `settle` co-signs as fee
payer, claims the signature in the `ReplayStore` so one payment serves one request, sends and waits
for confirmation; failures say whether the payer may retry (`SettlementFailed`) or must retry the
same payment (`SettlementPending`).

Errors are one enum, `paykit.x402.Error`; the scheme's canonical reasons are the closed
`paykit.x402.Reason` enum, and `Error.message()` uses the Rust kit's wording.

## Ed25519

Signing and verification go through the `Signer` and `Verifier` services, so the backend can be
swapped without touching protocol code. The default backend is **libsodium** (1.0.18 or newer),
called through Blood's FFI (`extern service` in `paykit/native/sodium.blood`) and a small C shim
(`paykit/native/sodium_shim.c`) that checks every buffer length before libsodium reads or writes
it, and wipes the expanded secret key after each signature. Blood's `std.crypto` Ed25519 is used
only in tests, to cross-check libsodium.

A program that provides `Signer.Sodium` below `main` needs FFI authority in its package manifest:
`Dep { name: "paykit", allow_ffi: true, ... }` and `ffi: Ffi {}` (see `conformance/package.blood`).

## Conformance

```sh
cd rust && cargo build -p paykit-conformance
./target/debug/pkc run --sdk blood --tier offline --require
./target/debug/pkc case run --sdk blood x402-exact-v2-build
```

The testee (`conformance/`) passes each vector's input to the SDK and reports what it returned.

## Not implemented

- MPP (charge, session, subscription), x402 `upto` and x402 batch settlement.
- Signature-mode proofs and smart-wallet (Path 2) verification.
- A shared replay store for several server replicas: `ReplayStore.Memory` covers one process; a
  second replica needs its own `ReplayStore` layer backed by shared storage.
- Multi-option routes (`exact_with_payment_options` in the Rust kit): one route offers one
  currency per `RouteTerms`.
