# PayKit cross-language harness

This directory is PayKit's **conformance and interop test harness**. PayKit
ships the same two payment protocols — **MPP** and **x402** — in many languages
(TypeScript, Rust, Go, Python, Ruby, Lua, Swift, Kotlin, PHP) over a shared
on-chain Solana payment-channels program. The harness exists to prove those
independent implementations actually agree with each other and with the
deployed program, so a change in one SDK (or the program) can't silently break
another.

It catches three classes of regression:

1. **Protocol divergence** — one SDK encodes a challenge / credential / wire
   message differently than another.
2. **Interop breakage** — language A's client can no longer pay language B's
   server.
3. **Settlement regressions** — a payment is accepted off-chain but the
   settlement transaction is rejected *on-chain* (e.g. a wrong treasury account,
   an expired voucher, a malformed address-lookup-table). This class is the
   reason the on-chain tier (below) exists: it only surfaces when the real
   program executes.

---

## Architecture

The harness has **two verification tiers** plus a **conformance-vector** layer.

### 1. Interop against the Rust reference (`pkc run --tier interop`)

`rust/crates/conformance/src/interop/` (scenarios, adapters, fault proxy,
settlement assertions), `expectations/*.toml` (`capabilities.interop`).

Each language ships a thin **process adapter** (a client and/or server).
`pkc` starts one local Surfpool per run (surfpool-sdk, offline, clock-driven
blocks), deploys the scenario mints and the payment-channels program, and for
every case gives fresh keypairs, starts the server adapter, routes the client
adapter through a **fault proxy**, then **fetches the settled transaction and
asserts its structure** in Rust: the expected SPL `transferChecked` set (or
System transfer), split amounts, idempotent ATA creation, memos, no extra
transfers, the upto `settle_and_seal` + `distribute` shape, balance deltas,
canonical codes on every 402, and exactly-once settlement on resubmit.

Every case pairs an SDK with the Rust reference: its client against the Rust
server, the Rust client against its server, Rust against Rust as the control.
Keys are `interop/<scenario>/<client>/<server>`; claims are
`<protocol>:<scheme>:<role>`, reconciled exactly against both SDKs' files
(an entry lives on the side the gap belongs to). The proxy also injects the
faults: idempotent resubmit and cross-server portability (capture and
replay), cross-route replay (the credential presented to another route),
wrong amount and wrong recipient (the credential's transaction rewritten and
re-signed, against every server), and an expired, wrong-network, over-asking
or mis-signed challenge (against every client).

```bash
cd rust
cargo run -q -p paykit-conformance --features interop --bin pkc -- run --tier interop --sdk go,rust --require
cargo run -q -p paykit-conformance --features interop --bin pkc -- run --tier interop --shard python --require
cargo run -q -p paykit-conformance --features interop --bin pkc -- run --tier interop --case charge-basic/rust/php
cargo run -q -p paykit-conformance --bin pkc -- plan --tier interop          # shards; --write regenerates the table
```

x402 `upto` needs the localnet payment-channels build: `--program-so` or
`PAYMENT_CHANNELS_PROGRAM_SO` (`.github/actions/build-payment-channels`).
Native adapters (Rust, Go, Swift, Kotlin) are compiled once per run into
`rust/target/pkc-adapters` (or `pkc adapters build --shard <sdk> --out DIR`
plus `--prebuilt DIR`).

This tier verifies transaction structure, not the result of executing the
payment-channels program on mainnet state; that is the on-chain tier.

### 2. On-chain settlement E2E

`test/onchain.e2e.test.ts`, `src/onchain/surfnet.ts`.

Boots a Surfpool that **forks mainnet-beta** (via `@solana/surfpool`) and streams
the live programs — payment-channels (`CHNLx…`) and subscriptions (`De1eg…`) —
so settlement transactions **actually execute the deployed program**. It drives
the real pay-kit client/server and asserts the settlement **confirms on-chain**
(a settlement failure surfaces as a re-challenged `402`). This is what catches
treasury / voucher / ALT failures the structural tier cannot see.

Run with `pnpm test:onchain`. Network-gated (see Limitations).

### 3. Conformance vectors

`pkc run` (`rust/crates/conformance`), `vectors/`, `expectations/`,
`runners/<lang>.json`; the mpp-tools protocol and flow suites stay in
`test/protocol-conformance.test.ts` and `test/flow-conformance.test.ts`.

Every SDK ships one **testee** (`runners/<lang>.json`) that `pkc` drives over
the vectors `pkc fill` generates from the Rust kit: canonical JSON, wire bytes,
voucher preimages, charge and x402 builds and verifies, reject codes. No
validator and no network: each vector's chain state is served by a fixture
JSON-RPC whose URL the testee receives as `input.rpcUrl`.

```bash
cd rust
cargo run -q -p paykit-conformance --bin pkc -- run --sdk python --tier offline   # one SDK, seconds
cargo run -q -p paykit-conformance --bin pkc -- run --sdk all --tier offline --require
cargo run -q -p paykit-conformance --bin pkc -- next --sdk python                  # smallest failing class
cargo run -q -p paykit-conformance --bin pkc -- case run --sdk python <vector-id>
cargo run -q -p paykit-conformance --bin pkc -- case show <vector-id>
cargo run -q -p paykit-conformance --bin pkc -- run --sdk python --diff-expectations
cargo run -q -p paykit-conformance --bin pkc -- run --cross                         # client x server matrix
cargo run -q -p paykit-conformance --bin pkc -- help
```

`pkc` judges every result itself (outcome, `rejectCode`, exact bytes, x402
envelope shape, transaction shape; a vector whose spec leaves the verdict to
the implementation lists the other conformant verdicts in
`expect.alsoConformant`, see [RULINGS.md](expectations/RULINGS.md#harness-consequences))
and, for every accepted build, decodes the
built transaction, runs the Rust kit's verifier on it against the vector's
request and compares its instruction multiset (program, set of accounts, data;
signatures excluded, ordering free) with the kit's own build of the same case.
It reconciles against `expectations/<lang>.toml` exactly in both directions and
writes `results/<lang>.json`, `results/<lang>.failures.json` (every failure
with the requirement, mutation, decoded diff, Rust reference, stderr and replay
command), `results/junit-<lang>.xml` and `results/<lang>/builds/`. `--require`
(or `HARNESS_REQUIRE=1`, set in CI) makes a run that skipped any claimed case
fail; `--discover` (or `HARNESS_EXPECTATIONS_DISCOVER=1`) runs every vector for
every SDK without judging, to seed an expectations file. `--seed N` fills a
variant corpus first (the nightly `conformance-nightly.yml` job, reported, not
gating). See [`AGENTS.md`](AGENTS.md) for the working loop.

### Testee ABI

ABI v2, the default: one long-lived process started with the manifest's
`serve` command, newline-delimited JSON on stdin and stdout, diagnostics on
stderr only.

```text
-> {"id":"1","op":"capabilities","input":{}}
<- {"id":"1","ok":true,"result":{"abi":2,"language":"go","intents":["charge","x402-exact","session"],"honoursClock":true}}
-> {"id":"2","op":"verify","input":{"id":"<vector id>","intent":"charge","mode":"verify-transaction","description":"...","input":{...,"rpcUrl":"http://127.0.0.1:..."}}}
<- {"id":"2","ok":true,"result":{"id":"<vector id>","outcome":"reject","rejectCode":"amount-mismatch","error":"..."}}
<- {"id":"3","ok":false,"error":"bad-request","detail":"..."}
```

- `op` is `capabilities`, `build`, `verify` or `canonical-bytes` (the vector's
  mode); `protocol.*` ops join when the mpp-tools suite moves to `pkc`.
- `input` is the v1 vector without its `expect` block and traceability
  metadata; `result` is exactly the v1 `RunnerResult` (`src/conformance/schema.ts`),
  validated strictly (`additionalProperties: false`). An accepted build also
  carries the built artifact: `transaction` (charge, base64 wire transaction),
  `x402PaymentHeader` (x402, base64 header) or `sessionCredential` (session,
  the `open` action as JSON text).
- `ok: false` is for testee-level errors only; an SDK reject is `ok: true` with
  `outcome: "reject"`. `outcome: "unsupported-mode"` (or a reject whose `error`
  starts with it) declares the SDK cannot express the case.
- `capabilities` must match `expectations/<lang>.toml` (`capabilities.vector`
  and `capabilities.honours_clock`), or the run fails.
- Every case has a timeout (`--timeout`, default 10 s; the first case also gets
  `--startup-timeout`). A testee that times out or exits is killed, the case
  fails with its stderr attached, and the testee restarts for the next case.
- A testee keeps no state across cases (reset per-process SDK singletons
  before each case); `--legacy` runs the manifest's one-shot `command` (one
  process per case, v1 vector on stdin, one result line on stdout) and must
  produce identical results.

`pkc scaffold --lang <python|typescript|go|ruby|php|lua> --sdk <name>` writes a
testee skeleton for this ABI, its manifest and an expectations file claiming
nothing.

### Process adapter contract

Each adapter is a standalone process launched by `pkc` (`interop/process.rs`). It is
configured entirely through environment variables and reports machine-readable
status on stdout as newline-delimited JSON. **stdout must contain only JSON
protocol messages; all diagnostics go to stderr** so the harness can parse
stdout deterministically.

**Server adapter** — starts an HTTP server on `127.0.0.1`, prints `ready` once
it can accept requests, serves the scenario resource path, and protects it with
the payment flow:

```json
{"type":"ready","implementation":"typescript","role":"server","port":3000}
```

**Client adapter** — receives the target URL, pays it, prints one `result`:

```json
{"type":"result","implementation":"typescript","role":"client","ok":true,"status":200,
 "responseHeaders":{"x-fixture-settlement":"…"},"responseBody":{"ok":true},"settlement":"…"}
```

Adapters stay thin: read the harness env, route requests through the language
SDK, return HTTP responses. **The harness owns the assertions** (status,
headers, body, balances, settled-transaction shape / on-chain confirmation) — a
server adapter must not re-encode scenario expectations.

### Layout

```
src/
  artifacts.ts        native build targets of the offline conformance runners
  contracts.ts        the adapter contract types and the TypeScript adapters' fallbacks
  expectations.ts     the TS twin of the expectations parser (protocol and flow suites)
  fixtures/typescript the TypeScript process adapters
  onchain/surfnet.ts  mainnet-fork bootstrap for the on-chain tier
  protocol/           mpp-tools protocol and flow drivers
test/                 vitest: protocol/flow conformance, on-chain, harness unit tests
runners/<lang>.json   per-SDK conformance testee (`command` one-shot, `serve` ABI v2)
expectations/         per-SDK claims, unsupported and known_failing (exact-set)
interop-plan.json     generated by `pkc plan --tier interop --write`
vectors/              filled by `pkc fill`; never edited by hand
<lang>-{client,server}/  per-language process adapters
```

---

## Methodology

- **Scenarios are data.** The interop scenarios live in
  `rust/crates/conformance/src/interop/scenarios.rs`, each with a verbatim
  spec quote checked against the pinned specs; adapters never hard-code them.
- **Rust is the reference counterparty.** No pair between two other SDKs is
  run; one honest Rust client and server, with the misbehaviour in the proxy,
  cover every SDK in the opposite role.
- **Restrictions are stated, not hidden.** A scenario limited to some adapters
  (`Participants::Only`) carries a reason: a driver knob only one adapter
  implements, the pivot side of a fault, or a policy that is not a spec rule.
  A failing SDK is a `known_failing` entry with a FINDINGS.md section, never a
  restriction.
- **Assigned cases must run.** `--require` fails a run that skipped a claimed
  case of its selection; `test/ci-coverage.test.ts` fails when a planned shard
  has no CI step.
- **Environment in, JSON out.** Adapters are language-agnostic processes, so a
  new language joins by implementing the contract, adding it to
  `interop/adapters.rs` and claiming its roles in its toml.

### Shared environment (selected)

`MPP_HARNESS_RPC_URL`, `MPP_HARNESS_NETWORK`, `MPP_HARNESS_MINT`,
`MPP_HARNESS_PRICE`, `MPP_HARNESS_SECRET_KEY`, `MPP_HARNESS_CLIENT_SECRET_KEY`,
`MPP_HARNESS_FEE_PAYER_SECRET_KEY`, `MPP_HARNESS_PAY_TO`,
`MPP_HARNESS_TARGET_URL` (client). x402 uses the parallel `X402_HARNESS_*` set.
Full list in `environment()` of `rust/crates/conformance/src/interop/runner.rs`.

---

## Coverage matrix

Protocols × schemes that exist:

- **MPP**: `charge` (incl. multi-recipient split → `distribute`), `session`,
  `subscription`
- **x402**: `exact`, `upto`, `batch-settlement`

### Offline conformance (generated)

Vectors, canonical mpp-tools protocol cases and HTTP 402 flows, per SDK.
Reconciled exactly against `expectations/<language>.toml` in CI; the table is
regenerated with `pnpm coverage` and CI fails when it is stale.

<!-- coverage:begin (generated by coverage-table.ts; do not edit) -->
| Suite | Cases | blood | go | kotlin | lua | php | python | ruby | rust | swift | typescript |
| --- | ---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| flow | 34 | — | — | — | — | — | — | — | — | — | 30 · 4u |
| protocol | 91 | — | 91 | — | 91 | 91 | 91 | 91 | 91 | — | 91 |
| vector charge | 119 | — | 119 | — | 57 · 31u · 31k | 59 · 31u · 29k | 119 | 60 · 31u · 28k | 119 | 31 · 72u · 16k | 119 |
| vector session | 216 | — | 216 | 3 · 213u | — | — | 216 | — | 216 | 3 · 213u | 216 |
| vector subscription | 124 | — | 124 | — | — | — | 124 | — | 124 | — | 124 |
| vector x402-batch-settlement | 180 | — | 180 | — | — | — | 180 | — | 180 | — | 178 · 2k |
| vector x402-exact | 131 | 131 | 131 | — | 37 · 51u · 43k | 37 · 53u · 41k | 131 | 33 · 51u · 47k | 131 | 16 · 78u · 37k | 131 |
| vector x402-upto | 128 | — | 128 | — | — | — | 128 | — | 128 | — | 128 |

Each cell counts the cases that must pass, then `u` unsupported (declared, executed, must report unsupported) and `k` known failing (declared with tracking, executed, must fail). `—` means the SDK does not claim the suite. Source: `harness/expectations/<language>.toml`.
<!-- coverage:end -->

### Offline cross-verification (generated)

Every SDK's offline builds (`results/<sdk>/builds/`) fed to every
server-capable SDK's verifier, with no validator or network (`pkc run
--cross`). A cell counts the builds on which the server agrees with the Rust
judge. Regenerate after a full offline run; `pkc run --cross --check` fails
when the table is stale.

<!-- cross:begin (generated by `pkc run --cross`; do not edit) -->
**charge**: builds by the client SDK (rows) verified by the server SDK (columns), agreeing with the Rust judge / total.

| client \ server | go | lua | php | python | ruby | rust | typescript |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| go | 16/16 | **10**/16 | **10**/16 | 16/16 | **10**/16 | 16/16 | 16/16 |
| python | 16/16 | **10**/16 | **10**/16 | 16/16 | **10**/16 | 16/16 | 16/16 |
| rust | 16/16 | **10**/16 | **10**/16 | 16/16 | **10**/16 | 16/16 | 16/16 |
| swift | 16/16 | **13**/16 | **13**/16 | 16/16 | **13**/16 | 16/16 | 16/16 |
| typescript | 16/16 | **10**/16 | **10**/16 | 16/16 | **10**/16 | 16/16 | 16/16 |

**x402-exact**: builds by the client SDK (rows) verified by the server SDK (columns), agreeing with the Rust judge / total.

| client \ server | go | lua | php | python | ruby | rust | typescript |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| go | 25/25 | **14**/25 | **14**/25 | 25/25 | **14**/25 | 25/25 | 25/25 |
| python | 25/25 | **14**/25 | **14**/25 | 25/25 | **14**/25 | 25/25 | 25/25 |
| rust | 25/25 | **14**/25 | **14**/25 | 25/25 | **14**/25 | 25/25 | 25/25 |
| swift | **24**/25 | **16**/25 | **16**/25 | **24**/25 | **16**/25 | **24**/25 | **24**/25 |
| typescript | 25/25 | **14**/25 | **14**/25 | 25/25 | **14**/25 | 25/25 | 25/25 |

A server agrees with a build when it accepts what the Rust judge accepted (verifier plus instruction multiset against the kit's own build) and refuses what it refused; `u` counts builds the server reports it cannot express. Disagreements are listed in `harness/results/cross.json`.
<!-- cross:end -->

Each cell is also a case, `cross/<case>/<client>/<server>`, reconciled
against the server's `expectations/<server>.toml` (`capabilities.cross`,
`[[unsupported]]`, `[[known_failing]]`). The `cross` CI job collects every
client leg's builds and runs `pkc run --cross --require --check`: an
unlisted disagreement, a stale entry, a verifier that does not claim
`cross` or a missing client build fails it.

### Requirement traceability (generated)

Which normative spec sentences have cases, and how each SDK stands on
them, from `harness/requirements/*.toml`, the vectors and the expectations
files (`pkc report`; `pkc report --check` fails when stale). The counts
come from the same extraction as `pkc req-lint`.

<!-- traceability:begin (generated by `pkc report`; do not edit) -->
2192 normative sentences in the pinned specs: 437 mapped to a requirement, 1735 unmapped.

| Spec file | Normative | Mapped | Ignored | Unmapped |
| --- | ---: | ---: | ---: | ---: |
| `mpp-specs/draft-httpauth-payment-01.md` | 74 | 2 | 0 | 72 |
| `mpp-specs/draft-payment-intent-charge-00.md` | 19 | 0 | 0 | 19 |
| `mpp-specs/draft-payment-intent-subscription-00.md` | 44 | 2 | 0 | 42 |
| `mpp-specs/draft-solana-charge-00.md` | 145 | 47 | 0 | 98 |
| `mpp-specs/draft-solana-session-00.md` | 219 | 99 | 0 | 120 |
| `x402/x402-specification-v2.md` | 11 | 0 | 0 | 11 |
| `x402/scheme_exact.md` | 54 | 4 | 20 | 30 |
| `x402/scheme_exact_svm.md` | 103 | 26 | 0 | 77 |
| `x402/payment_identifier.md` | 0 | 0 | 0 | 0 |
| `x402/scheme_upto.md` | 13 | 2 | 0 | 11 |
| `x402/scheme_upto_svm.md` | 105 | 42 | 0 | 63 |
| `x402/scheme_batch_settlement.md` | 2 | 0 | 0 | 2 |
| `x402/scheme_batch_settlement_svm.md` | 237 | 82 | 0 | 155 |
| `mpp-specs-solana/draft-solana-subscription-00.md` | 93 | 40 | 0 | 53 |
| `mpp-specs-txv1/draft-solana-charge-00.md` | 156 | 18 | 0 | 138 |
| `mpp-specs-txv1/draft-solana-session-00.md` | 229 | 12 | 0 | 217 |
| `x402-txv1/scheme_exact_svm.md` | 91 | 21 | 0 | 70 |
| `x402-txv1/scheme_upto_svm.md` | 105 | 14 | 0 | 91 |
| `x402-txv1/scheme_batch_settlement_svm.md` | 223 | 15 | 0 | 208 |
| `mpp-specs-v2/draft-solana-session-00.md` | 269 | 11 | 0 | 258 |

**Requirements × SDK**: cases per requirement, and per SDK the cases it must pass, then `u` unsupported and `k` known failing; `—` means the SDK claims none of them. `*` marks `required = true` (req-lint fails if its last case goes).

| Requirement | Spec § | Cases | blood | go | kotlin | lua | php | python | ruby | rust | swift | typescript |
| --- | --- | ---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `MPP-5a84bf0d0b`* | draft-httpauth-payment-01.md § Challenge Binding | 13 | — | 13 | — | — | — | 13 | — | 13 | — | 13 |
| `MPP-8a3cdc949b`* | draft-httpauth-payment-01.md § Challenge Binding | 5 | — | 5 | — | 5 | 5 | 5 | 5 | 5 | 5 | 5 |
| `MPP-3688fa68c7`* | draft-payment-intent-subscription-00.md § Required Fields | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-c1bffbb1a3`* | draft-payment-intent-subscription-00.md § Shared Fields | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-de0815e07c`* | draft-solana-charge-00.md § Client Requirements | 5 | — | 5 | — | 3 · 2u | 3 · 2u | 5 | 3 · 2u | 5 | 2 · 3u | 5 |
| `MPP-51806e831a`* | draft-solana-charge-00.md § Encoding Conventions | 3 | — | 3 | — | 3 | 3 | 3 | 3 | 3 | 3 | 3 |
| `MPP-71198689c1`* | draft-solana-charge-00.md § Encoding Conventions | 5 | — | 5 | — | 5 | 5 | 5 | 5 | 5 | 5 | 5 |
| `MPP-f4eca94243`* | draft-solana-charge-00.md § Encoding Conventions | 2 | — | 2 | — | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| `MPP-837333ec9f`* | draft-solana-charge-00.md § Fee Payer Configuration | 2 | — | 2 | — | 0 · 2u | 0 · 2u | 2 | 0 · 2u | 2 | 2 | 2 |
| `MPP-b4a76cab12`* | draft-solana-charge-00.md § Fee Payer Configuration | 1 | — | 1 | — | 0 · 1u | 0 · 1u | 1 | 0 · 1u | 1 | 1 | 1 |
| `MPP-1180595e82`* | draft-solana-charge-00.md § Method Details | 4 | — | 4 | — | 4 | 4 | 4 | 4 | 4 | 0 · 4u | 4 |
| `MPP-4b02ff0c39`* | draft-solana-charge-00.md § Method Details | 2 | — | 2 | — | 0 · 2u | 0 · 2u | 2 | 0 · 2u | 2 | 2 | 2 |
| `MPP-5348f3f797`* | draft-solana-charge-00.md § Method Details | 1 | — | 1 | — | 0 · 1u | 0 · 1u | 1 | 0 · 1u | 1 | 1 | 1 |
| `MPP-58f2b1922a`* | draft-solana-charge-00.md § Method Details | 1 | — | 1 | — | 0 · 1u | 0 · 1u | 1 | 0 · 1u | 1 | 1 | 1 |
| `MPP-6ce505e77b`* | draft-solana-charge-00.md § Method Details | 4 | — | 4 | — | 4 | 4 | 4 | 4 | 4 | 0 · 4u | 4 |
| `MPP-6d81f2478f`* | draft-solana-charge-00.md § Method Details | 2 | — | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `MPP-73af393543`* | draft-solana-charge-00.md § Method Details | 2 | — | 2 | — | 1 · 1u | 1 · 1u | 2 | 1 · 1u | 2 | 1 · 1u | 2 |
| `MPP-7743ae4e51`* | draft-solana-charge-00.md § Method Details | 2 | — | 2 | — | 0 · 2u | 0 · 2u | 2 | 0 · 2u | 2 | 2 | 2 |
| `MPP-95730a55e2`* | draft-solana-charge-00.md § Method Details | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-b134044e08`* | draft-solana-charge-00.md § Method Details | 1 | — | 1 | — | 0 · 1u | 0 · 1u | 1 | 0 · 1u | 1 | 1 | 1 |
| `MPP-b769615b39`* | draft-solana-charge-00.md § Method Details | 2 | — | 2 | — | 1 · 1u | 1 · 1u | 2 | 1 · 1u | 2 | 1 · 1u | 2 |
| `MPP-c189ef935e`* | draft-solana-charge-00.md § Method Details | 2 | — | 2 | — | 0 · 2u | 0 · 2u | 2 | 0 · 2u | 2 | 2 | 2 |
| `MPP-ec29292f9d`* | draft-solana-charge-00.md § Method Details | 2 | — | 2 | 0 · 1u | 0 · 1u | 0 · 1u | 2 | 0 · 1u | 2 | 0 · 1u · 1k | 2 |
| `MPP-fde6ebf8c7`* | draft-solana-charge-00.md § Method Details | 1 | — | 1 | — | 0 · 1u | 0 · 1u | 1 | 0 · 1u | 1 | 0 · 1k | 1 |
| `MPP-e02293d02d`* | draft-solana-charge-00.md § Native SOL | 1 | — | 1 | — | 0 · 1u | 0 · 1u | 1 | 0 · 1u | 1 | 1 | 1 |
| `MPP-1659a03107`* | draft-solana-charge-00.md § Native SOL Verification | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-4a77950278`* | draft-solana-charge-00.md § Native SOL Verification | 2 | — | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `MPP-6e9ac6c31d`* | draft-solana-charge-00.md § Native SOL Verification | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-c1ed754e32`* | draft-solana-charge-00.md § Pull Mode Verification | 2 | — | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `MPP-4f9c5997c8`* | draft-solana-charge-00.md § SPL Token Verification | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-96ba338b1e`* | draft-solana-charge-00.md § SPL Token Verification | 7 | — | 7 | — | 7 | 7 | 7 | 7 | 7 | 0 · 7u | 7 |
| `MPP-d90a2b66e5`* | draft-solana-charge-00.md § SPL Token Verification | 2 | — | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `MPP-1fe20b9485`* | draft-solana-charge-00.md § SPL Tokens | 3 | — | 3 | — | 3 | 3 | 3 | 3 | 3 | 0 · 3u | 3 |
| `MPP-5b4687796d`* | draft-solana-charge-00.md § SPL Tokens | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-64da85f4f3`* | draft-solana-charge-00.md § SPL Tokens | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-2d30d806c0`* | draft-solana-charge-00.md § Server Requirements | 7 | — | 7 | — | 7 | 7 | 7 | 7 | 7 | 0 · 7u | 7 |
| `MPP-3d2ad6ef40`* | draft-solana-charge-00.md § Shared Fields | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-a6f3950ec9`* | draft-solana-charge-00.md § Shared Fields | 2 | — | 2 | — | 0 · 2u | 0 · 2u | 2 | 0 · 2u | 2 | 2 | 2 |
| `MPP-0399450c79`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-197d674f50`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-304370cfc4`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-438c3bfb12`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-681f5e090f`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 2 | — | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `MPP-74cf327879`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-ab401714b4`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-b333c50e7e`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 1 | — | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `MPP-baa94f08cb`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 2 | — | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `MPP-d63913e921`* | draft-solana-charge-00.md § Split Recipient ATA Creation | 2 | — | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `MPP-048617f9d7`* | draft-solana-charge-00.md § Transaction Payload Security | 7 | — | 7 | — | 4 · 2u · 1k | 5 · 2u | 7 | 5 · 2u | 7 | 2 · 5u | 7 |
| `MPP-1a2e7c737e`* | draft-solana-charge-00.md § Transaction Payload Security | 5 | — | 5 | — | 4 · 1k | 5 | 5 | 5 | 5 | 0 · 5u | 5 |
| `MPP-d5e5d796c6`* | draft-solana-charge-00.md § Transaction Payload — Pull Mode | 7 | — | 7 | — | 7 | 7 | 7 | 7 | 7 | 0 · 7u | 7 |
| `MPP-146a845b55`* | draft-solana-session-00.md § Action: "close" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-2d69701867`* | draft-solana-session-00.md § Action: "close" | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-8c63a2fb5d`* | draft-solana-session-00.md § Action: "close" | 9 | — | 9 | 0 · 9u | — | — | 9 | — | 9 | 0 · 9u | 9 |
| `MPP-a1180cd750`* | draft-solana-session-00.md § Action: "close" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-bcea8a5303`* | draft-solana-session-00.md § Action: "close" | 4 | — | 4 | 0 · 4u | — | — | 4 | — | 4 | 0 · 4u | 4 |
| `MPP-c74d298862`* | draft-solana-session-00.md § Action: "close" | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-04f98ac67d`* | draft-solana-session-00.md § Action: "open" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-299460514f`* | draft-solana-session-00.md § Action: "open" | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-2f056735f6`* | draft-solana-session-00.md § Action: "open" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-36fd6945f0`* | draft-solana-session-00.md § Action: "open" | 9 | — | 9 | 0 · 9u | — | — | 9 | — | 9 | 0 · 9u | 9 |
| `MPP-3da59f1464`* | draft-solana-session-00.md § Action: "open" | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-427162b59f`* | draft-solana-session-00.md § Action: "open" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-4797b22e1a`* | draft-solana-session-00.md § Action: "open" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-48a0bd6cec`* | draft-solana-session-00.md § Action: "open" | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-53a60f6563`* | draft-solana-session-00.md § Action: "open" | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-7126d3b0b5`* | draft-solana-session-00.md § Action: "open" | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-73f0b859d9`* | draft-solana-session-00.md § Action: "open" | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-89f2059960`* | draft-solana-session-00.md § Action: "open" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-a5edb594a1`* | draft-solana-session-00.md § Action: "open" | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-a9cb73c5b3`* | draft-solana-session-00.md § Action: "open" | 4 | — | 4 | 0 · 4u | — | — | 4 | — | 4 | 0 · 4u | 4 |
| `MPP-a9eb047d07`* | draft-solana-session-00.md § Action: "open" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-aa166e34b4`* | draft-solana-session-00.md § Action: "open" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-c108029161`* | draft-solana-session-00.md § Action: "open" | 11 | — | 11 | 0 · 11u | — | — | 11 | — | 11 | 0 · 11u | 11 |
| `MPP-dc4603ccd4`* | draft-solana-session-00.md § Action: "open" | 8 | — | 8 | 0 · 8u | — | — | 8 | — | 8 | 0 · 8u | 8 |
| `MPP-ec0236515c`* | draft-solana-session-00.md § Action: "open" | 4 | — | 4 | 0 · 4u | — | — | 4 | — | 4 | 0 · 4u | 4 |
| `MPP-ff870e0a38`* | draft-solana-session-00.md § Action: "open" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-3e70e39f13`* | draft-solana-session-00.md § Action: "topUp" | 7 | — | 7 | 0 · 7u | — | — | 7 | — | 7 | 0 · 7u | 7 |
| `MPP-4d3fa28dc4`* | draft-solana-session-00.md § Action: "topUp" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-dfaa074bfa`* | draft-solana-session-00.md § Action: "topUp" | 9 | — | 9 | 0 · 9u | — | — | 9 | — | 9 | 0 · 9u | 9 |
| `MPP-06150f0fd1`* | draft-solana-session-00.md § Action: "use" | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-2d5c87a7f3`* | draft-solana-session-00.md § Action: "use" | 6 | — | 6 | 0 · 6u | — | — | 6 | — | 6 | 0 · 6u | 6 |
| `MPP-3a413603bc`* | draft-solana-session-00.md § Action: "use" | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-0fee0ce818`* | draft-solana-session-00.md § Action: "voucher" | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-389a42bd5e`* | draft-solana-session-00.md § Action: "voucher" | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-ebee0156c7`* | draft-solana-session-00.md § Action: "voucher" | 5 | — | 5 | 0 · 5u | — | — | 5 | — | 5 | 0 · 5u | 5 |
| `MPP-4658b373e8`* | draft-solana-session-00.md § Authorized Signer | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-ebbc4c1186`* | draft-solana-session-00.md § Authorized Signer | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-9b23ef67ae`* | draft-solana-session-00.md § Channel Closure | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-abf416b62c`* | draft-solana-session-00.md § Channel Program Trust | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-89a6d0c5d7`* | draft-solana-session-00.md § Channel State | 5 | — | 5 | 0 · 5u | — | — | 5 | — | 5 | 0 · 5u | 5 |
| `MPP-994af38957`* | draft-solana-session-00.md § Channel State | 9 | — | 9 | 0 · 9u | — | — | 9 | — | 9 | 0 · 9u | 9 |
| `MPP-670a939f90`* | draft-solana-session-00.md § Concurrency and Idempotency | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-ae84beeba3`* | draft-solana-session-00.md § Concurrency and Idempotency | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-b18b8c42af`* | draft-solana-session-00.md § Concurrency and Idempotency | 4 | — | 4 | 0 · 4u | — | — | 4 | — | 4 | 0 · 4u | 4 |
| `MPP-11052eb7e8`* | draft-solana-session-00.md § Debit Processing | 6 | — | 6 | 0 · 6u | — | — | 6 | — | 6 | 0 · 6u | 6 |
| `MPP-36089e48c3`* | draft-solana-session-00.md § Debit Processing | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-ea7a6777e6`* | draft-solana-session-00.md § Error Responses | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-382e76fa94`* | draft-solana-session-00.md § Grace Period Security | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-a3aff47c7c`* | draft-solana-session-00.md § Grace Period Security | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-05f0c337af`* | draft-solana-session-00.md § Method Details | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-374b81ceaa`* | draft-solana-session-00.md § Method Details | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-391cb5b326`* | draft-solana-session-00.md § Method Details | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-43d1f3332b`* | draft-solana-session-00.md § Method Details | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-5eae297bd5`* | draft-solana-session-00.md § Method Details | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-69c0a4f95f`* | draft-solana-session-00.md § Method Details | 6 | — | 6 | 0 · 6u | — | — | 6 | — | 6 | 0 · 6u | 6 |
| `MPP-a3d2da92ea`* | draft-solana-session-00.md § Method Details | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-bb80675c8e`* | draft-solana-session-00.md § Method Details | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-d235eadc2e`* | draft-solana-session-00.md § Method Details | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-d5da84fe70`* | draft-solana-session-00.md § Method Details | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-ecdf5de619`* | draft-solana-session-00.md § Method Details | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-bf87a688ef`* | draft-solana-session-00.md § Mint Allow-List | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-060fb1362b`* | draft-solana-session-00.md § Open | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-b5cf9fcdaa`* | draft-solana-session-00.md § Open | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-d0a49deec1`* | draft-solana-session-00.md § Open | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-eebad15185`* | draft-solana-session-00.md § Open | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-a4620e1d52`* | draft-solana-session-00.md § Open Transaction Binding | 8 | — | 8 | 0 · 8u | — | — | 8 | — | 8 | 0 · 8u | 8 |
| `MPP-664cb0aec6`* | draft-solana-session-00.md § Reincarnation Replay | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-1c0ce290f2`* | draft-solana-session-00.md § Server-Initiated Idle Close | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-c20fb92f4d`* | draft-solana-session-00.md § Server-Initiated Idle Close | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-e436a4d7d5`* | draft-solana-session-00.md § Server-Initiated Idle Close | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-421303e0b1`* | draft-solana-session-00.md § Session Bearer Proof | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-85917fe086`* | draft-solana-session-00.md § Session Bearer Proof | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-9edde7b556`* | draft-solana-session-00.md § Session Bearer Proof | 4 | — | 4 | 0 · 2u | — | — | 4 | — | 4 | 0 · 2u | 4 |
| `MPP-b23323ead0`* | draft-solana-session-00.md § Session Bearer Proof | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-d7767fee2b`* | draft-solana-session-00.md § Session Bearer Proof | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-f8ce7faac8`* | draft-solana-session-00.md § Session Bearer Proof | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-e1aa4afd02`* | draft-solana-session-00.md § Session Bearer Proofs | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-3719d666e8`* | draft-solana-session-00.md § Shared Fields | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-d142f89f1c`* | draft-solana-session-00.md § Shared Fields | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-54d28c98f1`* | draft-solana-session-00.md § Signed Voucher | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-56d8994e89`* | draft-solana-session-00.md § Signed Voucher | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-cb6b8e2000`* | draft-solana-session-00.md § TopUp | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-895f62e266`* | draft-solana-session-00.md § Voucher Data | 4 | — | 4 | 0 · 4u | — | — | 4 | — | 4 | 0 · 4u | 4 |
| `MPP-d26228ea73`* | draft-solana-session-00.md § Voucher Data | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-7ba6f01984`* | draft-solana-session-00.md § Voucher Signing | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-13061769bf`* | draft-solana-session-00.md § Voucher Verification | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-4acddd43ce`* | draft-solana-session-00.md § Voucher Verification | 3 | — | 3 | 3 | — | — | 3 | — | 3 | 3 | 3 |
| `MPP-8ebbf6e151`* | draft-solana-session-00.md § Voucher Verification | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-ec9e85084d`* | draft-solana-session-00.md § Voucher Verification | 16 | — | 16 | 0 · 16u | — | — | 16 | — | 16 | 0 · 16u | 16 |
| `MPP-ff8313704f`* | draft-solana-session-00.md § Voucher Verification | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-1289809c4e`* | draft-solana-session-00.md § open | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-16faa7304f`* | draft-solana-session-00.md § open | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-25dd4709fe`* | draft-solana-session-00.md § open | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPP-48e464d2fb`* | draft-solana-session-00.md § open | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-733a58af31`* | draft-solana-session-00.md § open | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-e4dc36f3bd`* | draft-solana-session-00.md § open | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-632d3435dd`* | draft-solana-session-00.md § topUp | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPP-8ea927661c`* | draft-solana-session-00.md § topUp | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPP-b87a0cd7d3`* | draft-solana-subscription-00.md § Account Ownership and Program-ID Validation | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-9255227955`* | draft-solana-subscription-00.md § Activation | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `MPP-e0965cb0fe`* | draft-solana-subscription-00.md § Activation | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-4a9406cfcb`* | draft-solana-subscription-00.md § Amount and Period Verification | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `MPP-62866c1462`* | draft-solana-subscription-00.md § Amount and Period Verification | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `MPP-449b853cb2`* | draft-solana-subscription-00.md § Authorization Scope Verification | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-89be025a89`* | draft-solana-subscription-00.md § Authorization Scope Verification | 14 | — | 14 | — | — | — | 14 | — | 14 | — | 14 |
| `MPP-1ec64dcbc6`* | draft-solana-subscription-00.md § Bearer Proof Theft | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `MPP-9dab72f223`* | draft-solana-subscription-00.md § Cancellation | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-5d14dd20cb`* | draft-solana-subscription-00.md § Currency Formats | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-12c23b8418`* | draft-solana-subscription-00.md § Definition | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-83bfc235ab`* | draft-solana-subscription-00.md § Destination Scoping | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-1d44630921`* | draft-solana-subscription-00.md § Method Details | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-327d9b66ba`* | draft-solana-subscription-00.md § Method Details | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-463ea35304`* | draft-solana-subscription-00.md § Method Details | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-4a98642d3c`* | draft-solana-subscription-00.md § Method Details | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-60413f3bf6`* | draft-solana-subscription-00.md § Method Details | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-634239a4f5`* | draft-solana-subscription-00.md § Method Details | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-7ebd75eefc`* | draft-solana-subscription-00.md § Method Details | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-f90bd07116`* | draft-solana-subscription-00.md § Method Details | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-fc9334823a`* | draft-solana-subscription-00.md § Method Details | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `MPP-58828c88cd`* | draft-solana-subscription-00.md § Optional Fields | 10 | — | 10 | — | — | — | 10 | — | 10 | — | 10 |
| `MPP-6739698bb1`* | draft-solana-subscription-00.md § Optional Fields | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-95dab3a64d`* | draft-solana-subscription-00.md § Optional Fields | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `MPP-aadffadc90`* | draft-solana-subscription-00.md § Optional Fields | 8 | — | 8 | — | — | — | 8 | — | 8 | — | 8 |
| `MPP-d063521350`* | draft-solana-subscription-00.md § Optional Fields | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-45b8ba4317`* | draft-solana-subscription-00.md § Payload | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `MPP-52f835b76c`* | draft-solana-subscription-00.md § Payload | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `MPP-98987d4454`* | draft-solana-subscription-00.md § Payload | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `MPP-42cf63c8b8`* | draft-solana-subscription-00.md § Request Schema | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-cdbcb3a843`* | draft-solana-subscription-00.md § Required Fields | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `MPP-0a7c7d7791`* | draft-solana-subscription-00.md § Server Accounting and Idempotency | 14 | — | 14 | — | — | — | 14 | — | 14 | — | 14 |
| `MPP-2bbba2b551`* | draft-solana-subscription-00.md § Shared Fields | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-0e0da9c6a6`* | draft-solana-subscription-00.md § Source Verification | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-afd07e174b`* | draft-solana-subscription-00.md § Source Verification | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `MPP-11cddfe4f2`* | draft-solana-subscription-00.md § Subscription Bearer Proof | 8 | — | 8 | — | — | — | 8 | — | 8 | — | 8 |
| `MPP-8a193ab322`* | draft-solana-subscription-00.md § Subscription Bearer Proof | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `MPP-9edde7b556`* | draft-solana-subscription-00.md § Subscription Bearer Proof | 4 | — | 4 | 0 · 2u | — | — | 4 | — | 4 | 0 · 2u | 4 |
| `MPP-dcaa3d63c8`* | draft-solana-subscription-00.md § Subscription Bearer Proof | 6 | — | 6 | — | — | — | 6 | — | 6 | — | 6 |
| `MPP-ef1bb057fc`* | draft-solana-subscription-00.md § Subscription Bearer Proof | 10 | — | 10 | — | — | — | 10 | — | 10 | — | 10 |
| `MPPTX-507629a4fa`* | draft-solana-charge-00.md § Fee Payer Configuration | 3 | — | 3 | — | 0 · 2u · 1k | 0 · 2u · 1k | 3 | 1 · 2u | 3 | 0 · 1u · 2k | 3 |
| `MPPTX-102b6dc2a5`* | draft-solana-charge-00.md § Method Details | 19 | — | 19 | 0 · 7u | 2 · 10k | 2 · 10k | 19 | 2 · 10k | 19 | 0 · 14u · 5k | 19 |
| `MPPTX-6e9ac6c31d`* | draft-solana-charge-00.md § Native SOL Verification | 1 | — | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `MPPTX-96ba338b1e`* | draft-solana-charge-00.md § SPL Token Verification | 3 | — | 3 | — | 0 · 3k | 0 · 3k | 3 | 0 · 3k | 3 | 0 · 3u | 3 |
| `MPPTX-1a2e7c737e`* | draft-solana-charge-00.md § Transaction Payload Security | 2 | — | 2 | — | 0 · 2k | 0 · 2k | 2 | 0 · 2k | 2 | 0 · 2u | 2 |
| `MPPTX-c483036092`* | draft-solana-charge-00.md § Transaction Payload Security | 2 | — | 2 | — | 0 · 2k | 0 · 2k | 2 | 0 · 2k | 2 | 0 · 2u | 2 |
| `MPPTX-4f1a73dd49`* | draft-solana-charge-00.md § Transaction Payload — Pull Mode | 3 | — | 3 | — | 0 · 3k | 0 · 3k | 3 | 0 · 3k | 3 | 0 · 3u | 3 |
| `MPPTX-d5e5d796c6`* | draft-solana-charge-00.md § Transaction Payload — Pull Mode | 4 | — | 4 | — | 0 · 1u · 3k | 0 · 1u · 3k | 4 | 0 · 1u · 3k | 4 | 0 · 3u · 1k | 4 |
| `MPPTX-f8468a31de`* | draft-solana-charge-00.md § Transaction Payload — Pull Mode | 2 | — | 2 | — | 0 · 2k | 0 · 2k | 2 | 0 · 2k | 2 | 0 · 2u | 2 |
| `MPPTX-27a6fd4f3f`* | draft-solana-charge-00.md § Transaction Versions | 6 | — | 6 | 0 · 1u | 0 · 5k | 1 · 4k | 6 | 0 · 5k | 6 | 0 · 6u | 6 |
| `MPPTX-2855caa59a`* | draft-solana-charge-00.md § Transaction Versions | 1 | — | 1 | — | 0 · 1k | 1 | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `MPPTX-3f51d8e008`* | draft-solana-charge-00.md § Transaction Versions | 3 | — | 3 | — | 0 · 1u · 2k | 0 · 1u · 2k | 3 | 0 · 1u · 2k | 3 | 0 · 2u · 1k | 3 |
| `MPPTX-46848f6fce`* | draft-solana-charge-00.md § Transaction Versions | 2 | — | 2 | 0 · 1u | 0 · 1k | 0 · 1k | 2 | 0 · 1k | 2 | 0 · 2u | 2 |
| `MPPTX-5b29a4494f`* | draft-solana-charge-00.md § Transaction Versions | 5 | — | 5 | 0 · 2u | 0 · 3k | 0 · 3k | 5 | 0 · 3k | 5 | 0 · 4u · 1k | 5 |
| `MPPTX-8a036b6610`* | draft-solana-charge-00.md § Transaction Versions | 5 | — | 5 | 0 · 4u | 0 · 1k | 0 · 1k | 5 | 0 · 1k | 5 | 0 · 5u | 5 |
| `MPPTX-8a988b0f7a`* | draft-solana-charge-00.md § Transaction Versions | 6 | — | 6 | 0 · 1u | 0 · 5k | 0 · 5k | 6 | 0 · 5k | 6 | 0 · 6u | 6 |
| `MPPTX-d180d03a99`* | draft-solana-charge-00.md § Transaction Versions | 19 | — | 19 | 0 · 8u | 0 · 11u | 0 · 11u | 19 | 0 · 11u | 19 | 3 · 8u · 8k | 19 |
| `MPPTX-d53a9f42dd`* | draft-solana-charge-00.md § Transaction Versions | 6 | — | 6 | 0 · 4u | 0 · 2k | 0 · 2k | 6 | 2 | 6 | 0 · 6u | 6 |
| `MPPTX-5410e1de47`* | draft-solana-session-00.md § Action: "open" | 7 | — | 7 | 0 · 7u | — | — | 7 | — | 7 | 0 · 7u | 7 |
| `MPPTX-4563533e08`* | draft-solana-session-00.md § Action: "topUp" | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPPV2-1cb0b76d43`* | draft-solana-session-00.md § V2 Lifecycle Hooks | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPPV2-71270a9762`* | draft-solana-session-00.md § V2 Lifecycle Hooks | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPPV2-77f41c09b9`* | draft-solana-session-00.md § V2 Lifecycle Hooks | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPPV2-7c7e5b0e73`* | draft-solana-session-00.md § V2 Lifecycle Hooks | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPPV2-cdcaf6309f`* | draft-solana-session-00.md § V2 Lifecycle Hooks | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPPV2-2f5424f79b`* | draft-solana-session-00.md § Versioned Channel Profiles | 2 | — | 2 | 0 · 2u | — | — | 2 | — | 2 | 0 · 2u | 2 |
| `MPPV2-5f4438c84d`* | draft-solana-session-00.md § Versioned Channel Profiles | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `MPPV2-6e96639589`* | draft-solana-session-00.md § Versioned Channel Profiles | 5 | — | 5 | 0 · 5u | — | — | 5 | — | 5 | 0 · 5u | 5 |
| `MPPV2-7eb724a2ed`* | draft-solana-session-00.md § Versioned Channel Profiles | 4 | — | 4 | 0 · 4u | — | — | 4 | — | 4 | 0 · 4u | 4 |
| `MPPV2-beb9ad1cbe`* | draft-solana-session-00.md § Versioned Channel Profiles | 3 | — | 3 | 0 · 3u | — | — | 3 | — | 3 | 0 · 3u | 3 |
| `MPPV2-f05cec9a26`* | draft-solana-session-00.md § Versioned Channel Profiles | 1 | — | 1 | 0 · 1u | — | — | 1 | — | 1 | 0 · 1u | 1 |
| `X402-063b58b983`* | scheme_batch_settlement_svm.md § 3. Payment-Channel Method | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 5 |
| `X402-556df29ac2`* | scheme_batch_settlement_svm.md § 3. Payment-Channel Method | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-c0dd3bd5b3`* | scheme_batch_settlement_svm.md § 3. Payment-Channel Method | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-1230bb35a3`* | scheme_batch_settlement_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-180abaa115`* | scheme_batch_settlement_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-7556a4ec7c`* | scheme_batch_settlement_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 5 |
| `X402-bde1322bb3`* | scheme_batch_settlement_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-df15443ca9`* | scheme_batch_settlement_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-f265c321e3`* | scheme_batch_settlement_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `X402-22712c36e1`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-23747f44c3`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-2f8ea170e2`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-87c5fe8803`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 5 |
| `X402-a2dd2eb911`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-ae5ee4f564`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-d171becfd9`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-d71a021041`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-f0a4201d93`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-fb76d46cb8`* | scheme_batch_settlement_svm.md § 4.2 Shared Wire Objects and Program Mapping | 7 | — | 7 | — | — | — | 7 | — | 7 | — | 7 |
| `X402-24cd5fed02`* | scheme_batch_settlement_svm.md § 4.3 Client PaymentPayload Variants | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-492eabbfab`* | scheme_batch_settlement_svm.md § 4.3 Client PaymentPayload Variants | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-62a1b36ba4`* | scheme_batch_settlement_svm.md § 4.3 Client PaymentPayload Variants | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-cee6662254`* | scheme_batch_settlement_svm.md § 4.3 Client PaymentPayload Variants | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-e98b9b9bec`* | scheme_batch_settlement_svm.md § 4.3 Client PaymentPayload Variants | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-fa34804f1b`* | scheme_batch_settlement_svm.md § 4.3 Client PaymentPayload Variants | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 5 |
| `X402-5ebca343d1`* | scheme_batch_settlement_svm.md § 4.4 SettlementResponse (in PAYMENT-RESPONSE) | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-7b74ad9aac`* | scheme_batch_settlement_svm.md § 4.5 Facilitator Interface | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 5 |
| `X402-c3d9b43d25`* | scheme_batch_settlement_svm.md § 4.5 Facilitator Interface | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-171a57666e`* | scheme_batch_settlement_svm.md § 4.6 Corrective PaymentRequired | 9 | — | 9 | — | — | — | 9 | — | 9 | — | 9 |
| `X402-638126c26b`* | scheme_batch_settlement_svm.md § 4.6 Corrective PaymentRequired | 14 | — | 14 | — | — | — | 14 | — | 14 | — | 14 |
| `X402-84916fe051`* | scheme_batch_settlement_svm.md § 8. Security Properties | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-f882f2074a`* | scheme_batch_settlement_svm.md § 8. Security Properties | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-0ff4cabcb4`* | scheme_batch_settlement_svm.md § Canonical open | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-176a26e5b6`* | scheme_batch_settlement_svm.md § Canonical open | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-5276aee847`* | scheme_batch_settlement_svm.md § Canonical refund request_close | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-a6092f0a02`* | scheme_batch_settlement_svm.md § Canonical refund request_close | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `X402-c88cc9c766`* | scheme_batch_settlement_svm.md § Canonical refund request_close | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-d450762477`* | scheme_batch_settlement_svm.md § Canonical refund request_close | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-014270dc81`* | scheme_batch_settlement_svm.md § Canonical top_up | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-06bb8f3a9e`* | scheme_batch_settlement_svm.md § Canonical top_up | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `X402-4cedb5114b`* | scheme_batch_settlement_svm.md § Canonical top_up | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-9ca40ae469`* | scheme_batch_settlement_svm.md § Canonical top_up | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-be2f5b7ea4`* | scheme_batch_settlement_svm.md § Canonical top_up | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-04b1c68ba2`* | scheme_batch_settlement_svm.md § GET /supported | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-8f57677e36`* | scheme_batch_settlement_svm.md § GET /supported | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-129e295f0c`* | scheme_batch_settlement_svm.md § Message and signer rules | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-13c8fefbbf`* | scheme_batch_settlement_svm.md § Message and signer rules | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-55d34e173c`* | scheme_batch_settlement_svm.md § Message and signer rules | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-6ac6583e77`* | scheme_batch_settlement_svm.md § Message and signer rules | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-f729304bf1`* | scheme_batch_settlement_svm.md § Message and signer rules | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-3679bfc55e`* | scheme_batch_settlement_svm.md § POST /settle | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-45c411d301`* | scheme_batch_settlement_svm.md § POST /settle | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-76654742e7`* | scheme_batch_settlement_svm.md § POST /settle | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 5 |
| `X402-a8645e7833`* | scheme_batch_settlement_svm.md § POST /settle | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-c2ca42b7a4`* | scheme_batch_settlement_svm.md § POST /settle | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-d167f9a958`* | scheme_batch_settlement_svm.md § POST /settle | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-dcd8fcf77b`* | scheme_batch_settlement_svm.md § POST /settle | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-f5205e3932`* | scheme_batch_settlement_svm.md § POST /settle | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-2ae0fdc5c6`* | scheme_batch_settlement_svm.md § POST /verify | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-3485cafa46`* | scheme_batch_settlement_svm.md § POST /verify | 8 | — | 8 | — | — | — | 8 | — | 8 | — | 8 |
| `X402-fbdea947ae`* | scheme_batch_settlement_svm.md § POST /verify | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-4ea8d1b0d9`* | scheme_batch_settlement_svm.md § Phase 1 - Open or Top Up | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-d16b3abbab`* | scheme_batch_settlement_svm.md § Phase 1 - Open or Top Up | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-f0d0755fc9`* | scheme_batch_settlement_svm.md § Phase 1 - Open or Top Up | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-2073737c58`* | scheme_batch_settlement_svm.md § Phase 3 - Voucher Acceptance (before serving) | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-46d0a12f84`* | scheme_batch_settlement_svm.md § Phase 3 - Voucher Acceptance (before serving) | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-5b328b9a73`* | scheme_batch_settlement_svm.md § Phase 3 - Voucher Acceptance (before serving) | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 3 · 2k |
| `X402-91ecad3faa`* | scheme_batch_settlement_svm.md § Phase 3 - Voucher Acceptance (before serving) | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-a6efa8062a`* | scheme_batch_settlement_svm.md § Phase 3 - Voucher Acceptance (before serving) | 25 | — | 25 | — | — | — | 25 | — | 25 | — | 23 · 2k |
| `X402-15a1a9834e`* | scheme_batch_settlement_svm.md § Top-level instruction layout | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-3ed2ac9962`* | scheme_batch_settlement_svm.md § Top-level instruction layout | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-536163eb05`* | scheme_batch_settlement_svm.md § Top-level instruction layout | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-897add7b39`* | scheme_batch_settlement_svm.md § Top-level instruction layout | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-a93234f1d7`* | scheme_batch_settlement_svm.md § Top-level instruction layout | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 5 |
| `X402-ae18578132`* | scheme_batch_settlement_svm.md § Top-level instruction layout | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-ebd20058fd`* | scheme_batch_settlement_svm.md § Top-level instruction layout | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-8fcdf05fbf`* | scheme_exact.md § Client-submitted (payment proof) | 2 | 2 | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `X402-f870a56d25`* | scheme_exact.md § Client-submitted (payment proof) | 20 | 20 | 20 | — | 9 · 11u | 9 · 11u | 20 | 9 · 11u | 20 | 11 · 9u | 20 |
| `X402-fc2225a882`* | scheme_exact.md § Critical Validation Requirements | 1 | 1 | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `X402-f45fed3f51`* | scheme_exact.md § SVM | 3 | 3 | 3 | — | 2 · 1u | 2 · 1u | 3 | 2 · 1u | 3 | 1 · 2u | 3 |
| `X402-2f0d5ef017`* | scheme_exact_svm.md § 1.4 Exactly One Matching Transfer (MUST) | 1 | 1 | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `X402-516a2d7b57`* | scheme_exact_svm.md § 1.4 Exactly One Matching Transfer (MUST) | 3 | 3 | 3 | — | 3 | 3 | 3 | 3 | 3 | 0 · 3u | 3 |
| `X402-bac6bc288a`* | scheme_exact_svm.md § 1.4 Exactly One Matching Transfer (MUST) | 3 | 3 | 3 | — | 3 | 3 | 3 | 3 | 3 | 0 · 3u | 3 |
| `X402-ee90546220`* | scheme_exact_svm.md § 1.4 Exactly One Matching Transfer (MUST) | 4 | 4 | 4 | — | 4 | 4 | 4 | 4 | 4 | 0 · 4u | 4 |
| `X402-93650bf2e3`* | scheme_exact_svm.md § 2.1 Minimal Safety Baseline (Normative MUSTs) | 3 | 3 | 3 | — | 2 · 1k | 2 · 1k | 3 | 3 | 3 | 0 · 3u | 3 |
| `X402-0ad718daab`* | scheme_exact_svm.md § 2.1.1 Fee Payer Isolation (MUST) | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 1 | 1 | 0 · 1u | 1 |
| `X402-6708749c55`* | scheme_exact_svm.md § 2.1.1 Fee Payer Isolation (MUST) | 2 | 2 | 2 | — | 1 · 1k | 1 · 1k | 2 | 2 | 2 | 0 · 2u | 2 |
| `X402-ed41478ffe`* | scheme_exact_svm.md § 2.1.1 Fee Payer Isolation (MUST) | 1 | 1 | 1 | — | 1 | 1 | 1 | 1 | 1 | 0 · 1u | 1 |
| `X402-985ecc1ea3`* | scheme_exact_svm.md § 2.1.3 Fee Payer Fund Safety (MUST) | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 1 | 1 | 0 · 1u | 1 |
| `X402-27bff260c3`* | scheme_exact_svm.md § 2.1.4 Signer Set Integrity (MUST) | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402-9b240d95a0`* | scheme_exact_svm.md § 2.1.4 Signer Set Integrity (MUST) | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402-6b3e9350c8`* | scheme_exact_svm.md § 3.1 Path 1 — Static Layout Verification (standard wallets) | 7 | 5 | 7 | — | 0 · 5u | 0 · 5u | 7 | 0 · 5u | 7 | 5 | 7 |
| `X402-93ee27d634`* | scheme_exact_svm.md § 3.1 Path 1 — Static Layout Verification (standard wallets) | 2 | 2 | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `X402-cc51c6de7a`* | scheme_exact_svm.md § 3.1 Path 1 — Static Layout Verification (standard wallets) | 3 | 3 | 3 | — | 3 | 3 | 3 | 3 | 3 | 0 · 3u | 3 |
| `X402-db5acde833`* | scheme_exact_svm.md § 3.1 Path 1 — Static Layout Verification (standard wallets) | 4 | 4 | 4 | — | 0 · 4k | 0 · 4k | 4 | 0 · 4k | 4 | 0 · 4u | 4 |
| `X402-dfbe676edc`* | scheme_exact_svm.md § 3.1 Path 1 — Static Layout Verification (standard wallets) | 4 | 4 | 4 | — | 4 | 4 | 4 | 4 | 4 | 0 · 4u | 4 |
| `X402-d844c67736`* | scheme_exact_svm.md § 3.4 Post-Settlement Verification (TOCTOU defense) | 2 | 2 | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `X402-1659a03107`* | scheme_exact_svm.md § 5.3 Payment Outcome with Splits (MUST) | 7 | 7 | 7 | — | 0 · 7k | 0 · 7k | 7 | 0 · 7k | 7 | 0 · 7u | 7 |
| `X402-523a1b5598`* | scheme_exact_svm.md § 5.3 Payment Outcome with Splits (MUST) | 2 | 2 | 2 | — | 2 | 2 | 2 | 2 | 2 | 0 · 2u | 2 |
| `X402-28c1715806`* | scheme_exact_svm.md § 5.4 Recipient ATA Creation (MUST) | 4 | 4 | 4 | — | 0 · 2u · 2k | 0 · 2u · 2k | 4 | 0 · 2u · 2k | 4 | 0 · 2u · 2k | 4 |
| `X402-8ba0e9fda1`* | scheme_exact_svm.md § 5.4 Recipient ATA Creation (MUST) | 2 | 2 | 2 | — | 0 · 2u | 0 · 2u | 2 | 0 · 2u | 2 | 1 · 1k | 2 |
| `X402-c7f07601a2`* | scheme_exact_svm.md § 5.4 Recipient ATA Creation (MUST) | 5 | 5 | 5 | — | 0 · 5k | 0 · 5k | 5 | 0 · 5k | 5 | 0 · 5u | 5 |
| `X402-3f3b38ec0d`* | scheme_exact_svm.md § 5.5 Capability Advertisement and Sponsor Acceptance with Splits (MUST) | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402-b6b3f74f46`* | scheme_exact_svm.md § 5.5 Capability Advertisement and Sponsor Acceptance with Splits (MUST) | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402-35dd33c9c6`* | scheme_exact_svm.md § 5.6 Client Validation and Recipient Policy | 25 | 25 | 25 | — | 0 · 25u | 0 · 25u | 25 | 0 · 25u | 25 | 0 · 25k | 25 |
| `X402-d5f1ded529`* | scheme_exact_svm.md § PaymentRequirements for exact | 4 | 1 | 4 | — | 0 · 1u | 0 · 1u | 4 | 0 · 1u | 4 | 1 | 4 |
| `X402-d851126afb`* | scheme_upto.md § 2. Time-Bound Authorization | 10 | — | 10 | — | — | — | 10 | — | 10 | — | 10 |
| `X402-4504985ded`* | scheme_upto.md § 3. Recipient Binding | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-6a72109261`* | scheme_upto_svm.md § 2. Mapping the five core requirements to SVM | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-77ee69c328`* | scheme_upto_svm.md § 2. Mapping the five core requirements to SVM | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-865b05c15d`* | scheme_upto_svm.md § 2. Mapping the five core requirements to SVM | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-edc9de017f`* | scheme_upto_svm.md § 3. Payment-channel Method | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-2cb22aa0de`* | scheme_upto_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-8969786085`* | scheme_upto_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 6 | — | 6 | — | — | — | 6 | — | 6 | — | 6 |
| `X402-d90b7dc5de`* | scheme_upto_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-ffe188aee8`* | scheme_upto_svm.md § 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-1c7e99f632`* | scheme_upto_svm.md § 4.2 UptoPayload (in PAYMENT-SIGNATURE.payload) | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-521ba9b673`* | scheme_upto_svm.md § 4.2 UptoPayload (in PAYMENT-SIGNATURE.payload) | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 5 |
| `X402-99f2a389e8`* | scheme_upto_svm.md § 4.2 UptoPayload (in PAYMENT-SIGNATURE.payload) | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-cf373442ff`* | scheme_upto_svm.md § 4.2 UptoPayload (in PAYMENT-SIGNATURE.payload) | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-d75fb10a6f`* | scheme_upto_svm.md § 4.2 UptoPayload (in PAYMENT-SIGNATURE.payload) | 17 | — | 17 | — | — | — | 17 | — | 17 | — | 17 |
| `X402-eace5aece9`* | scheme_upto_svm.md § 4.2 UptoPayload (in PAYMENT-SIGNATURE.payload) | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `X402-3b5914a7c5`* | scheme_upto_svm.md § 8. Security Properties | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `X402-076bb2bdc3`* | scheme_upto_svm.md § Canonical open instruction | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-14b8b2b598`* | scheme_upto_svm.md § Canonical open instruction | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-4c364688fc`* | scheme_upto_svm.md § Canonical open instruction | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-aaee5a4f5b`* | scheme_upto_svm.md § Canonical open instruction | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-aec23b2308`* | scheme_upto_svm.md § Canonical open instruction | 11 | — | 11 | — | — | — | 11 | — | 11 | — | 11 |
| `X402-e4509fb732`* | scheme_upto_svm.md § Canonical open instruction | 14 | — | 14 | — | — | — | 14 | — | 14 | — | 14 |
| `X402-e829ad118e`* | scheme_upto_svm.md § Canonical open instruction | 15 | — | 15 | — | — | — | 15 | — | 15 | — | 15 |
| `X402-52c9f1e405`* | scheme_upto_svm.md § Client-supplied openTransaction acceptance policy | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-005b043052`* | scheme_upto_svm.md § Message and signer rules | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `X402-4de59a1f27`* | scheme_upto_svm.md § Message and signer rules | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-9af8f33cd6`* | scheme_upto_svm.md § Message and signer rules | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-9d68660de5`* | scheme_upto_svm.md § Message and signer rules | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-bcbf7025e5`* | scheme_upto_svm.md § Message and signer rules | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-f747c74e76`* | scheme_upto_svm.md § Phase 2 - Authorization | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-11bbb0287f`* | scheme_upto_svm.md § Top-level instruction layout | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402-233dcf8a3e`* | scheme_upto_svm.md § Top-level instruction layout | 5 | — | 5 | — | — | — | 5 | — | 5 | — | 5 |
| `X402-443a167ea1`* | scheme_upto_svm.md § Top-level instruction layout | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `X402-683361bbae`* | scheme_upto_svm.md § Top-level instruction layout | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-7cd3ca69a6`* | scheme_upto_svm.md § Top-level instruction layout | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402-b2b604a864`* | scheme_upto_svm.md § Top-level instruction layout | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |
| `X402-b4167aad45`* | scheme_upto_svm.md § Top-level instruction layout | 6 | — | 6 | — | — | — | 6 | — | 6 | — | 6 |
| `X402-c8544c0fdd`* | scheme_upto_svm.md § Top-level instruction layout | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-ce3692afe0`* | scheme_upto_svm.md § Top-level instruction layout | 17 | — | 17 | — | — | — | 17 | — | 17 | — | 17 |
| `X402-d0ce5e5325`* | scheme_upto_svm.md § Top-level instruction layout | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402-d46a6b2b3b`* | scheme_upto_svm.md § Top-level instruction layout | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402TX-4750df8921`* | scheme_batch_settlement_svm.md § 4.3 Client PaymentPayload Variants | 1 | — | 1 | — | — | — | 1 | — | 1 | — | 1 |
| `X402TX-f39a33ff74`* | scheme_batch_settlement_svm.md § Transaction versions | 4 | 2 | 4 | — | 0 · 2k | 0 · 2u | 4 | 0 · 2k | 4 | 0 · 2k | 4 |
| `X402TX-516a2d7b57`* | scheme_exact_svm.md § 1.4 Exactly One Matching Transfer (MUST) | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402TX-ee90546220`* | scheme_exact_svm.md § 1.4 Exactly One Matching Transfer (MUST) | 3 | 3 | 3 | — | 0 · 3k | 0 · 3k | 3 | 0 · 3k | 3 | 0 · 3u | 3 |
| `X402TX-24efe57db3`* | scheme_exact_svm.md § 1.5 Transaction Versions (MUST) | 4 | 4 | 4 | — | 1 · 3k | 1 · 3k | 4 | 1 · 3k | 4 | 0 · 4u | 4 |
| `X402TX-2909c4b4ec`* | scheme_exact_svm.md § 1.5 Transaction Versions (MUST) | 5 | 3 | 5 | — | 0 · 3u | 0 · 3u | 5 | 0 · 3u | 5 | 0 · 3k | 5 |
| `X402TX-4cd70365fd`* | scheme_exact_svm.md § 1.5 Transaction Versions (MUST) | 1 | 1 | 1 | — | 1 | 1 | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402TX-61c735c7a9`* | scheme_exact_svm.md § 1.5 Transaction Versions (MUST) | 11 | 7 | 11 | — | 0 · 7u | 0 · 7u | 11 | 0 · 7u | 11 | 3 · 4k | 11 |
| `X402TX-74fb884aa9`* | scheme_exact_svm.md § 1.5 Transaction Versions (MUST) | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402TX-77742f428c`* | scheme_exact_svm.md § 1.5 Transaction Versions (MUST) | 2 | 1 | 2 | — | 0 · 1u | 0 · 1u | 2 | 0 · 1u | 2 | 0 · 1k | 2 |
| `X402TX-927d17b62e`* | scheme_exact_svm.md § 1.5 Transaction Versions (MUST) | 2 | 2 | 2 | — | 0 · 2u | 0 · 2u | 2 | 0 · 2u | 2 | 0 · 2k | 2 |
| `X402TX-dc7b0f3305`* | scheme_exact_svm.md § 1.5 Transaction Versions (MUST) | 8 | 3 | 8 | — | 1 · 2k | 1 · 2k | 8 | 0 · 3k | 8 | 0 · 3u | 8 |
| `X402TX-f9bcc1a14a`* | scheme_exact_svm.md § 1.5 Transaction Versions (MUST) | 11 | 4 | 11 | — | 3 · 1k | 3 · 1k | 11 | 0 · 4k | 11 | 0 · 4u | 11 |
| `X402TX-9b240d95a0`* | scheme_exact_svm.md § 2.1.4 Signer Set Integrity (MUST) | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402TX-915632f040`* | scheme_exact_svm.md § 2.2.1 Compute Budget Controls (SHOULD) | 3 | 1 | 3 | — | 1 | 1 | 3 | 0 · 1k | 3 | 0 · 1u | 3 |
| `X402TX-997feeb51d`* | scheme_exact_svm.md § 2.2.1 Compute Budget Controls (SHOULD) | 9 | 9 | 9 | — | 3 · 6k | 3 · 6k | 9 | 0 · 9k | 9 | 0 · 9u | 9 |
| `X402TX-4c2fd60e66`* | scheme_exact_svm.md § 3.1 Path 1 — Static Layout Verification (standard wallets) | 3 | 3 | 3 | — | 0 · 3k | 0 · 3k | 3 | 0 · 3k | 3 | 0 · 3u | 3 |
| `X402TX-655bb4a79a`* | scheme_exact_svm.md § 3.1 Path 1 — Static Layout Verification (standard wallets) | 2 | 2 | 2 | — | 0 · 2k | 0 · 2k | 2 | 0 · 2k | 2 | 0 · 2u | 2 |
| `X402TX-bc031b7add`* | scheme_exact_svm.md § 3.2 Path 2 — Simulation-Based Smart Wallet Verification | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402TX-dd5384e0fe`* | scheme_exact_svm.md § 3.2 Path 2 — Simulation-Based Smart Wallet Verification | 1 | 1 | 1 | — | 0 · 1k | 0 · 1k | 1 | 0 · 1k | 1 | 0 · 1u | 1 |
| `X402TX-f9c2b66234`* | scheme_exact_svm.md § 3.2 Path 2 — Simulation-Based Smart Wallet Verification | 2 | 2 | 2 | — | 0 · 2k | 0 · 2k | 2 | 0 · 2k | 2 | 0 · 2u | 2 |
| `X402TX-10b3fe2ef3`* | scheme_exact_svm.md § PaymentPayload payload Field | 5 | 5 | 5 | — | 1 · 2u · 2k | 1 · 2u · 2k | 5 | 1 · 2u · 2k | 5 | 1 · 3u · 1k | 5 |
| `X402TX-d444d01b9e`* | scheme_upto_svm.md § 4.2 UptoPayload (in PAYMENT-SIGNATURE.payload) | 3 | — | 3 | — | — | — | 3 | — | 3 | — | 3 |
| `X402TX-4de59a1f27`* | scheme_upto_svm.md § Message and signer rules | 6 | — | 6 | — | — | — | 6 | — | 6 | — | 6 |
| `X402TX-125d312b26`* | scheme_upto_svm.md § Top-level instruction layout | 2 | — | 2 | — | — | — | 2 | — | 2 | — | 2 |
| `X402TX-703c03cfb5`* | scheme_upto_svm.md § Top-level instruction layout | 14 | — | 14 | — | — | — | 14 | — | 14 | — | 14 |
| `X402TX-5267172b18`* | scheme_upto_svm.md § Transaction versions | 4 | — | 4 | — | — | — | 4 | — | 4 | — | 4 |

<details><summary>Unmapped normative sentences by spec file and section (1735)</summary>

| Spec file | Section | Normative | Mapped | Unmapped |
| --- | --- | ---: | ---: | ---: |
| `draft-httpauth-payment-01.md` | Status Codes | 2 | 0 | 2 |
| `draft-httpauth-payment-01.md` | When NOT to Return 402 | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Required Parameters | 9 | 0 | 9 |
| `draft-httpauth-payment-01.md` | Optional Parameters | 15 | 0 | 15 |
| `draft-httpauth-payment-01.md` | Example Challenge Selecting an Alternate Header | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Request Body Digest Binding | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Credentials | 8 | 0 | 8 |
| `draft-httpauth-payment-01.md` | Example Credential with Alternate Header | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Receipt Status Semantics | 3 | 0 | 3 |
| `draft-httpauth-payment-01.md` | Method Identifier Format | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Client Payment Preferences | 2 | 0 | 2 |
| `draft-httpauth-payment-01.md` | Payment Method Specifications | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Core Protocol | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Custom Parameters | 2 | 0 | 2 |
| `draft-httpauth-payment-01.md` | Size Considerations | 2 | 0 | 2 |
| `draft-httpauth-payment-01.md` | Transport Security | 3 | 0 | 3 |
| `draft-httpauth-payment-01.md` | Credential Handling | 2 | 0 | 2 |
| `draft-httpauth-payment-01.md` | Challenge-Binding Secret Management | 2 | 0 | 2 |
| `draft-httpauth-payment-01.md` | Replay Protection | 2 | 0 | 2 |
| `draft-httpauth-payment-01.md` | Idempotency and Side Effects | 2 | 0 | 2 |
| `draft-httpauth-payment-01.md` | Concurrent Request Handling | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Amount Verification | 2 | 0 | 2 |
| `draft-httpauth-payment-01.md` | Privacy | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Credential Storage | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Intermediary Handling of 402 | 1 | 0 | 1 |
| `draft-httpauth-payment-01.md` | Caching | 4 | 0 | 4 |
| `draft-httpauth-payment-01.md` | Multiple Payment Options | 1 | 0 | 1 |
| `draft-payment-intent-charge-00.md` | Atomicity | 2 | 0 | 2 |
| `draft-payment-intent-charge-00.md` | Request Schema | 1 | 0 | 1 |
| `draft-payment-intent-charge-00.md` | Shared Fields | 2 | 0 | 2 |
| `draft-payment-intent-charge-00.md` | Optional Fields | 1 | 0 | 1 |
| `draft-payment-intent-charge-00.md` | Currency Formats | 1 | 0 | 1 |
| `draft-payment-intent-charge-00.md` | Method Extensions | 2 | 0 | 2 |
| `draft-payment-intent-charge-00.md` | Payload | 1 | 0 | 1 |
| `draft-payment-intent-charge-00.md` | Single-Use | 2 | 0 | 2 |
| `draft-payment-intent-charge-00.md` | Server Responsibilities | 1 | 0 | 1 |
| `draft-payment-intent-charge-00.md` | Amount Verification | 1 | 0 | 1 |
| `draft-payment-intent-charge-00.md` | Replay Protection | 3 | 0 | 3 |
| `draft-payment-intent-charge-00.md` | Transport Security | 1 | 0 | 1 |
| `draft-payment-intent-charge-00.md` | Currency Verification | 1 | 0 | 1 |
| `draft-payment-intent-subscription-00.md` | Relationship to Payment Methods | 2 | 0 | 2 |
| `draft-payment-intent-subscription-00.md` | Request Schema | 1 | 0 | 1 |
| `draft-payment-intent-subscription-00.md` | Shared Fields | 2 | 1 | 1 |
| `draft-payment-intent-subscription-00.md` | Required Fields | 7 | 1 | 6 |
| `draft-payment-intent-subscription-00.md` | Optional Fields | 8 | 0 | 8 |
| `draft-payment-intent-subscription-00.md` | Currency Formats | 1 | 0 | 1 |
| `draft-payment-intent-subscription-00.md` | Single-Use | 2 | 0 | 2 |
| `draft-payment-intent-subscription-00.md` | Activation | 1 | 0 | 1 |
| `draft-payment-intent-subscription-00.md` | Renewal | 4 | 0 | 4 |
| `draft-payment-intent-subscription-00.md` | Subscription Identifier | 3 | 0 | 3 |
| `draft-payment-intent-subscription-00.md` | Server Accounting and Idempotency | 3 | 0 | 3 |
| `draft-payment-intent-subscription-00.md` | Cancellation | 2 | 0 | 2 |
| `draft-payment-intent-subscription-00.md` | Error Responses | 2 | 0 | 2 |
| `draft-payment-intent-subscription-00.md` | Recurring Charge Awareness | 1 | 0 | 1 |
| `draft-payment-intent-subscription-00.md` | Amount and Period Verification | 2 | 0 | 2 |
| `draft-payment-intent-subscription-00.md` | Duplicate Charge Prevention | 1 | 0 | 1 |
| `draft-payment-intent-subscription-00.md` | Caching | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Terminology | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Intent Identifier | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Shared Fields | 7 | 2 | 5 |
| `draft-solana-charge-00.md` | Method Details | 30 | 14 | 16 |
| `draft-solana-charge-00.md` | Transaction Payload — Pull Mode | 6 | 1 | 5 |
| `draft-solana-charge-00.md` | Signature Payload — Push Mode | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Bundle Payload — Confidential Transfers | 8 | 0 | 8 |
| `draft-solana-charge-00.md` | Limitations of Push Mode | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Client-Paid Fees | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Server Requirements | 2 | 1 | 1 |
| `draft-solana-charge-00.md` | Client Requirements | 3 | 1 | 2 |
| `draft-solana-charge-00.md` | Split Recipient ATA Creation | 14 | 10 | 4 |
| `draft-solana-charge-00.md` | Confidential Transfers | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Prerequisites | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Amount Verification | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Proof Context State Accounts | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Restrictions | 4 | 0 | 4 |
| `draft-solana-charge-00.md` | Verification Procedure | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Pull Mode Verification | 2 | 1 | 1 |
| `draft-solana-charge-00.md` | Native SOL Verification | 4 | 3 | 1 |
| `draft-solana-charge-00.md` | SPL Token Verification | 4 | 3 | 1 |
| `draft-solana-charge-00.md` | Confidential Transfer Verification | 5 | 0 | 5 |
| `draft-solana-charge-00.md` | Replay Protection | 4 | 0 | 4 |
| `draft-solana-charge-00.md` | SPL Tokens | 4 | 3 | 1 |
| `draft-solana-charge-00.md` | Fee Payer Configuration | 5 | 2 | 3 |
| `draft-solana-charge-00.md` | Confirmation Requirements | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Receipt Generation | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Confidential Charge Receipt | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Error Responses | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Transport Security | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Replay Protection Considerations | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Client-Side Verification | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Fee Payer Risks | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Proof Context Rent Drain (Confidential) | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Partial Bundle Settlement (Confidential) | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Amount Privacy Scope (Confidential) | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Relationship to the Charge Intent | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Intent Identifier | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel Program Interface | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel State | 8 | 2 | 6 |
| `draft-solana-session-00.md` | open | 15 | 6 | 9 |
| `draft-solana-session-00.md` | settle | 1 | 0 | 1 |
| `draft-solana-session-00.md` | settleAndSeal | 1 | 0 | 1 |
| `draft-solana-session-00.md` | distribute | 6 | 0 | 6 |
| `draft-solana-session-00.md` | reclaim | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Channel Closure | 5 | 1 | 4 |
| `draft-solana-session-00.md` | Shared Fields | 3 | 2 | 1 |
| `draft-solana-session-00.md` | Method Details | 21 | 12 | 9 |
| `draft-solana-session-00.md` | Session Bearer Proof | 10 | 6 | 4 |
| `draft-solana-session-00.md` | Action: "open" | 23 | 20 | 3 |
| `draft-solana-session-00.md` | Action: "voucher" | 4 | 3 | 1 |
| `draft-solana-session-00.md` | Voucher Data | 3 | 2 | 1 |
| `draft-solana-session-00.md` | Signed Voucher | 4 | 2 | 2 |
| `draft-solana-session-00.md` | On-Chain Voucher Verification | 5 | 0 | 5 |
| `draft-solana-session-00.md` | Canonical Preimage | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Hash Algorithm | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Authorized Signer | 3 | 2 | 1 |
| `draft-solana-session-00.md` | Per-Channel State | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Mint Allow-List | 2 | 1 | 1 |
| `draft-solana-session-00.md` | Debit Processing | 3 | 2 | 1 |
| `draft-solana-session-00.md` | Partial Settlement | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Crash Safety | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Concurrency and Idempotency | 6 | 3 | 3 |
| `draft-solana-session-00.md` | Open | 5 | 4 | 1 |
| `draft-solana-session-00.md` | Resume | 5 | 0 | 5 |
| `draft-solana-session-00.md` | Close (Cooperative) | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Server-Initiated Idle Close | 9 | 3 | 6 |
| `draft-solana-session-00.md` | Forced Close (Client-Initiated) | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Receipt Format | 8 | 0 | 8 |
| `draft-solana-session-00.md` | Error Responses | 3 | 1 | 2 |
| `draft-solana-session-00.md` | Transport Security | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Session Bearer Proofs | 4 | 1 | 3 |
| `draft-solana-session-00.md` | Voucher Replay Protection | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Grace Period Security | 4 | 2 | 2 |
| `draft-solana-session-00.md` | Delegated Signer Risks | 1 | 0 | 1 |
| `draft-solana-session-00.md` | CPI and Program-ID Validation | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Token-2022 Extension Policy | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Account Ownership Validation | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel Exhaustion | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Clock Skew | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Solana Verification Programs | 1 | 0 | 1 |
| `x402-specification-v2.md` | 5.1.1 JSON Payload | 1 | 0 | 1 |
| `x402-specification-v2.md` | 5.3.2 Field Descriptions | 1 | 0 | 1 |
| `x402-specification-v2.md` | 6.1 Asset Transfer Methods and Payment Flow Models | 5 | 0 | 5 |
| `x402-specification-v2.md` | 7.1 POST /verify | 1 | 0 | 1 |
| `x402-specification-v2.md` | 7.2 POST /settle | 1 | 0 | 1 |
| `x402-specification-v2.md` | 9. Error Handling | 2 | 0 | 2 |
| `scheme_exact.md` | Asset Transfer Method Families | 1 | 0 | 1 |
| `scheme_exact.md` | Facilitator-submitted | 5 | 0 | 5 |
| `scheme_exact.md` | Client-submitted (payment proof) | 12 | 2 | 10 |
| `scheme_exact.md` | SVM | 5 | 1 | 4 |
| `scheme_exact.md` | Multi-Payee Splits (Optional Extension) | 10 | 0 | 10 |
| `scheme_exact_svm.md` | Exact Payment Scheme for Solana Virtual Machine (SVM) (exact) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | PaymentRequirements for exact | 3 | 1 | 2 |
| `scheme_exact_svm.md` | PaymentPayload payload Field | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 1.1 Required Payment Outcome (MUST) | 2 | 0 | 2 |
| `scheme_exact_svm.md` | 1.2 Payment Identification (MUST) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 1.4 Exactly One Matching Transfer (MUST) | 5 | 4 | 1 |
| `scheme_exact_svm.md` | 1.5 Transaction Versions (MUST) | 12 | 0 | 12 |
| `scheme_exact_svm.md` | 2.1.1 Fee Payer Isolation (MUST) | 4 | 3 | 1 |
| `scheme_exact_svm.md` | 2.1.2 Address Lookup Table Visibility (MUST) | 3 | 0 | 3 |
| `scheme_exact_svm.md` | 2.1.5 Exact Payment Verification (MUST) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 2.2.1 Compute Budget Controls (SHOULD) | 2 | 0 | 2 |
| `scheme_exact_svm.md` | 2.3 Policy Flexibility (Explicit) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 3. Reference Verification Implementation (Two-Path) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 3.1 Path 1 — Static Layout Verification (standard wallets) | 10 | 5 | 5 |
| `scheme_exact_svm.md` | 3.1.1 Preflight/Postflight Instruction-Tuple Allowlist (Extension Point) | 5 | 0 | 5 |
| `scheme_exact_svm.md` | 3.2 Path 2 — Simulation-Based Smart Wallet Verification | 6 | 0 | 6 |
| `scheme_exact_svm.md` | 3.3 Path Selection (Path 1 → Path 2) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 3.4 Post-Settlement Verification (TOCTOU defense) | 3 | 1 | 2 |
| `scheme_exact_svm.md` | 5.1 extra.splits Schema | 7 | 0 | 7 |
| `scheme_exact_svm.md` | 5.2 Amount Semantics (MUST) | 4 | 0 | 4 |
| `scheme_exact_svm.md` | 5.3 Payment Outcome with Splits (MUST) | 5 | 2 | 3 |
| `scheme_exact_svm.md` | 5.4 Recipient ATA Creation (MUST) | 7 | 3 | 4 |
| `scheme_exact_svm.md` | 5.5 Capability Advertisement and Sponsor Acceptance with Splits (MUST) | 7 | 2 | 5 |
| `scheme_exact_svm.md` | 5.6 Client Validation and Recipient Policy | 3 | 1 | 2 |
| `scheme_exact_svm.md` | 5.7 Static Layout with Splits (MUST) | 4 | 0 | 4 |
| `scheme_upto.md` | Core Properties (MUST) | 1 | 0 | 1 |
| `scheme_upto.md` | 1. Single-Use Authorization | 2 | 0 | 2 |
| `scheme_upto.md` | 2. Time-Bound Authorization | 2 | 1 | 1 |
| `scheme_upto.md` | 3. Recipient Binding | 2 | 1 | 1 |
| `scheme_upto.md` | 4. Maximum Amount Enforcement | 2 | 0 | 2 |
| `scheme_upto.md` | 5. Phase-Dependent amount Semantics in PaymentRequirements | 4 | 0 | 4 |
| `scheme_upto_svm.md` | 1. Purpose | 1 | 0 | 1 |
| `scheme_upto_svm.md` | 3. Payment-channel Method | 2 | 1 | 1 |
| `scheme_upto_svm.md` | 4. Wire Format | 1 | 0 | 1 |
| `scheme_upto_svm.md` | 4.2 UptoPayload (in PAYMENT-SIGNATURE.payload) | 8 | 6 | 2 |
| `scheme_upto_svm.md` | 4.3 SettlementResponse (in PAYMENT-RESPONSE) | 1 | 0 | 1 |
| `scheme_upto_svm.md` | Phase 1 - Setup | 1 | 0 | 1 |
| `scheme_upto_svm.md` | Phase 2 - Authorization | 3 | 1 | 2 |
| `scheme_upto_svm.md` | Phase 3 - Deposit settle (before resource execution) | 1 | 0 | 1 |
| `scheme_upto_svm.md` | Client-supplied openTransaction acceptance policy | 2 | 1 | 1 |
| `scheme_upto_svm.md` | Transaction versions | 12 | 0 | 12 |
| `scheme_upto_svm.md` | Message and signer rules | 6 | 5 | 1 |
| `scheme_upto_svm.md` | Top-level instruction layout | 16 | 12 | 4 |
| `scheme_upto_svm.md` | Canonical open instruction | 9 | 7 | 2 |
| `scheme_upto_svm.md` | Server-initiated /settle request | 3 | 0 | 3 |
| `scheme_upto_svm.md` | Facilitator settlement procedure | 6 | 0 | 6 |
| `scheme_upto_svm.md` | Facilitator-built transactions | 2 | 0 | 2 |
| `scheme_upto_svm.md` | Duplicate Settlement Mitigation | 5 | 0 | 5 |
| `scheme_upto_svm.md` | 6. Asynchronous Recovery and Channel Discovery | 1 | 0 | 1 |
| `scheme_upto_svm.md` | 6.1 Discovery RPC | 4 | 0 | 4 |
| `scheme_upto_svm.md` | 6.2 Asynchronous recovery flow | 6 | 0 | 6 |
| `scheme_upto_svm.md` | 7. Error Codes | 2 | 0 | 2 |
| `scheme_upto_svm.md` | 8. Security Properties | 5 | 1 | 4 |
| `scheme_batch_settlement.md` | Commitment identifier | 1 | 0 | 1 |
| `scheme_batch_settlement.md` | Network requirements | 1 | 0 | 1 |
| `scheme_batch_settlement_svm.md` | 1. Purpose | 1 | 0 | 1 |
| `scheme_batch_settlement_svm.md` | 2. Mapping the Core Requirements to SVM | 1 | 0 | 1 |
| `scheme_batch_settlement_svm.md` | 3. Payment-Channel Method | 23 | 4 | 19 |
| `scheme_batch_settlement_svm.md` | 4. Wire Format | 1 | 0 | 1 |
| `scheme_batch_settlement_svm.md` | 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 13 | 6 | 7 |
| `scheme_batch_settlement_svm.md` | 4.2 Shared Wire Objects and Program Mapping | 22 | 10 | 12 |
| `scheme_batch_settlement_svm.md` | 4.3 Client PaymentPayload Variants | 12 | 6 | 6 |
| `scheme_batch_settlement_svm.md` | 4.4 SettlementResponse (in PAYMENT-RESPONSE) | 2 | 1 | 1 |
| `scheme_batch_settlement_svm.md` | POST /verify | 5 | 3 | 2 |
| `scheme_batch_settlement_svm.md` | POST /settle | 33 | 8 | 25 |
| `scheme_batch_settlement_svm.md` | GET /supported | 3 | 2 | 1 |
| `scheme_batch_settlement_svm.md` | 4.6 Corrective PaymentRequired | 3 | 2 | 1 |
| `scheme_batch_settlement_svm.md` | Phase 1 - Open or Top Up | 5 | 3 | 2 |
| `scheme_batch_settlement_svm.md` | Transaction versions | 12 | 0 | 12 |
| `scheme_batch_settlement_svm.md` | Message and signer rules | 9 | 7 | 2 |
| `scheme_batch_settlement_svm.md` | Top-level instruction layout | 15 | 10 | 5 |
| `scheme_batch_settlement_svm.md` | Canonical open | 3 | 2 | 1 |
| `scheme_batch_settlement_svm.md` | Canonical top_up | 11 | 5 | 6 |
| `scheme_batch_settlement_svm.md` | Canonical refund request_close | 8 | 4 | 4 |
| `scheme_batch_settlement_svm.md` | Phase 2 - Steady-State Request | 3 | 0 | 3 |
| `scheme_batch_settlement_svm.md` | Phase 3 - Voucher Acceptance (before serving) | 14 | 5 | 9 |
| `scheme_batch_settlement_svm.md` | Facilitator-built transactions and batching capacity | 6 | 0 | 6 |
| `scheme_batch_settlement_svm.md` | Phase 5 - Duplicate and Concurrent Operation Handling | 8 | 0 | 8 |
| `scheme_batch_settlement_svm.md` | 6. Asynchronous Recovery and Channel Discovery | 1 | 0 | 1 |
| `scheme_batch_settlement_svm.md` | 6.1 getProgramAccounts Discovery | 5 | 0 | 5 |
| `scheme_batch_settlement_svm.md` | 6.2 Recovery Flow | 2 | 0 | 2 |
| `scheme_batch_settlement_svm.md` | 6.3 Reference Storage Boundaries | 8 | 0 | 8 |
| `scheme_batch_settlement_svm.md` | 8. Security Properties | 6 | 2 | 4 |
| `draft-solana-subscription-00.md` | Relationship to the Subscription Intent | 2 | 0 | 2 |
| `draft-solana-subscription-00.md` | Required Fields | 2 | 1 | 1 |
| `draft-solana-subscription-00.md` | Method Details | 14 | 9 | 5 |
| `draft-solana-subscription-00.md` | Implementor Guidance | 1 | 0 | 1 |
| `draft-solana-subscription-00.md` | Payload | 5 | 3 | 2 |
| `draft-solana-subscription-00.md` | Subscription Bearer Proof | 12 | 5 | 7 |
| `draft-solana-subscription-00.md` | Activation Single-Use | 2 | 0 | 2 |
| `draft-solana-subscription-00.md` | Activation | 3 | 2 | 1 |
| `draft-solana-subscription-00.md` | Source Verification | 3 | 2 | 1 |
| `draft-solana-subscription-00.md` | Authorization Scope Verification | 3 | 2 | 1 |
| `draft-solana-subscription-00.md` | Renewal | 4 | 0 | 4 |
| `draft-solana-subscription-00.md` | Subscription Identifier | 6 | 0 | 6 |
| `draft-solana-subscription-00.md` | Server Accounting and Idempotency | 5 | 1 | 4 |
| `draft-solana-subscription-00.md` | Error Responses | 2 | 0 | 2 |
| `draft-solana-subscription-00.md` | Cancellation Example | 1 | 0 | 1 |
| `draft-solana-subscription-00.md` | Expiry Example | 1 | 0 | 1 |
| `draft-solana-subscription-00.md` | Recurring Charge Awareness | 1 | 0 | 1 |
| `draft-solana-subscription-00.md` | Amount and Period Verification | 3 | 2 | 1 |
| `draft-solana-subscription-00.md` | Duplicate Charge Prevention | 1 | 0 | 1 |
| `draft-solana-subscription-00.md` | Caching | 2 | 0 | 2 |
| `draft-solana-subscription-00.md` | Destination Scoping | 3 | 1 | 2 |
| `draft-solana-subscription-00.md` | Plan Scope Minimization | 1 | 0 | 1 |
| `draft-solana-subscription-00.md` | Subscription Authority Isolation | 1 | 0 | 1 |
| `draft-solana-subscription-00.md` | Token-2022 Extension Policy | 2 | 0 | 2 |
| `draft-solana-subscription-00.md` | Account Ownership and Program-ID Validation | 2 | 1 | 1 |
| `draft-solana-charge-00.md` | Terminology | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Intent Identifier | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Encoding Conventions | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Shared Fields | 7 | 0 | 7 |
| `draft-solana-charge-00.md` | Method Details | 31 | 1 | 30 |
| `draft-solana-charge-00.md` | Transaction Payload — Pull Mode | 6 | 3 | 3 |
| `draft-solana-charge-00.md` | Signature Payload — Push Mode | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Bundle Payload — Confidential Transfers | 8 | 0 | 8 |
| `draft-solana-charge-00.md` | Limitations of Push Mode | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Client-Paid Fees | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Server Requirements | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Client Requirements | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Split Recipient ATA Creation | 14 | 0 | 14 |
| `draft-solana-charge-00.md` | Confidential Transfers | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Prerequisites | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Amount Verification | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Proof Context State Accounts | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Restrictions | 4 | 0 | 4 |
| `draft-solana-charge-00.md` | Verification Procedure | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Pull Mode Verification | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Native SOL Verification | 4 | 1 | 3 |
| `draft-solana-charge-00.md` | SPL Token Verification | 4 | 1 | 3 |
| `draft-solana-charge-00.md` | Confidential Transfer Verification | 5 | 0 | 5 |
| `draft-solana-charge-00.md` | Replay Protection | 4 | 0 | 4 |
| `draft-solana-charge-00.md` | Native SOL | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | SPL Tokens | 4 | 0 | 4 |
| `draft-solana-charge-00.md` | Fee Payer Configuration | 6 | 1 | 5 |
| `draft-solana-charge-00.md` | Confirmation Requirements | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Receipt Generation | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Confidential Charge Receipt | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Error Responses | 3 | 0 | 3 |
| `draft-solana-charge-00.md` | Transport Security | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Replay Protection Considerations | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Client-Side Verification | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Fee Payer Risks | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Proof Context Rent Drain (Confidential) | 2 | 0 | 2 |
| `draft-solana-charge-00.md` | Partial Bundle Settlement (Confidential) | 1 | 0 | 1 |
| `draft-solana-charge-00.md` | Amount Privacy Scope (Confidential) | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Relationship to the Charge Intent | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Intent Identifier | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel Program Interface | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel State | 8 | 0 | 8 |
| `draft-solana-session-00.md` | open | 15 | 0 | 15 |
| `draft-solana-session-00.md` | settle | 1 | 0 | 1 |
| `draft-solana-session-00.md` | topUp | 2 | 0 | 2 |
| `draft-solana-session-00.md` | settleAndSeal | 1 | 0 | 1 |
| `draft-solana-session-00.md` | distribute | 6 | 0 | 6 |
| `draft-solana-session-00.md` | reclaim | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Channel Closure | 5 | 0 | 5 |
| `draft-solana-session-00.md` | Shared Fields | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Method Details | 22 | 1 | 21 |
| `draft-solana-session-00.md` | Session Bearer Proof | 10 | 0 | 10 |
| `draft-solana-session-00.md` | Action: "open" | 23 | 1 | 22 |
| `draft-solana-session-00.md` | Action: "voucher" | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Action: "use" | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Action: "topUp" | 3 | 1 | 2 |
| `draft-solana-session-00.md` | Action: "close" | 6 | 0 | 6 |
| `draft-solana-session-00.md` | Voucher Data | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Signed Voucher | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Voucher Signing | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Voucher Verification | 5 | 0 | 5 |
| `draft-solana-session-00.md` | On-Chain Voucher Verification | 5 | 0 | 5 |
| `draft-solana-session-00.md` | Canonical Preimage | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Hash Algorithm | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Authorized Signer | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Per-Channel State | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Mint Allow-List | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Debit Processing | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Partial Settlement | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Crash Safety | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Concurrency and Idempotency | 6 | 0 | 6 |
| `draft-solana-session-00.md` | Open | 5 | 0 | 5 |
| `draft-solana-session-00.md` | Resume | 5 | 0 | 5 |
| `draft-solana-session-00.md` | TopUp | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Close (Cooperative) | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Server-Initiated Idle Close | 9 | 0 | 9 |
| `draft-solana-session-00.md` | Forced Close (Client-Initiated) | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Receipt Format | 8 | 0 | 8 |
| `draft-solana-session-00.md` | Error Responses | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Transport Security | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Session Bearer Proofs | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Voucher Replay Protection | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Reincarnation Replay | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Open Transaction Binding | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Grace Period Security | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Delegated Signer Risks | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel Program Trust | 1 | 0 | 1 |
| `draft-solana-session-00.md` | CPI and Program-ID Validation | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Token-2022 Extension Policy | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Account Ownership Validation | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel Exhaustion | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Clock Skew | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Solana Verification Programs | 1 | 0 | 1 |
| `scheme_exact_svm.md` | Exact Payment Scheme for Solana Virtual Machine (SVM) (exact) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | PaymentRequirements for exact | 3 | 0 | 3 |
| `scheme_exact_svm.md` | 1.1 Required Payment Outcome (MUST) | 2 | 0 | 2 |
| `scheme_exact_svm.md` | 1.2 Payment Identification (MUST) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 1.4 Exactly One Matching Transfer (MUST) | 5 | 2 | 3 |
| `scheme_exact_svm.md` | 1.5 Transaction Versions (MUST) | 12 | 10 | 2 |
| `scheme_exact_svm.md` | 2.1 Minimal Safety Baseline (Normative MUSTs) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 2.1.1 Fee Payer Isolation (MUST) | 4 | 0 | 4 |
| `scheme_exact_svm.md` | 2.1.2 Address Lookup Table Visibility (MUST) | 3 | 0 | 3 |
| `scheme_exact_svm.md` | 2.1.3 Fee Payer Fund Safety (MUST) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 2.1.4 Signer Set Integrity (MUST) | 2 | 1 | 1 |
| `scheme_exact_svm.md` | 2.1.5 Exact Payment Verification (MUST) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 2.3 Policy Flexibility (Explicit) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 3. Reference Verification Implementation (Two-Path) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 3.1 Path 1 — Static Layout Verification (standard wallets) | 7 | 2 | 5 |
| `scheme_exact_svm.md` | 3.2 Path 2 — Simulation-Based Smart Wallet Verification | 6 | 3 | 3 |
| `scheme_exact_svm.md` | 3.3 Path Selection (Path 1 → Path 2) | 1 | 0 | 1 |
| `scheme_exact_svm.md` | 3.4 Post-Settlement Verification (TOCTOU defense) | 3 | 0 | 3 |
| `scheme_exact_svm.md` | 5.1 extra.splits Schema | 7 | 0 | 7 |
| `scheme_exact_svm.md` | 5.2 Amount Semantics (MUST) | 4 | 0 | 4 |
| `scheme_exact_svm.md` | 5.3 Payment Outcome with Splits (MUST) | 5 | 0 | 5 |
| `scheme_exact_svm.md` | 5.4 Recipient ATA Creation (MUST) | 7 | 0 | 7 |
| `scheme_exact_svm.md` | 5.5 Capability Advertisement and Sponsor Acceptance with Splits (MUST) | 5 | 0 | 5 |
| `scheme_exact_svm.md` | 5.6 Client-Side Verification (MUST) | 2 | 0 | 2 |
| `scheme_exact_svm.md` | 5.7 Static Layout with Splits (MUST) | 3 | 0 | 3 |
| `scheme_upto_svm.md` | 1. Purpose | 1 | 0 | 1 |
| `scheme_upto_svm.md` | 2. Mapping the five core requirements to SVM | 3 | 0 | 3 |
| `scheme_upto_svm.md` | 3. Payment-channel Method | 2 | 0 | 2 |
| `scheme_upto_svm.md` | 4. Wire Format | 1 | 0 | 1 |
| `scheme_upto_svm.md` | 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 5 | 0 | 5 |
| `scheme_upto_svm.md` | 4.2 UptoPayload (in PAYMENT-SIGNATURE.payload) | 8 | 1 | 7 |
| `scheme_upto_svm.md` | 4.3 SettlementResponse (in PAYMENT-RESPONSE) | 1 | 0 | 1 |
| `scheme_upto_svm.md` | Phase 1 - Setup | 1 | 0 | 1 |
| `scheme_upto_svm.md` | Phase 2 - Authorization | 3 | 0 | 3 |
| `scheme_upto_svm.md` | Phase 3 - Deposit settle (before resource execution) | 1 | 0 | 1 |
| `scheme_upto_svm.md` | Client-supplied openTransaction acceptance policy | 2 | 0 | 2 |
| `scheme_upto_svm.md` | Transaction versions | 12 | 9 | 3 |
| `scheme_upto_svm.md` | Message and signer rules | 6 | 1 | 5 |
| `scheme_upto_svm.md` | Top-level instruction layout | 16 | 3 | 13 |
| `scheme_upto_svm.md` | Canonical open instruction | 9 | 0 | 9 |
| `scheme_upto_svm.md` | Server-initiated /settle request | 3 | 0 | 3 |
| `scheme_upto_svm.md` | Facilitator settlement procedure | 6 | 0 | 6 |
| `scheme_upto_svm.md` | Facilitator-built transactions | 2 | 0 | 2 |
| `scheme_upto_svm.md` | Duplicate Settlement Mitigation | 5 | 0 | 5 |
| `scheme_upto_svm.md` | 6. Asynchronous Recovery and Channel Discovery | 1 | 0 | 1 |
| `scheme_upto_svm.md` | 6.1 Discovery RPC | 4 | 0 | 4 |
| `scheme_upto_svm.md` | 6.2 Asynchronous recovery flow | 6 | 0 | 6 |
| `scheme_upto_svm.md` | 7. Error Codes | 2 | 0 | 2 |
| `scheme_upto_svm.md` | 8. Security Properties | 5 | 0 | 5 |
| `scheme_batch_settlement_svm.md` | 1. Purpose | 1 | 0 | 1 |
| `scheme_batch_settlement_svm.md` | 2. Mapping the Core Requirements to SVM | 1 | 0 | 1 |
| `scheme_batch_settlement_svm.md` | 3. Payment-Channel Method | 22 | 0 | 22 |
| `scheme_batch_settlement_svm.md` | 4. Wire Format | 1 | 0 | 1 |
| `scheme_batch_settlement_svm.md` | 4.1 PaymentRequirements (in PAYMENT-REQUIRED.accepts[]) | 13 | 0 | 13 |
| `scheme_batch_settlement_svm.md` | 4.2 Shared Wire Objects and Program Mapping | 22 | 0 | 22 |
| `scheme_batch_settlement_svm.md` | 4.3 Client PaymentPayload Variants | 12 | 2 | 10 |
| `scheme_batch_settlement_svm.md` | 4.4 SettlementResponse (in PAYMENT-RESPONSE) | 2 | 0 | 2 |
| `scheme_batch_settlement_svm.md` | 4.5 Facilitator Interface | 2 | 0 | 2 |
| `scheme_batch_settlement_svm.md` | POST /verify | 5 | 0 | 5 |
| `scheme_batch_settlement_svm.md` | POST /settle | 30 | 0 | 30 |
| `scheme_batch_settlement_svm.md` | GET /supported | 3 | 0 | 3 |
| `scheme_batch_settlement_svm.md` | 4.6 Corrective PaymentRequired | 3 | 0 | 3 |
| `scheme_batch_settlement_svm.md` | Phase 1 - Open or Top Up | 5 | 0 | 5 |
| `scheme_batch_settlement_svm.md` | Transaction versions | 12 | 9 | 3 |
| `scheme_batch_settlement_svm.md` | Message and signer rules | 9 | 1 | 8 |
| `scheme_batch_settlement_svm.md` | Top-level instruction layout | 15 | 3 | 12 |
| `scheme_batch_settlement_svm.md` | Canonical open | 3 | 0 | 3 |
| `scheme_batch_settlement_svm.md` | Canonical top_up | 11 | 0 | 11 |
| `scheme_batch_settlement_svm.md` | Canonical refund request_close | 8 | 0 | 8 |
| `scheme_batch_settlement_svm.md` | Phase 2 - Steady-State Request | 3 | 0 | 3 |
| `scheme_batch_settlement_svm.md` | Phase 3 - Voucher Acceptance (before serving) | 14 | 0 | 14 |
| `scheme_batch_settlement_svm.md` | Facilitator-built transactions and batching capacity | 6 | 0 | 6 |
| `scheme_batch_settlement_svm.md` | Phase 5 - Duplicate and Concurrent Operation Handling | 6 | 0 | 6 |
| `scheme_batch_settlement_svm.md` | 6. Asynchronous Recovery and Channel Discovery | 1 | 0 | 1 |
| `scheme_batch_settlement_svm.md` | 6.1 getProgramAccounts Discovery | 5 | 0 | 5 |
| `scheme_batch_settlement_svm.md` | 6.2 Recovery Flow | 2 | 0 | 2 |
| `scheme_batch_settlement_svm.md` | 8. Security Properties | 6 | 0 | 6 |
| `draft-solana-session-00.md` | Relationship to the Charge Intent | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Intent Identifier | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel Program Interface | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Versioned Channel Profiles | 9 | 6 | 3 |
| `draft-solana-session-00.md` | V2 Lifecycle Hooks | 26 | 5 | 21 |
| `draft-solana-session-00.md` | Issuer Payer and Consumer Authentication | 5 | 0 | 5 |
| `draft-solana-session-00.md` | Hook Availability | 2 | 0 | 2 |
| `draft-solana-session-00.md` | V2 Channel ABI | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Account Extension | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Deployment Status | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel State | 8 | 0 | 8 |
| `draft-solana-session-00.md` | open | 15 | 0 | 15 |
| `draft-solana-session-00.md` | settle | 1 | 0 | 1 |
| `draft-solana-session-00.md` | topUp | 2 | 0 | 2 |
| `draft-solana-session-00.md` | settleAndSeal | 1 | 0 | 1 |
| `draft-solana-session-00.md` | distribute | 6 | 0 | 6 |
| `draft-solana-session-00.md` | reclaim | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Channel Closure | 5 | 0 | 5 |
| `draft-solana-session-00.md` | Shared Fields | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Method Details | 25 | 0 | 25 |
| `draft-solana-session-00.md` | Session Bearer Proof | 10 | 0 | 10 |
| `draft-solana-session-00.md` | Action: "open" | 23 | 0 | 23 |
| `draft-solana-session-00.md` | Action: "voucher" | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Action: "use" | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Action: "topUp" | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Action: "close" | 6 | 0 | 6 |
| `draft-solana-session-00.md` | Voucher Data | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Signed Voucher | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Voucher Signing | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Voucher Verification | 5 | 0 | 5 |
| `draft-solana-session-00.md` | On-Chain Voucher Verification | 5 | 0 | 5 |
| `draft-solana-session-00.md` | Canonical Preimage | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Hash Algorithm | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Authorized Signer | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Per-Channel State | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Mint Allow-List | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Debit Processing | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Partial Settlement | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Crash Safety | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Concurrency and Idempotency | 6 | 0 | 6 |
| `draft-solana-session-00.md` | Open | 6 | 0 | 6 |
| `draft-solana-session-00.md` | Resume | 5 | 0 | 5 |
| `draft-solana-session-00.md` | TopUp | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Close (Cooperative) | 2 | 0 | 2 |
| `draft-solana-session-00.md` | Server-Initiated Idle Close | 9 | 0 | 9 |
| `draft-solana-session-00.md` | Forced Close (Client-Initiated) | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Receipt Format | 8 | 0 | 8 |
| `draft-solana-session-00.md` | Error Responses | 3 | 0 | 3 |
| `draft-solana-session-00.md` | Transport Security | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Session Bearer Proofs | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Voucher Replay Protection | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Reincarnation Replay | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Open Transaction Binding | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Grace Period Security | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Delegated Signer Risks | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel Program Trust | 1 | 0 | 1 |
| `draft-solana-session-00.md` | CPI and Program-ID Validation | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Token-2022 Extension Policy | 4 | 0 | 4 |
| `draft-solana-session-00.md` | Account Ownership Validation | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Channel Exhaustion | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Clock Skew | 1 | 0 | 1 |
| `draft-solana-session-00.md` | Solana Verification Programs | 1 | 0 | 1 |

</details>

Source: `harness/requirements/*.toml`, the vectors' `requirements`, `harness/expectations/<sdk>.toml`. Sentence texts and the observed outcome of the last local run per case are in `harness/results/report.json`; `pkc report --unmapped` prints the gap list.
<!-- traceability:end -->

### Interop (generated)

Every claimed client × server × scenario case, from the interop claims in
`expectations/<language>.toml` and the scenario registry
(`rust/crates/conformance/src/interop/scenarios.rs`), with the CI shard
that runs it (`pkc plan --tier interop`, also written to
`interop-plan.json`). Regenerate with `pkc plan --tier interop --write`;
CI runs `--check`, and `test/ci-coverage.test.ts` fails when a claimed
case is in no scheduled shard.

<!-- interop:begin (generated by `pkc plan --tier interop --write`; do not edit) -->
| Intent | Claimed cases | Must pass | Known failing |
| --- | ---: | ---: | ---: |
| charge | 159 | 139 | 20 |
| x402-exact | 78 | 65 | 13 |
| x402-upto | 15 | 15 | 0 |
| x402-batch | 1 | 1 | 0 |

**charge**: claimed cases per SDK as client (against the Rust server) and as server (against the Rust client); `k` known failing.

| SDK | as client | as server |
| --- | :---: | :---: |
| go | 15 · 3k | 13 · 2k |
| kotlin | 15 · 3k |  |
| lua |  | 13 · 5k |
| php |  | 13 · 4k |
| python |  | 13 |
| ruby |  | 13 |
| rust | 17 | (control) |
| swift | 15 · 3k |  |
| typescript | 19 | 13 |

**x402-exact**: claimed cases per SDK as client (against the Rust server) and as server (against the Rust client); `k` known failing.

| SDK | as client | as server |
| --- | :---: | :---: |
| go | 5 · 1k | 6 · 2k |
| kotlin | 5 · 1k |  |
| lua |  | 7 · 2k |
| php |  | 6 · 2k |
| python | 5 | 6 |
| ruby |  | 12 · 4k |
| rust | 8 | (control) |
| swift | 5 · 1k |  |
| typescript | 6 | 7 |

**x402-upto**: claimed cases per SDK as client (against the Rust server) and as server (against the Rust client); `k` known failing.

| SDK | as client | as server |
| --- | :---: | :---: |
| go | 2 | 1 |
| kotlin | 2 |  |
| python | 2 | 1 |
| rust | 3 | (control) |
| swift | 2 |  |
| typescript |  | 2 |

**x402-batch**: claimed cases per SDK as client (against the Rust server) and as server (against the Rust client); `k` known failing.

| SDK | as client | as server |
| --- | :---: | :---: |
| rust | 1 | (control) |

10 SDK shards, each one `Conformance / <sdk>` job in `.github/workflows/conformance.yml` on every pull request. Source: `harness/expectations/<language>.toml` and the scenario registry in `rust/crates/conformance/src/interop/scenarios.rs`.
<!-- interop:end -->

### On-chain settlement

| Scheme | On-chain settlement |
| --- | --- |
| MPP `charge` (+ split) | ✅ |
| x402 `exact` | ✅ |
| x402 `upto` | ✅ (TS/pay-kit) |
| MPP `session` | — |
| MPP `subscription` | — |
| x402 `batch-settlement` | — |

**Known gaps** (tracked, not yet covered):

- x402 `upto` / `batch-settlement` clients in Go and Python (Rust + TS only).
- MPP `subscription` outside Rust (needs plan bootstrap).
- MPP `session` servers outside Python/Rust.

Per-language on-chain coverage lands by registering process adapters for these
schemes against the same mainnet-fork bootstrap in `src/onchain/surfnet.ts`.

---

## Limitations

- **The structural tier does not execute the program.** It asserts transaction
  byte-shape and balance deltas, not the result of running the payment-channels
  program. Settlement-class bugs (treasury ATA, voucher expiry, ALT guard) are
  invisible to it — they only fail when the program runs. That is precisely the
  gap the on-chain tier fills, and historically why such bugs reached the
  playground undetected.
- **The on-chain tier needs a program-capable validator.** It requires
  `@solana/surfpool` **≥ 1.4**; the embedded VM in `surfpool-sdk` 1.2 rejects the
  deployed program build with `unsupported BPF instruction`. It is also
  **network-gated** — surfpool forks from a mainnet datasource RPC
  (`SURFPOOL_DATASOURCE_RPC_URL`, default public mainnet) — so it runs behind
  `HARNESS_ONCHAIN=1` (its own `onchain` CI job supplies the datasource secret).
  It is isolated from the base typecheck/vitest
  config (`tsconfig.onchain.json` / `vitest.onchain.config.ts`) because it
  imports `@solana/pay-kit`, a `file:` dep built separately from `@solana/mpp`.
- **Treasury owner is pinned to the deployed (mainnet-build) program.** The
  on-chain tier asserts against `ATA(Cs2zdf…, mint)`; a localnet-build program
  with a different `TREASURY_OWNER` would not match.
- **Coverage follows declared capabilities.** The interop tier covers the
  registered process adapters and the claims in the expectations files, not
  every public framework integration, and pairs every SDK with Rust only: a
  divergence two non-Rust SDKs share, against each other, is not exercised.
  The resubmit cases assert HTTP rejection and exactly-once settlement, not
  application side-effect counts.
- **Surfpool ≠ a real cluster.** Forking approximates mainnet feature flags and
  account state; it is not a substitute for devnet/mainnet integration on the
  real network.

---

## Goals

- Prove cross-SDK protocol agreement (encoders, challenges, credentials, error
  codes) with byte-level vectors.
- Prove interop: every SDK's client pays the Rust reference server, and the Rust
  client pays every SDK's server, for every scheme the SDK claims.
- Prove **on-chain settlement** for program-backed schemes, so a payment that is
  accepted off-chain is one that actually settles.
- Make adding a language cheap: implement the process-adapter contract, register
  it, done.
- Keep CI coverage explicit and deterministic (planned shards; pure-JSON adapter I/O).

## Non-goals

- Not a load/performance/soak benchmark.
- Not a replacement for each SDK's own unit/integration tests — it tests
  *agreement and settlement*, not internal correctness.
- Not a deploy/release pipeline, and not a devnet/mainnet integration suite
  (the on-chain tier forks; it does not transact on a public cluster).
- Not a fuzzer — scenarios are curated, not randomly generated.
- The on-chain tier does not aim to run in every PR; it is a targeted
  settlement gate, not part of the default smoke matrix.

---

## Running

From this directory:

```bash
pnpm install --frozen-lockfile
pnpm exec vitest run test/protocol-conformance.test.ts   # protocol suite (MPP_CONFORMANCE_LANGUAGES=<sdk>)
pnpm test:onchain              # on-chain settlement tier (HARNESS_ONCHAIN=1)
pnpm typecheck                 # base typecheck (excludes the on-chain suite)
pnpm typecheck:onchain         # on-chain suite typecheck (needs pay-kit built)
```

`@solana/mpp` (and `@solana/pay-kit`, which the TypeScript adapters import) are
local `file:` dependencies, so build them before installing the harness:

```bash
cd ../typescript && pnpm install --frozen-lockfile && pnpm build
cd ../harness && pnpm install --frozen-lockfile
```

The offline tier and the interop tier run from `rust/` with `pkc` (above).

### CI

`.github/workflows/conformance.yml` (`Conformance / <sdk>`): one job per SDK
from `pkc plan --tier interop` (offline vectors, protocol and flow suites,
interop against the Rust reference), plus `Conformance / registry` (case
registry, `pkc fill --check`, `req-lint`, `report --check`, harness unit
tests) and `Conformance / onchain`. A `changes` job runs only the SDKs a PR
touches; changes under `harness/`, `rust/crates/{conformance,kit,harness-bins}`
or `.github/` run every SDK. The offline cross matrix and the seeded corpus run
nightly (`conformance-nightly.yml`).

## Adding an implementation

1. Write a process adapter (client and/or server) for the language.
2. Add it to `ADAPTERS` in `rust/crates/conformance/src/interop/adapters.rs`
   (id, language, role, intent, reported implementation, launch command).
3. Claim its roles in `expectations/<language>.toml` (`capabilities.interop`).
4. Run it against the reference:
   ```bash
   pkc run --tier interop --sdk <language>,rust --require
   ```
   and record every failing case as `known_failing` with a FINDINGS.md section.
5. `pkc plan --tier interop --write`; the new shard appears in CI.
