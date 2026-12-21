# Conformance findings

Open gaps referenced from `[[known_failing]]` entries by
`tracking = "FINDINGS.md#<anchor>"`. Each finding should become a GitHub issue;
when it does, replace the tracking value with the issue URL and delete the
section here.

Open findings from the requirement-gap cases (`charge-*-policy.json`,
`x402-*-policy.json`, added from the `pkc req-lint` gap list on 2026-10-20).
Paths are file:line at the commit that recorded them.

## x402-extra-required-signer-accepted

**Case:** `vector/x402-exact-verify-extra-required-signer-reject`
**SDKs:** go, lua, php, ruby, typescript (Python fixed 2026-10-27)
**SDKs:** go, lua, php, python, ruby

scheme_exact_svm.md §2.1.4: “The transaction MUST NOT require any signatures
beyond the client and the sponsor (feePayer).” The vector adds a third key as
a signer account of the Memo instruction and signs with it. Rust rejects
(`invalid_exact_svm_payload_transaction_unexpected_signer`,
`rust/crates/kit/src/x402/protocol/schemes/exact/verify.rs:321`); every other
x402 verifier accepts, because none compares the header's required signers
with {fee payer, transfer authority}:

- Go `go/protocols/x402/verify.go:81` (`VerifyExactTransaction`)
- Ruby `ruby/lib/pay_kit/protocols/x402/protocol/schemes/exact/verify.rb:33`;
  `verify_client_signatures!` (`:68`) only checks that each extra signer signed
- PHP `php/src/Protocols/X402/Exact/Verifier.php:61`
- Lua `lua/pay_kit/protocols/x402/exact/verify.lua:257`; `verify_client_signatures`
  (`:368`) as in Ruby
- TypeScript: the vendored upstream `@x402/svm` static path
  (`typescript/external/x402/typescript/packages/mechanisms/svm/src/exact/facilitator/scheme.ts:966`)
  has only the optional `maxRequiredSignatures` gate (`:773`), which pay-kit
  leaves unset (`typescript/packages/pay-kit/src/config.ts:48`). The fix
  belongs upstream in the x402 fork, or pay-kit sets the option to 2.

The sponsor pays the extra signature fee and the payment's validity depends
on a party outside the client and the sponsor.

## charge-client-sol-token-program-ignored

**Case:** `vector/charge-build-sol-token-program-reject`
**SDKs:** go, swift

draft-solana-charge-00 Method Details, tokenProgram: “MUST NOT be present when
currency is "sol".” Rust refuses (`validate_challenge_details`,
`rust/crates/kit/src/mpp/client/charge.rs`). The others build the SOL
transfer and ignore the field: Go `go/protocols/mpp/client/charge.go:92`,
Swift `swift/Sources/SolanaPayKit/Protocols/Mpp/Client/Charge.swift:319`. A client
that cannot tell a malformed challenge from a valid one pays challenges a
server never meant to issue.

## charge-client-fee-payer-without-key

**Case:** `vector/charge-build-fee-payer-without-key-reject`
**SDKs:** go

Method Details, feePayer: “When true, the feePayerKey field MUST also be
present.” TypeScript (`typescript/packages/mpp/src/client/Charge.ts:197`),
Swift (`swift/Sources/SolanaPayKit/Protocols/Mpp/Client/Charge.swift:216`),
Python and Rust (`validate_challenge_details`,
`rust/crates/kit/src/mpp/client/charge.rs`) refuse; Go
(`go/protocols/mpp/client/charge.go:87`) silently falls back to a client-paid
transaction, so the client pays fees the challenge promised to sponsor.

## charge-client-unknown-network

**Case:** `vector/charge-build-unknown-network-reject`
**SDKs:** go, swift

Method Details, network: “MUST be one of "mainnet", "devnet", or "localnet".”
Rust refuses (`rust/crates/kit/src/mpp/client/charge.rs:1031`). The others
build for `testnet`: Go `go/protocols/mpp/client/charge.go:49` (the network
guard at `:327` is opt-in), Swift
`swift/Sources/SolanaPayKit/Protocols/Mpp/Client/Charge.swift:164` (opt-in).

## ts-charge-client-split-cap

**Case:** `vector/charge-build-too-many-splits-reject`
**SDKs:** typescript

Method Details, splits: “An array of at most 8 additional payment splits.”
Rust (`rust/crates/kit/src/mpp/client/charge.rs:317`), Go and Python refuse
nine splits; the TypeScript client sums and iterates them with no length check
(`typescript/packages/mpp/src/client/Charge.ts:204`).

## go-charge-sol-ata-creation-required

**Cases:** `vector/charge-build-sol-ata-creation-required-reject`,
`vector/charge-verify-sol-ata-creation-required-reject`
**SDKs:** go

Method Details, ataCreationRequired: “This field MUST NOT be true unless
currency is an SPL token mint address.” The Go client's SOL branch never reads
the flag (`go/protocols/mpp/client/charge.go:92`) and the server's native
branch ignores it (`go/protocols/mpp/server/server.go:757`; required ATA owners
are only computed on the SPL path, `:811`). Rust, TypeScript and Python refuse
the challenge.

## go-charge-ata-owner-allowlist

**Cases:** `vector/charge-verify-ata-for-top-level-recipient-reject`,
`vector/charge-verify-sponsored-ata-top-level-reject`,
`vector/charge-verify-sponsored-ata-unmarked-split-reject`
**SDKs:** go

Split Recipient ATA Creation: “Clients MUST NOT include ATA creation
instructions for the top-level recipient or any other owner.” and “Clients
MUST NOT include fee-payer-funded ATA creation instructions for the top-level
recipient, unmarked split recipients, or arbitrary owners.” The Go verifier's
ATA owner allowlist is every expected recipient, primary included, regardless
of `ataCreationRequired` or fee sponsorship
(`go/protocols/mpp/server/server.go:938`, enforced at `:1216`). Under
`feePayer: true` the server would fund rent for ATAs the challenge never
authorized. RULINGS C5 records the client half of this as fixed; the server
half was not.

## lua-charge-compute-budget-allowlist

**Case:** `vector/charge-verify-compute-budget-heap-frame-reject`
**SDKs:** lua

Transaction Payload Security: “Servers MUST verify that the transaction
contains only the expected instructions: ... and optionally compute budget
instructions.” Every other server accepts only SetComputeUnitLimit and
SetComputeUnitPrice; Lua treats discriminators 0, 1 and 4 (RequestHeapFrame
among them) as no-ops and accepts them (`lua/pay_kit/solana/instructions.lua:199`;
the hooks path does the same, `lua/pay_kit/protocols/mpp/server/solana_verify.lua:359`).

## ts-charge-ata-empty-data-crash

**Case:** `vector/charge-verify-ata-not-idempotent-reject`
**SDKs:** typescript

A non-idempotent `Create` (empty instruction data) makes the TypeScript
verifier throw a TypeError, “Cannot read properties of undefined (reading
'length')”, instead of the policy rejection
(`typescript/packages/mpp/src/server/Charge.ts:689` reads `ix.data.length`
unguarded). The credential is still refused, by accident.

## x402-fee-payer-drain-category

**Case:** `vector/x402-exact-verify-fee-payer-sol-drain-reject`
**SDKs:** lua, php (Python fixed 2026-10-27)

A System transfer from the sponsor appended after the TransferChecked is
refused by every verifier. Rust, TypeScript, Go and Ruby report fee-payer
isolation (§2.1.1, §2.1.3); Lua and PHP reach the static-layout check
first and report `unknown_fourth_instruction`
(`lua/pay_kit/protocols/x402/exact/verify.lua:289` before `:299`,
`php/src/Protocols/X402/Exact/Verifier.php:115` before `:129`).
The verdict is right; the reason hides the fund-safety violation, and a
smart-wallet path that relaxes the layout would have to catch it again.


## Interop findings (`pkc run --tier interop`, 2026-10-20)

Recorded by the first run of the interop tier with every adapter paired
against the Rust reference (Kotlin not run locally: no JVM). Case keys are
`interop/<scenario>/<client>/<server>`; the entry lives in the toml of the
side the gap belongs to. The SDK sources were not changed.

## charge-client-network-not-checked

**Cases:** `charge-client-wrong-network/{go,kotlin,swift,typescript}/rust`

The fault proxy rewrites the Rust server's challenge to `methodDetails.network
= "mainnet"` while the client pays a localnet validator. These clients build
and submit a credential. draft-solana-charge-00: “Clients MUST reject
challenges whose network does not match their configured cluster.” Every
client adapter receives the cluster (`MPP_HARNESS_NETWORK`); the Rust client
passes it as `BuildChargeTransactionOptions::expected_network` and refuses.
The TypeScript SDK does not compare it.

## charge-client-request-not-verified

**Cases:** `charge-client-over-asking-price/*/rust`,
`charge-client-mis-signed-challenge/*/rust` (go, kotlin, swift)

The proxy multiplies the challenged amount by 10 000, or swaps the recipient,
after the server bound the challenge id. These clients pay. Core: “Clients
MUST verify before authorizing payment: 1. Requested amount is reasonable for
the resource 2. Recipient/address is expected”. Client adapters receive the
scenario amount and recipient (`MPP_HARNESS_AMOUNT`, `MPP_HARNESS_PAY_TO`);
the Rust client pins them (`max_amount_base_units`, `expected_recipient`) and
refuses. In pull mode the server's challenge binding is what keeps the funds
safe (the proxy-observed credential never settles).

## x402-client-network-not-checked

**Cases:** `x402-exact-client-wrong-network/{go,kotlin,swift}/rust` (Python fixed 2026-10-27)

The proxy rewrites every `accepts[].network` to solana mainnet while the
client is configured (`X402_HARNESS_NETWORK`) for the devnet CAIP-2 id. These
clients still pay; the TypeScript and Rust clients refuse (Rust: a configured
`ChallengeSelection::network` never falls back to another network).

## charge-canonical-codes-php-lua

**Cases:** `charge-{network-mismatch,cross-server-portability}/rust/{php,lua}`,
`charge-cross-route-replay/rust/php`

PHP and Lua reject with `payment_invalid` where every other server emits the
specific canonical code (`wrong_network`, `challenge_verification_failed`,
`charge_request_mismatch`). The rejection itself is correct.

## lua-charge-replay-route-missing

**Case:** `charge-cross-route-replay/rust/lua`

The Lua adapter does not mount `MPP_HARNESS_REPLAY_SOURCE_PATH`, so the cheap
route a cross-route credential comes from returns 404. Adapter gap.

## charge-decimals-9-servers

**Cases:** `charge-decimals-9/rust/{go,lua,php}`

A 9-decimal mint at amount 1000: Go and Lua exit before readiness, PHP answers
402. (The Rust adapter priced `MPP_HARNESS_PRICE × 10^decimals`, 1 000 000; it
now charges `MPP_HARNESS_AMOUNT` like every other server.) Previously masked by `serverIds:
["typescript", "ruby"]`.

## charge-sol-native-servers

**Cases:** `charge-sol-native/rust/{go,lua}`

Native SOL: the Go adapter exits before readiness; the Lua server settles a
transaction without the System Program transfer of 1 000 000 lamports to the
recipient. Previously masked by `serverIds`.

## x402-replay-route-missing

**Cases:** `x402-exact-cross-route-replay/rust/{go,lua,php,ruby,ruby-x402-server}`

These x402 adapters do not mount `MPP_HARNESS_REPLAY_SOURCE_PATH`, so the
cross-route case cannot present a cheap-route payment (404). Only the Rust and
TypeScript x402 servers serve it. Adapter gap; the case never ran before
(`clientIds: ["ts-x402"]`).

## x402-canonical-codes

**Cases:** `x402-exact-idempotent-resubmit/rust/{go,lua,php,ruby,ruby-x402-server}`

A second presentation of a settled x402 payment is refused (402) without the
canonical `signature_consumed`: Go returns a
fresh challenge with no code, Lua and PHP `invalid_proof`, Ruby a raw RPC
error. x402 has no shared reject-code table yet; the refusals are correct.

Open findings from the x402 `upto` (SVM) vectors (`x402-upto-*.json`,
2026-10-21). Rust is driven through
`x402::server::upto::testkit::verify_open_pre_broadcast` (the pre-broadcast
half of `X402Upto::verify_open_for_route`, co-signature included);
TypeScript through the vendored `@x402/svm` 2.28.0 upto facilitator's
read-only `verify` (pay-kit's `X402Upto.verifyOpen` calls `settle`, which
broadcasts).

## go-upto-client-expires-beyond-timeout

**Cases:** `interop/x402-upto-basic/go/rust`, `interop/x402-upto-zero-actual/go/rust`
**SDKs:** go

scheme_upto_svm.md Phase 3 step 7: “Reject when maxTimeoutSeconds or remaining
expiresAt - now exceeds the facilitator's maxChannelLifetimeSecs, or when
expiresAt is later than now + maxTimeoutSeconds (plus clock skew).” The Go
upto client adapter passes `time.Now().Add(time.Hour)` as `expiresAt`
(`harness/go-client/main.go:168`) whatever the challenge's
`maxTimeoutSeconds` (300 in the scenario), so the Rust server refuses it
with `invalid_upto_svm_payload_expires_at_mismatch`. The Python, Swift and
Kotlin adapters use `now + maxTimeoutSeconds`.

## go-upto-server-memo-suffix-refused

**Case:** `interop/x402-upto-basic/rust/go`
**SDKs:** go

The acceptance policy allows “An optional suffix of at most four
instructions, each invoking either Lighthouse ... or SPL Memo”, and “Clients
MUST include a Memo instruction containing either the value of extra.memo
(when present) or a random nonce”. `validateUptoOpenInstruction`
(`go/protocols/x402/upto.go:795`) requires the open to be the only
instruction, so a spec-conforming client open on an unbound route (the Rust
client's random-nonce Memo) is refused.


**SDKs:** typescript

## txv1-go

**Cases:** the charge and x402 transaction-version vectors listed in `go.toml`
**SDKs:** go

No transaction-version negotiation: the Go SDK builds version 0 only
(`go/paycore/solanatx/solanatx.go` `NewV0Transaction`), `DecodeTransaction`
refuses every prefix but legacy and version 0, and no charge or x402 type
carries `transactionVersions`. Session wire vectors are unsupported (the Go
session types are on the superseded draft).

**Cases:** the charge and x402 transaction-version vectors listed in `python.toml`
## txv1-swift

**Cases:** the charge and x402 transaction-version vectors listed in `swift.toml`
**SDKs:** swift

`TransactionVersion` models legacy and version 0 only
(`swift/Sources/SolanaPayKit/PayCore/Transaction.swift`); the client never
reads `transactionVersions`. Verify and session-wire vectors are unsupported
(client-only SDK, superseded session draft).

## txv1-php

**Cases:** the charge and x402 verify and wire vectors listed in `php.toml` (builds are unsupported: server-only SDK)
**SDKs:** php

Server-only SDK without transaction-version support: it decodes legacy and
version 0 only and reads no `transactionVersions`.

## txv1-ruby

**Cases:** the charge and x402 verify and wire vectors listed in `ruby.toml` (builds are unsupported: server-only SDK)
**SDKs:** ruby

Server-only SDK without transaction-version support: it decodes legacy and
version 0 only and reads no `transactionVersions`.

## txv1-lua

**Cases:** the charge and x402 verify and wire vectors listed in `lua.toml` (builds are unsupported: server-only SDK)
**SDKs:** lua

Server-only SDK without transaction-version support: it decodes legacy and
version 0 only and reads no `transactionVersions`.

## session-v2-hooked-channels

**Cases:** `vector/session-v2-*` except `vector/session-v2-server-v1-rejects-hooked-open`
(rust/crates/conformance/src/cases/session_v2.rs; mpp-specs-v2, payment-channels#102)
**SDKs:** python (TypeScript fixed in pay-kit#415; Go, Swift and Kotlin declare the inputs unsupported)

The V2 channel profile gives hooked channels their own instruction family:
`openWithHooks` (10) carries the compact hook configuration after the V1 open
payload and the callback bundle after the 14 V1 accounts; the server
advertises `channelVersion: 2` and `channelHooks`. The Rust kit and, since
pay-kit#415, the TypeScript SDK (`packages/mpp/src/shared/channel-hooks.ts`)
implement it. The Python SDK:

- drops `channelVersion` and `channelHooks` from the session wire types, so the
  frozen V2 request diverges and the malformed-descriptor rejects are accepted;
- builds a V1 `open` (discriminator 1, 14 accounts) for a V2 challenge instead
  of refusing or building the hooked open, including for a challenge whose
  hooks come without a version or whose version is unknown;
- pins the V1 open layout in the server, so a hooked open is refused as an
  unexpected instruction and a plain V1 open is accepted where the V2 server
  must refuse it.

Fix: regenerate the channel client from the payment-channels#102 IDL, add the
two method-detail fields, port the V2 builders and account decoder, and make
the server rebuild `openWithHooks` from its hook policy (the Rust kit's
`core/payment_channel/v2.rs` and `mpp/server/session.rs` are the reference;
the TypeScript port in `shared/channel-hooks.ts` shows the same shape in a
second language). `vector/session-v2-server-v1-rejects-hooked-open` passes
already: a V1 server refuses discriminator 10 as an unexpected instruction.

## Resolved on 2026-10-20

Every finding recorded during the harness rework was fixed in the SDKs, with
regression tests, against [RULINGS.md](RULINGS.md):

| Finding | Fixed in |
| --- | --- |
| Clients defaulted `decimals` or the token program (C2, C3) | Python, Kotlin, all reference runners |
| Servers put a symbol on the wire as `currency`, or decimals for SOL (C1, C2) | Rust, Go, Python, Ruby, PHP, Lua |
| `asset` / `payTo` precedence twins in charge vectors (C4) | vectors deleted |
| Rust refused payer-funded split ATA creation; Go could create a top-level recipient ATA (C5) | Rust, Go |
| Go x402 client required a non-spec `protocol` field (X1) | Go |
| Ruby x402 server put a decimal price on the wire; Lua priced every coin with 6 decimals (X2) | Ruby, Lua |
| x402 verify vectors used a placeholder transaction that verifiers accepted | vectors regenerated; every server verifier inspects the transaction |
| Verifiers required an exact amount, allowed the fee payer in non-transfer instructions, or accepted two matching transfers (S3) | Rust, Go, Ruby, PHP, Lua, Python |
| Rust and TypeScript x402 servers could not require `payment-identifier` (S4) | Rust, TypeScript |
| `ts-x402` interop adapters were stubs | real pay-kit client and gate |
| Rust x402 harness server ignored the scenario resource path | harness bins |
| Rust charge pre-broadcast verifier was private | exposed under the `testkit` feature |

## Declared limitations (`[[unsupported]]`, not failures)

- Server-only SDKs (Ruby, PHP, Lua) cannot build transactions.
- Client-only SDKs (Swift, Kotlin) cannot verify.
- Go and Swift session types still model the superseded session draft, so
  session wire vectors are unsupported for them.
- The Kotlin conformance runner implements only the session voucher preimage
  vectors.

## Reclassified on 2026-10-27

Findings that were the harness's, not the SDK's, and were closed by fixing
the vectors or adapters instead:

| Finding | Resolution |
| --- | --- |
| `x402-overpayment-rejected` (TS) | §3.1 “exact amount match” and §2.3 sponsor policy make an exact-amount sponsor conformant: `x402-exact-verify-overpayment-accept` also allows `reject amount-mismatch` (`expect.alsoConformant`) |
| `x402-priority-fee-product-uncapped` (Go, Python, Ruby, PHP, Lua, TS), `x402-channel-priority-fee-product-uncapped` (TS) | the 2,000 lamport cap on limit times price is pay-kit's stricter sponsor policy (RULINGS S6); the cap vectors also allow `accept` |
| `txv1-ts-x402-v1-policy` decimals half, `batch-ts-receiver-authorizer-missing-code`, server-mode `channelConfig` in `ts-batch-client-terms`, top-up trailing byte in `ts-batch-setup-reason-code` | the spec does not fix that verdict or code; the vectors list the other conformant verdict |
| `upto-client-blockhash-not-checked` | `extra.recentBlockhash` is a hint the client MAY use (“Pre-fetched blockhash so the client can build `openTransaction` without an RPC round trip.”); the vector pinned Rust policy and was removed |
| `ts-upto-open-size-unbounded`, `ts-upto-no-transaction-versions`, `ts-batch-transaction-versions` (client), the network half of `ts-batch-accepted-not-checked` | the vendored 2.28.0 implements them; the testee mis-mapped the reasons or ignored `batchClient.maxTransactionVersion` |
| `ts-batch-open-binding-memo` (client) | the client opens with the binding memo; the build judge required the caller's `openSlot` where the spec lets the client fetch the cluster slot or use `extra.recentSlot` |

## Fixed in the SDKs on 2026-10-27

| Finding | Fix |
| --- | --- |
| `ts-batch-setup-reason-code` (codes), `ts-batch-refund-cooperative` (sealed refund), `ts-batch-accepted-not-checked`, `batch-ts-receiver-authorizer-missing-code` | `@x402/svm` batch facilitator reports the spec 7 codes and compares `accepted` with the requirements (x402-foundation/x402 PR 3971, vendored at `d411aea1`) |
| `x402-extra-required-signer-accepted` (TS), `txv1-ts-x402-v1-policy`, `txv1-ts-x402-fixed-accepted-set` | `@x402/svm` exact facilitator defaults `maxRequiredSignatures` to 2 and `maxComputeUnits` to the 400,000 reference default, and takes its accepted set as `transactionVersions` (pay-kit `x402.transactionVersions`); x402-foundation/x402 PR 3971 |
| `upto-channel-exists-not-checked`, `upto-slot-wire-type`, `ts-upto-open-trailing-bytes`, the upto half of `txv1-ts-x402-fixed-accepted-set`, the upto distribution-hash and channel-PDA goldens | `@x402/svm` upto `verify` refuses an existing channel, accepts a numeric `openSlot`, refuses trailing open-args bytes and takes `transactionVersions`; `getChannelDistributionHash` and `findPaymentChannelPda` are exported (PR 3971). pay-kit's `X402Upto` openSlot window check reads a numeric `openSlot` too |
| `batch-deposit-balance-unchecked`, `ts-batch-open-slot-window`, `ts-batch-setup-reason-code` (frozen payer ATA), `ts-batch-client-terms`, the batch half of `txv1-ts-x402-fixed-accepted-set` | `@x402/svm` batch facilitator checks every settlement ATA's token state and the payer's balance, judges `openSlot` against the cluster slot without `extra.recentSlot`, and takes `transactionVersions`; the client refuses `payer == extra.feePayer` (PR 3971) |
| `ts-batch-facilitator-stateless`, the batch encoder, wire-guard, corrective and tracked-channel build gaps | `@x402/svm` exports `encodeBatchVoucherMessage`, `deriveBatchChannelId`, `encodeReceiverBindingMemo`, the batch wire guards, `checkCorrectiveState` and `buildBatch{Voucher,TopUp,Refund}Payload`; its resource server refuses a closing channel with `channel_closing` and an off-watermark refund with `close_state`; the testee drives store verdicts through `x402ResourceServer.verifyPayment` (PR 3971) |
| `ts-charge-client-split-cap`, `charge-client-sol-token-program-ignored`, `charge-client-unknown-network`, `charge-client-amount-not-u64-validated`, `ts-charge-ata-empty-data-crash`, `session-open-initial-voucher-accepted`, the 1232-byte case of `txv1-ts-mpp-server-no-version-admission` | `@solana/mpp` charge client and server, session open schema |
| `python-x402-double-delivery`, the Python row of `x402-replay-route-missing`, `upto-settlement-funds-recipient-ata`, `session-open-initial-voucher-accepted` (Python), the session wire part of `txv1-python` | Python x402 server refuses a confirmed payment presented again (`signature_consumed`) and grants each confirmation once; the harness x402 server mounts the replay route; upto settlement creates only the payee and treasury accounts and the open is refused until every payout account is usable; session `methodDetails.transactionVersions` and the open-voucher refusal |
| `x402-extra-required-signer-accepted`, `x402-fee-payer-drain-category`, `x402-client-network-not-checked`, the x402 `exact` vectors and cross cells of `txv1-python` (Python) | `solana_pay_kit` x402 `exact`: version-1 codec, `extra.transactionVersions` negotiation and admission, version-1 header rules, the 400k compute-unit and sponsored priority-fee caps, the required-signer set, fee-payer isolation before the optional allowlist, and a configured client network is never left |
| `charge-client-sol-token-program-ignored`, `charge-client-fee-payer-without-key`, `charge-client-unknown-network`, `charge-client-amount-not-u64-validated` (Python), `python-charge-sol-ata-creation-required-order`, `charge-server-fee-payer-not-checked`, the charge vectors and charge cross cells of `txv1-python` | Python MPP charge client and server: challenge-shape checks and a u64 amount before building, version negotiation and version-1 builds, version admission with the version-1 header budget caps, and account 0 held to `feePayerKey` |
| Python session server and client (`session-open-*`, `session-voucher-verify-*`, `session-topup-*`, `session-close-*`, `session-use-*`, `session-build-*`, the session part of `txv1-python`; previously runner gaps) | the Python runner drives the session server (`session_testkit` pre-broadcast open and top-up checks, `verify_voucher`, `process_close`, `process_use`) and the client opener; the server binds the open's mint and channel PDA, admits versions 0 and 1 per `transactionVersions` (never legacy) with the charge compute caps and exact account privileges, refuses a top-up to a closing channel before broadcast and pins its fee payer to the channel's rent payer (co-signing a sponsored one), and charges a metered `use` with `authenticate_use` then `charge_operator_request`; the client checks the challenge's method details and that `recentBlockhash` is live on its cluster |
| Python `x402-upto` (suite unclaimed: 128 cases) | Python upto server and client follow the Rust kit (`python/src/solana_pay_kit/protocols/x402/upto/`): strict payload parse (`voucherSignature`/`type` refused, `nonce` decimal, `openSlot` number or string), `accepted` matched against the offer, `maxChannelLifetimeSecs` and the completion window, the channel-exists read, the open acceptance policy (layout, memo binding, 14 accounts and their privileges, whole `openArgs` decode, sponsored fee cap), the payer signature before the co-signature, a distinct receiver authorizer, and transaction versions 0/1 on both sides through `_paycore/txv1.py`; the client always emits a memo (declared or a 16-byte hex nonce), derives the salt from the request nonce, reads one `getLatestBlockhash` when a hint is missing, and signs a `recentBlockhash` hint only once its own RPC's `isBlockhashValid` confirms it is live (as Rust `resolve_challenge_blockhash`) |
| `x402-batch-settlement` unclaimed by Python | `solana_pay_kit.protocols.x402.batch_settlement` (wire types, spec 7 codes, sponsor transaction policy, channel store, self-facilitating `X402BatchSettlement` with claim/settle and a `finalize_close` that chooses and fences its seal plan in one store transition, seals permissionlessly past the grace deadline, defers a distribute into an unusable payer refund account, and isolates a failing channel from the others submitted with it) and `protocols.x402.client.batch_settlement`; the suite is claimed in `python.toml` |
| `txv1-ts-mpp-no-transaction-versions`, `txv1-ts-mpp-client-v0-only`, `txv1-ts-mpp-server-no-version-admission` (with the `cross/charge-build-*/*/typescript` cases) | `@solana/mpp` charge and session request schemas parse `methodDetails.transactionVersions` strictly; the charge client negotiates the version (`maxTransactionVersion` for the signer's highest) and builds version 1 with the budget in the header; `verifyChargeTransaction` admits by the advertised set, refuses legacy, applies each version's size limits and the version-1 header caps (`typescript/packages/mpp/src/utils/transaction-versions.ts`) |
| `mpp-payment-page-legacy-build` (TypeScript and Rust; no vector covers the bundled page) | the `html: true` payment page compiled a legacy message, which the TypeScript and Rust charge verifiers refuse, so every “Continue with Solana” payment failed; it ignored `transactionVersions` too. The page now compiles version 0 (0x80 prefix, empty lookup-table section) and refuses a challenge that does not list version 0 (`html/src/transaction.ts`); the embedded assets are regenerated for every server, `payment-page.test.ts` runs the page build through `verifyChargeTransaction`, and the Playwright e2e test requires the paid response. Version 1 is not built by the page |
| pay-kit client `maxTransactionVersion` not forwarded to MPP | `createPayKitClient` passes it to `solana.charge`, so a version-0 signer builds version 0 for a `[0, 1]` charge (`typescript/packages/pay-kit/src/client/index.ts`) |
| TypeScript session server and client (the `session-open-*`, `session-voucher-verify-*`, `session-topup-*`, `session-close-*`, `session-use-*` and `session-build-*` vectors, previously unreachable from the testee): the open's declared channel not checked against the PDA of its own fields; the open and top-up instructions not compared account-for-account, extra payment-channels instructions beside the open skipped rather than refused, account privileges and client signatures unchecked (a forged payer signature or a writable mint passed); the sponsored top-up never co-signed (and, once co-signed, its transaction id read from the client wire before the sponsor signature existed); no authenticate-then-charge-metered `use` (draft-solana-session-00 Debit Processing, RULINGS SS5); a voucher accepted on an operator-signed channel; a non-base58 voucher signature reported as a bad signature; the settlement window off unless configured (Rust uses the grace period); a repeated close accepted; the client open builder not checking the challenge (network, decimals, `tokenProgram`, `channelProgram`, zero grace period), ignoring the challenged `tokenProgram`, and signing over a blockhash its cluster does not know (now checked by default against the challenged network's RPC when no `rpcUrl` is given) | `@solana/mpp` `createSessionServer` (`authenticateUse`, `chargeOperatorRequest`, `processUse`, `verifyOpenPreBroadcast`, `verifyTopUpPreBroadcast`, `verifyVoucherForAmount`, `processClose`), `verifyOpenTx`, `verifyTopUpTx`, `buildOpenPaymentChannelTransaction` |
| `txv1-ts-mpp-session-no-version-admission` (`vector/session-open-v1-not-advertised-reject` and the `session-open-*` vectors that configure `sessionOpenVerify.server.transactionVersions`) | `@solana/mpp` `session()` and `createSessionServer` take `transactionVersions` (default `[0]`, advertised as `methodDetails.transactionVersions` when not the default); `verifyOpenTx` and `verifyTopUpTx` admit the version before inspecting any instruction (legacy refused, as the Rust `check_envelope_without_legacy`), decode version-1 messages, and hold a version-1 header to the charge caps (no ComputeBudget instruction, `computeUnitLimit` required and at most 200,000, the priority-fee price cap, sponsored lower, and the 64 MiB loaded-accounts-data limit) |
| `subscription-ts-program-not-pinned`, `subscription-ts-currency-not-mint`, `subscription-ts-request-format`, `subscription-ts-plan-pullers-destinations`, `subscription-ts-recipient-ata`, `subscription-ts-push-mode`, `subscription-source-not-verified`, `subscription-ts-scope-accounts` | `@solana/mpp` subscription client and server |
| Python `subscription` suite unclaimed (no subscription intent) | `solana_pay_kit.protocols.mpp` subscription intent, activation client, offline activation verifier and active-subscription check, subscriptions program helpers; `subscription` claimed (2026-10-27). The end-to-end server stays open as `python-subscription-server-partial` |

## python-subscription-server-partial

**Cases:** none (the vectors stop before the broadcast; Python passes the
`subscription` suite). **Open since 2026-10-27.**

`SubscriptionServer` (`python/src/solana_pay_kit/protocols/mpp/server/subscription.py`)
ports only the offline half of the Rust kit's `verify_credential`
(`rust/crates/kit/src/mpp/server/subscription.rs:420-498`) plus
`verify_active_subscription`. Missing: reserving the activation signature
(replay protection, `signature_consumed`), broadcast and confirm,
`ensure_activation_landed` and `bind_confirmed_activation` (the landed
delegation matches the payer, plan and terms with a current authority), the
binding store, `verify_access_credential` for `type="proof"` access, and the
receipt. `verify_activation` refuses `type="proof"` credentials rather than
returning an unverified result; `python/README.md` marks the server ◐.
| `subscription-ts-route-binding-in-mppx`, the `subscription-active-*` and `subscription-instruction-*` limitations | `@solana/mpp` `subscription().verify` checks the HMAC and realm (`secretKey`/`realm`, falling back to `MPP_SECRET_KEY`/`MPP_REALM`; fails closed when neither gives them), method, intent, mint, recipient, program, Plan, network and the route's amount and period itself, as the Rust server does; new stateless `verifyActiveSubscription` (`@solana/mpp/server`) and `encodeSubscribeInstructionData` / `encodeTransferSubscriptionInstructionData` (`@solana/mpp`) |
| `@solana/pay-kit` spoke x402 v2 only (`x402-exact-v1-*` vectors, `cross/x402-exact-v1-build-*/*/typescript`) | `@solana/pay-kit` client answers a v1 challenge body with an `X-PAYMENT` envelope; its server binds a v1 credential by scheme and network (`bindX402ExactCredential`) and verifies it with the exact facilitator |
| `@solana/pay-kit` could not pin a caller-chosen payment-identifier id (`x402-ext-echo-payment-identifier-pinned-id`, `x402-ext-preserve-unknown-verbatim`) | `client.fetch(url, init, { paymentIdentifier })` |
| `charge-client-request-not-verified` (TypeScript: `charge-client-mis-signed-challenge/typescript/rust`) | `@solana/mpp` charge client `expectedRecipient` guard, set by the harness client adapter from `MPP_HARNESS_PAY_TO` |
| `x402-canonical-codes` (TypeScript: `x402-exact-cross-route-replay/rust/typescript`) | the ts-x402 server adapter maps `accepted_mismatch` and the transfer amount/mint/recipient mismatches to `charge_request_mismatch`, as the Rust harness server |

## Subscription findings (`subscription-*.json`, 2026-10-21)

From the `subscription` vectors (draft-solana-subscription-00, pinned as
`external/mpp-specs-solana` at `5c4a528`). Paths are file:line at the commit
that recorded them. Rust divergences are recorded on the cases
(`authored(Some(reason))`), so fixing the kit fails the case until the note
is removed.

## subscription-source-not-verified

**Cases:** `vector/subscription-verify-source-other-address-reject`,
`vector/subscription-verify-source-other-method-reject`
**SDKs:** typescript (Rust fixed: `verify_credential_source` in
`rust/crates/kit/src/mpp/server/subscription.rs`)

“If source is present, servers MUST verify that it uses the did:pkh:solana:
method and that its address matches the subscriber signer extracted from the
activation transaction.” The TypeScript server does not read
`credential.source` (`typescript/packages/mpp/src/server/Subscription.ts:230`).
It derives the payer from the transaction, so payment is unaffected, but an
application that logs or keys on `source` trusts an unverified value.

## subscription-ts-recipient-ata

**Cases:** every accepted `vector/subscription-build-*`
**SDKs:** typescript

`buildSubscriptionActivationTransaction` also creates the recipient's ATA
(`typescript/packages/mpp/src/client/Subscription.ts:353`, `:407`). The Rust
server's scope check refuses it (“Only one idempotent subscriber ATA creation
is allowed in activation tx”), so a TypeScript client cannot activate against
a Rust server, and the spec's list (“contain no instructions other than those
above plus optional compute-budget and memo instructions.”) does not allow it
either. See RULINGS SUB1.

## subscription-ts-program-not-pinned

**Case:** `vector/subscription-build-untrusted-program-reject`
**SDKs:** typescript

“Servers MUST pin its deployment address in methodDetails.subscriptionProgram,
and clients MUST validate that address before signing.” The TypeScript client
signs for whatever program the challenge names
(`typescript/packages/mpp/src/client/Subscription.ts:297`); with a Plan and an
authority owned by that program it builds and signs. Security-relevant: the
program receives the subscriber's signature and token account.

## subscription-ts-currency-not-mint

**Case:** `vector/subscription-build-currency-not-mint-reject`
**SDKs:** typescript

“Implementations MUST treat currency and methodDetails.mint as the same
value”. The client builds from `methodDetails.mint` and never compares it with
`currency` (`typescript/packages/mpp/src/client/Subscription.ts:264`), so a
wallet can display one token and sign a delegation over another.

## subscription-ts-request-format

**Cases:** `vector/subscription-build-amount-leading-zero-reject`,
`-zero-amount-reject`, `-period-count-leading-zero-reject`,
`-token-program-not-spl-reject`, `vector/subscription-period-count-*-reject`
(leading zero, sign, decimal point, exponent, whitespace)
**SDKs:** typescript

`Number(periodCount)` and `BigInt(amount)`
(`typescript/packages/mpp/src/client/Subscription.ts:273`, `:331`) accept
`"030"`, `"+30"`, `"30.0"`, `"3e1"` and `" 30"`; nothing on the client rejects
a zero amount or a tokenProgram other than SPL Token / Token-2022.

## subscription-ts-plan-pullers-destinations

**Cases:** `vector/subscription-build-plan-puller-unauthorized-reject`,
`-plan-no-destination-reject`, `-plan-two-destinations-reject`,
`-plan-other-destination-reject`
**SDKs:** typescript

The client reads the Plan and checks its mint, amount and period
(`typescript/packages/mpp/src/client/Subscription.ts:329`), but not that the
puller is `plan.owner` or in `plan.pullers`, nor that `plan.destinations` is
exactly the recipient.

## subscription-ts-push-mode

**Case:** `vector/subscription-verify-push-mode-reject`
**SDKs:** typescript

The server accepts `type="signature"` activations and fetches the
transaction (`typescript/packages/mpp/src/server/Subscription.ts:485`), and
the client offers `broadcast: true`. The profile defines activation as
`type="transaction"` only and says push-mode credentials “do not provide the
per-period enforcement required for this intent”. See RULINGS SUB2.

## subscription-ts-scope-accounts

**Cases:** `vector/subscription-verify-subscribe-other-plan-reject`,
`vector/subscription-verify-unrelated-authority-init-reject`
**SDKs:** typescript

`validateActivationInstructions`
(`typescript/packages/mpp/src/server/Subscription.ts:793-797`) checks
transfer_subscription's receiver and data but not subscribe's accounts (“uses
methodDetails.planAddress as the Plan account”), and accepts any
`initialize_subscription_authority`, including one for an unrelated mint.

## x402 batch-settlement findings (`x402-batch-settlement` vectors, 2026-10-21)

Recorded by the first run of the batch-settlement vector suite against the
pinned `scheme_batch_settlement_svm.md` (x402 @03b3919b) and the
transaction-version draft (x402-txv1 @3d723dd). The SDK sources were not
changed.

## batch-open-binding-memo

**Cases:** `batch-build-deposit-open`, `batch-build-terms-payment-flow-authorization`,
`batch-verify-open-accept`, `batch-verify-open-missing-binding-memo-reject`,
`batch-verify-open-foreign-binding-reject`,
`batch-verify-open-grace-period-mismatch-reject` (rust)

The spec binds every channel to one receiver authorizer at open: “The client's
open transaction carries, in addition to the seller/nonce Memo, a binding Memo
whose UTF-8 data is exactly:” `x402:batch-settlement:svm:rcvauth:v1:<key>`, and
the layout rule is “An `open` suffix also carries exactly one binding Memo
from section 3.” The Rust client emits the binding memo only for server-signed
channels (`x402/client/batch_settlement/payment.rs` `resolve_terms`), and the
server's `scan_channel_tx_layout` (`MemoPolicy::Required`) admits exactly one
memo, so it accepts an unbound open and refuses a conforming one with
`setup_transaction` at the memo scan, before decoding `grace_period` or the
binding key. The other open-path rejects (`diverting-distribution`,
`deposit-mismatch`, `stale-slot`, `future-slot`, `channel-pda-mismatch`)
therefore match by code only: Rust reaches the same `setup_transaction` at the
memo scan. They become discriminating once the server accepts the binding memo.

**Resolved in Rust:** the client adds the binding memo after the seller memo on
every open (both voucher modes), and the server's open policy
(`MemoPolicy::RequiredWithBinding`) requires exactly one seller memo and
exactly one binding memo, refusing a binding to any key other than its
`extra.receiverAuthorizer` with `receiver_authorizer_mismatch`. The server
always advertises a receiver authorizer (the fee payer's key unless
configured), and `check_channel_config` requires it on both sides. The kit
exposes `receiver_binding_memo` / `parse_receiver_binding_memo`.

## batch-refund-superseded-shape

**Cases:** `batch-build-refund`, `batch-verify-refund-*` (all but
`batch-verify-refund-with-amount-reject`), `batch-txv1-refund-v1-not-advertised-reject`,
`batch-wire-payload-refund-cooperative`,
`batch-wire-payload-refund-transaction-without-voucher-reject` (rust)

In the pinned spec a refund is a cooperative close by default: the client-mode
payload carries the accepted voucher (“| `voucher` | `BatchVoucher` | REQUIRED
in client mode.”), and the `request_close` transaction is “Omitted unless
retrying after `invalid_batch_settlement_svm_receiver_binding_unavailable`”.
The kit implements the superseded shape: `BatchPayload::Refund` requires
`transaction` and makes `voucher` optional, `build_refund` sends no voucher,
and the server refuses any refund carrying a voucher with `close_authorization`
(`check_no_cooperative_close`) while accepting one without. The
`request_close` envelope policy (`validate_request_close_transaction`) is
therefore unreachable with a conforming payload; the vectors pin the spec's
retry path (voucher plus transaction, binding unavailable).

**Resolved in Rust:** `BatchPayload::Refund` carries a `BatchRefund` whose
`RefundSigner` is exactly one of the client-mode voucher or the server-mode
proof (a refund with neither does not parse, under `payload_type`), with the
`request_close` transaction optional. `build_refund` builds the cooperative
refund (the accepted cumulative as a voucher) and `build_refund_request_close`
the retry. The server refuses a voucher other than its accepted cumulative
(`close_state`), a client-supplied `closeAuthorization`, a server-mode refund
(`payload_type`) and, without a transaction, a channel whose recorded
receiver binding is absent (`receiver_binding_unavailable`) or foreign;
otherwise it fences the record and closes cooperatively with
`settle_and_seal` plus the sealed `distribute`. The kit exposes
`close_authorization_digest`, `sign_close_authorization` and
`verify_close_authorization`.

## batch-claims-unbounded

**Cases:** `batch-wire-redemption-claim-empty-reject`,
`batch-wire-redemption-claim-five-entries-reject` (rust)

“`claims[]` MUST contain between one and four entries so the instruction pairs
fit in a legacy Solana transaction without address lookup tables.” The kit's
`BatchRedemptionPayload::Claim` is an unbounded `Vec`; the server never
receives a claim payload over the wire (it redeems through its own
`claim()`), so this only matters to a facilitator built on the wire type.

**Resolved in Rust:** `claims` and `channels` are a `RedemptionBatch`, whose
constructor and deserializer refuse fewer than one or more than four entries.

## batch-server-reject-codes

**Cases:** `batch-verify-accepted-{amount,pay-to,network}-mismatch-reject`,
`batch-verify-x402-version-1-reject`,
`batch-verify-top-up-{missing-receiver,frozen-payer}-ata-reject`,
`batch-txv1-top-up-v1-not-advertised-reject` (rust)

The Rust server refuses each of these for the right reason under another code.
`paymentPayload.accepted` differing from the route's requirements and a
non-v2 envelope come back as `channel_state` (the shared vocabulary uses
`accepted-mismatch` and `unsupported-version`, as for x402 `exact`). An
unusable settlement ATA comes back as `setup_transaction`; spec §7 names
`invalid_batch_settlement_svm_settlement_simulation` for “setup or
settlement-readiness simulation/checks failed before accepting the deposit”.
An unadvertised message version comes back as `setup_transaction`; x402-txv1
requires the facilitator to reject it “before inspecting any instruction,
with `unsupported_transaction_version`”.

**Resolved in Rust:** an `accepted` mismatch is `invalid_payment_requirements`
and a non-v2 envelope `invalid_x402_version` (the x402 v2 §9 standard codes;
the shared vocabulary maps them to `accepted-mismatch` and
`unsupported-version`, RULINGS B3), an unusable settlement ATA is
`settlement_simulation`, an unadvertised message version
`unsupported_transaction_version` (setup and `request_close` alike), and a
non-integer `extra.withdrawDelay` fails parsing with
`withdraw_delay_out_of_range`.

## batch-v1-loaded-limit-pinned

**Cases:** `batch-txv1-top-up-v1-loaded-limit-below-max` (rust)

x402-txv1: “`loadedAccountsDataSizeLimit` MUST be present”. The kit's
`DeclaredBudget::of` (`core/tx/budget.rs`) also requires it to equal the
runtime maximum (67108864), refusing a version-1 setup transaction that
declares a smaller limit. The spec sets presence, not a value, and lets a
sponsor tighten only the caps it names.

**Resolved in Rust (batch only):** the batch sponsor policy uses
`core::tx::check_v1_budget_caps_loaded_limit_present` (present, positive, at
most 67108864). `check_v1_budget_caps`, shared with MPP session and x402
`upto`, still pins the maximum
([upto-v1-loaded-limit-strict](#upto-v1-loaded-limit-strict)).

## batch-voucher-onchain-bindings

**Cases:** `batch-verify-voucher-onchain-closed-account-reject` (rust)

Phase 3 step 3 requires the channel to exist, be `Open`, and match
`payee == extra.feePayer`, the authorized signer, the grace period, the open
slot “and a distribution to `payTo` matching section 4.1”; a server MAY rely on
its mirrored snapshot only while it is fresh, and “A missing or stale snapshot
MUST fall through to facilitator verification”. The Rust server refreshes a
stale snapshot and re-checks the payer, payee, rent payer, authorizer, mint,
grace period, open slot and distribution hash, so a foreign payee or a
distribution that does not pay `payTo` is refused. It does not read the
account discriminator: an account carrying `ClosedChannel` still serves a
steady-state voucher.

**Resolved in Rust:** `decode_channel_account` refuses any account whose
discriminator is not `Channel` (1) with `channel_state`, so a refresh onto a
`ClosedChannel` account refuses the voucher.



## exact-lighthouse-assertion-variants

The canonical `scheme_exact_svm.md` §3.1 requires Lighthouse assertion
variants `2..=17`. `MemoryWrite`, `MemoryClose`, empty data and unknown
variants must be rejected before simulation. Go, Ruby, PHP and Lua accept
Lighthouse based only on its program ID. Their existing allowlist therefore
also accepts state-mutating instructions. The four shared rejection cases
record this gap. Rust, Python and the refreshed TypeScript dependency pass.


## exact-split-other-mint

`scheme_exact_svm.md` §5.1 says, "Every split shares the top-level asset;
a split MUST NOT name a different mint." Canonical `@x402/svm` 2.32.0,
`exact/splits.ts:parsePaymentLegs`, ignores an entry's `asset` field. The
shared `x402-split-build-other-mint-reject` case rejects in Rust, Python and
TypeScript. pay-kit's TypeScript client no longer relies on the package for
this check: its own exact scheme (`src/client/x402-exact-svm.ts`) refuses a
split naming another asset before any RPC work or signing.


## exact-split-sdk-gaps

The exact split corpus implements canonical `scheme_exact_svm.md` §5.
Rust and Python build and verify these payment legs. Go, Swift, Ruby, PHP and
Lua predate the extension. Their new case results record the precise gaps:
clients ignore split terms, and sponsors do not enforce the split layout or
its explicit ATA-rent capability. These gaps stay visible in their individual
expectation files. Server-only SDKs still cannot build payments.

## exact-client-funded-ata

The exact client must not accept recipient ATA rent outside the wallet's
quoted token spend. Section 5.4 states, "Client-funded ATA creation is not
part of this extension." Naming the payment wallet as `extra.feePayer`
does not authorize extra SOL rent. Rust, Python and TypeScript decline such
requests before signing. Go and Swift still sign them. Both primary and
split recipient flags are covered by shared rejection cases.

## exact-prefunded-ata

Section 5.4 requires creation for a marked recipient unless the client has
confirmed its ATA exists. A prefunded System Program account at the derived
address is not an initialized token account. Rust and Python inspect the
account program, base state, mint and recipient before omitting creation.
TypeScript does the same in pay-kit's own exact scheme, since canonical
`@x402/svm` 2.33.0 (`exact/client/scheme.ts`, `accountExists`) checks only
non-null account existence. The shared initialized-account control passes in
Go and Swift, but their prefunded-account case omits the required creation:
they ignore the primary creation flag. Their exact failing case remains
explicit.

Cross-verification also records the static-adapter boundary. A failed build
judgment expects rejection, but the prefunded account's missing creation
is caught by token-program execution, not static transfer matching. All
offline verifiers accept those otherwise matching transfers. These cells
record missing simulation coverage, not an extra static-check requirement
on sponsors. Go, Ruby, PHP and Lua additionally reject valid Rust, Python
and TypeScript builds because they do not support the authorized creation
instruction.
