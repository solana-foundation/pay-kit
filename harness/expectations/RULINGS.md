# Spec rulings

How the harness and every SDK read the specs where implementations disagreed.
Each ruling quotes the text it rests on. Quotes are in curly marks (“…”) and
`pkc req-lint` checks that every one still appears verbatim (whitespace and
markdown emphasis normalised; `...` elides) in the pinned specs:

- mpp-specs, pinned as the submodule `external/mpp-specs` at `782abae`
  (tempoxyz/mpp-specs `main`): `specs/core/draft-httpauth-payment-01.md`,
  `specs/methods/solana/draft-solana-charge-00.md`.
- x402, pinned as the submodule `typescript/external/x402` at `03b3919b`:
  `specs/x402-specification-v2.md`, `specs/schemes/exact/scheme_exact_svm.md`,
  `specs/extensions/payment_identifier.md`.

## MPP charge (Solana)

**C1. `currency` is `"sol"` or a mint address, never a symbol.**
“For native SOL, MUST be the lowercase string `"sol"`. For SPL tokens, MUST be
the base58-encoded mint address”. A server MAY accept a symbol in its own
configuration but MUST resolve it before it reaches the wire.

**C2. `decimals` is required for a mint and forbidden for SOL.** “MUST be
present when `currency` is a mint address; MUST be absent when `currency` is
`"sol"`.” Servers MUST emit it for mints and omit it for SOL. A client MUST
NOT assume a value; a mint challenge without `decimals` is refused
(`invalid-challenge`).

**C3. `tokenProgram` is resolved from the mint, never defaulted.** “If omitted,
clients MUST determine the correct token program by fetching the mint account
... If that lookup fails, returns an unexpected owner, or cannot be verified,
clients MUST reject the challenge rather than falling back to the Token
Program.” A known-currency table is a fallback and is not allowed on the
client. “MUST NOT be present when `currency` is `"sol"`.”

**C4. There are no `asset` / `payTo` fields in an MPP charge request.** The
request defines `amount`, `currency`, `description`, `recipient`,
`externalId` and `methodDetails`. Nothing may let `asset` or `payTo` override
`currency` or `recipient`.

**C5. `ataCreationRequired` obliges the client in both fee modes.** “When the
client is the transaction fee payer ... clients MAY include ATA creation
instructions only for split recipients, and MUST include one for each split
whose entry sets `ataCreationRequired: true`. Clients MUST NOT include ATA
creation instructions for the top-level `recipient` or any other owner.” The
sentence fixes the shape of a client-paid transaction; it does not oblige a
client to accept the challenge, and Client-Side Verification leaves split
acceptance to the client. A client that will not fund that rent declines the
challenge, which is conformant; it never builds a transaction without the
instruction. Rust's builders decline unless the caller opts in
(`PayerFundedAtaCreation::Include`), since the rent sits outside any amount
cap; the conformance testee opts in so the vectors can pin the client-paid
shape.

**C6. Clients order the compute budget as limit, then price, then the
transfer.** The charge method allows compute budget instructions (“and
optionally compute budget instructions”) and asks clients to set them
(“Clients SHOULD set a compute unit limit and priority fee appropriate for
current network conditions.”) but fixes no order. The x402 exact scheme does:
a legacy or version-0 single-payee transaction “MUST contain 3 to 7
instructions in this order”, Set Compute Unit Limit first, Set Compute Unit
Price second, the `TransferChecked` third. Every pay-kit client builds a
legacy or version-0 MPP charge in that order, so a fee-sponsored charge also
verifies on an x402 exact facilitator's static layout path. An MPP server
MUST NOT refuse a charge for its compute budget order: the cross matrix keeps
treating an otherwise valid build in another order as one every server
accepts. Vectors: `charge-build-compute-budget-order`,
`charge-build-compute-budget-order-sol`. Upstream: the charge spec could
state the order.

**C7. Push mode is opt-in on Pay Kit servers.** “Push mode does not require
the on-chain transaction to carry a challenge-specific marker.” A signature
can therefore match more than one challenge. Pay Kit rejects signature
credentials by default, before fetching the transaction or claiming the
signature, and only the boolean `true` opts in (a string such as `"false"`
does not). This is an SDK policy: the spec lists `type="signature"` as a
fallback and never requires a server to accept it. Opting in still cannot
override the fee sponsorship restriction (“Servers MUST reject
`type="signature"` credentials when the challenge specifies `feePayer:
true`.”), so a server that configures both refuses to start (TypeScript and
Ruby; the other servers reject each such credential at verification).
No vector expresses this rule: a charge verify vector carries a
`transaction` and no server configuration, so the testee cannot be told
whether push mode is on. The TypeScript, Ruby, Python and Lua server tests
share `test/fixtures/charge-push-policy.json` instead; Rust, Go and PHP take
a typed boolean and test their default in their own suites.

## MPP core

**P1. An unterminated quoted-string is a grammar error.** The challenge uses
“auth-param = token BWS "=" BWS ( token / quoted-string )”, and “Unknown
parameters MUST be ignored by clients” governs well-formed parameters. A parser
MAY ignore a malformed unknown parameter (the canonical mpp-tools golden, which
assigns that case to the Python adapter only) or reject the header with
`parse_error`. Either is conformant; a pathological parse time is not.

## x402 v2

**X1. `PaymentRequirements` has exactly the spec's fields.** `scheme`,
`network`, `amount`, `asset`, `payTo`, `maxTimeoutSeconds`, `extra`. There is
no `protocol` field; clients MUST NOT require one. Servers MAY add fields, and
clients ignore what they do not understand. That covers the legacy aliases some
servers still send beside the x402 fields (`recipient`, `currency`, top-level
`decimals`, `tokenProgram`, `recentBlockhash`, `feePayerKey`): a client reads
each term from its x402 field only and never lets an alias replace it, so the
signed transfer pays what the echoed `accepted` names. Only `amount` and
`maxTimeoutSeconds` fall back to the v1 names a legacy credential uses. Vector:
`x402-exact-v2-build-ignores-non-spec-fields`.

**X2. `amount` is atomic units.** “Required payment amount in atomic token
units”. A server MUST NOT put a decimal or human price on the wire. A server
SDK that accepts a human price converts it with the asset's decimals and
validates the result is a positive integer at construction.

**X3. Extensions are echoed, never trimmed.** “The client must include at least
the info received; it may append additional info but cannot delete or
overwrite existing info.”

**X4. A server verifies a credential only under an offer it makes for that
route.** The 402 `accepts` is the “Array of payment requirement objects
defining acceptable payment methods”, and a credential's `accepted` is the
“PaymentRequirements object indicating the payment method chosen” from it. A
server therefore MUST NOT verify a credential for a protocol it would not
advertise for the route. In pay-kit terms: a gate whose `accept` (explicit or
inherited) omits a protocol never hands that protocol's credential to its
adapter, and a gate with fees is verified over x402 only by an SDK whose x402
verifier checks every split leg; otherwise x402 is dropped from the gate and
its adapter refuses the gate. The spec leaves dispatch to the server, so this
is a harness reading. It is middleware selection, not a single-shot verify,
so no vector expresses it; the SDKs pin it with unit tests (PHP
`RequirePaymentTest`, Go `middleware_accept_test.go`). Found as PHP #366.

## x402 exact on SVM

**S1. `extra.feePayer` is required; decimals are not in `extra`.** The scheme
“requires the following inside the `extra` field”: `feePayer`, plus optional
`memo`, `recentBlockhash`, `lastValidBlockHeight`. A client needing decimals
for `TransferChecked` reads the mint account. An `extra.decimals` sent by a
server is a non-spec hint a client MAY use, but a client MUST work without it.
Only the sponsor named in `extra.feePayer` can co-sign and broadcast the
payment, so a server with no sponsor does not advertise `exact` (and, per X4,
does not verify it), and a client refuses an `exact` offer without
`extra.feePayer` before signing instead of paying its own fee; a client that
accepts both protocols then moves to the next offer or protocol (PAY1).
Vector: `x402-exact-v2-build-missing-fee-payer-reject`.

**S2. The client builds a real transfer with a memo.** “Clients MUST include a
Memo instruction containing either the value of `extra.memo` (when present) or
a random nonce (at least 16 bytes, hex-encoded for UTF-8 compliance).” The
fee payer is `extra.feePayer`, whose signature slot is left empty.

**S3. Verification inspects the transaction.** A verifier MUST find “exactly
one” `TransferChecked` of at least `amount` of `asset` to the ATA of `payTo`,
MUST keep the fee payer out of every instruction's accounts (§2.1.1), and, when
`extra.memo` is present, MUST verify exactly one matching Memo. A server that
accepts a credential without decoding its transaction does not conform.

**S4. `payment-identifier` with `required: true` and no id is a 400.** The id is
16–128 characters of `[A-Za-z0-9_-]`. A server that advertises the extension
as required MUST reject a payload without a valid id.

**S5. Overpayment is tolerated; an exact-amount sponsor is conformant too.**
scheme_exact_svm.md §1.4: “A matching transfer MAY exceed
PaymentRequirements.amount ... it MUST NOT be less.” The generic
scheme_exact.md SVM bullet once required the transferred amount to equal
maxAmountRequired; it now agrees with the network binding (“Amount: the
transfer to `payTo` MUST be at least `amount`”). But §3.1 still says “exact
amount match are enforced on both layouts”, and §2.3 lets a sponsor refuse a
scheme-valid transaction (“A transaction MAY be valid under the `exact` scheme
while being rejected by a sponsor's policy.”). The Rust sponsor accepts
overpayment; `x402-exact-verify-overpayment-accept` pins that and also
admits `reject amount-mismatch` (`expect.alsoConformant`). Upstream: align
the §3.1 wording with §1.4.

**S6. A cap on limit times price is sponsor policy, not spec.**
scheme_exact_svm.md §2.2.1: “Sponsors SHOULD bound their fee exposure by
enforcing maximum compute unit limits and maximum compute unit (priority fee)
price”, with reference defaults of 400,000 units and 5,000,000
micro-lamports per unit, each capped on its own. Capping each field alone
still lets the largest limit pair with the largest price, so the pay-kit
sponsors also bound the fee they pay as the product, at 2,000 lamports; a
200,000 unit limit at 5,000,000 micro-lamports per unit (each within its own
cap, a 1,000,000 lamport fee) is refused as `compute-price-over-cap`. The spec
fixes no such total, so it is a stricter local policy (“Sponsors MAY
introduce stricter limits but MUST NOT relax the §2.1 MUSTs.”): the vectors
pin pay-kit's reject and also admit `accept` (`expect.alsoConformant`).
Vector: `x402-exact-verify-priority-fee-over-cap-reject`. A version-1 header
`priorityFee` is the same product; the txv1 per-unit cap (5 lamports per
unit) is spec and holds below it, and `x402-verify-v1-priority-fee-{at,over}-cap-*`
pin that boundary at a 300 unit limit, where it binds before the total does.
The same policy covers the payment-channel transactions an x402 sponsor
co-signs (upto `open`, batch `open`, `top_up` and refund `request_close`),
whose spec ceilings (400,000 units, 5,000,000 micro-lamports) are absolute
maxima a sponsor MAY tighten (“A sponsor MAY apply a stricter local policy for
compute-unit limit, compute-unit price, and required-signature count”);
without a declared limit pay-kit charges the price on the runtime default of
200,000 units per non-ComputeBudget instruction. Vectors (reject, or accept):
`x402-upto-verify-{priority-fee,implicit-limit-priority-fee,v1-priority-fee-over-sponsor}-*`
and `batch-verify-top-up-{priority-fee,implicit-limit-priority-fee}-over-cap-reject`,
`batch-txv1-top-up-v1-priority-fee-over-sponsor-cap-reject`.

## x402 upto on SVM

**U1. `openSlot` and `recentSlot` are numbers on the wire; verifiers accept the
decimal-string form too.** The pinned table reads “| openSlot | number | u64
slot encoded in the open instruction and used as a channel PDA seed. |” and
“| recentSlot | number | no |”. Every implementation emits decimal strings
(the session method's convention). Vectors use the string form everywhere
except `x402-upto-verify-open-slot-number-accept` and
`x402-upto-build-recent-slot-number`, which pin the spec's number form as
accepted; a verifier that also accepts the string form is not in breach (the
table types what a producer emits). Upstream: make the table say decimal
string, or require both parsers to accept both.

**U2. The read-only verify preflight runs the deposit's static checks, the
channel-exists read included.** “Facilitator /verify is not part of this
ordering; it MAY be offered as a read-only preflight of the same static checks
below without co-signing or broadcasting open.” Step 4 (“Confirm the channel
account does not already exist.”) is a read, not a write, so a preflight that
answers valid for an already-opened channel misreports the deposit's outcome.
`x402-upto-verify-channel-already-open-reject` serves the channel account from
the fixture RPC.

**U3. Offline verify stops before the broadcast.** Vectors judge everything up
to and including the fee payer's co-signature (steps 0 to 7 and the acceptance
policy); settlement readiness (step 8, simulation), the broadcast and the
on-chain rebind (steps 9 and 10) need a validator and are interop scenarios.
Open-slot freshness against the challenged slot is program-enforced (“The open
instruction still enforces the program's slot window.”), so no vector requires
a verifier to pre-check it.

## MPP session (Solana)

Pinned `specs/methods/solana/draft-solana-session-00.md` in
`external/mpp-specs` at `782abae`; the session server and client cases are
`rust/crates/conformance/src/cases/session_server.rs`.

**SS1. A close voucher below `acceptedCumulative` is refused.** Close
authentication reads “A voucher with `cumulativeAmount > settled` advances
settlement. A voucher at or below `settled` MUST equal the server's
`acceptedCumulative`, authenticates close only, and MUST NOT be submitted as a
settlement update.” and the procedure “use the supplied voucher only when
`cumulativeAmount > settled`; otherwise treat it only as close authentication
after verifying it equals `acceptedCumulative`.” The text is silent on a
voucher strictly between the on-chain `settled` and the server's
`acceptedCumulative`. Settling it would seal below what the server already
accepted, and voucher verification is against the durable watermark: “Verify
`cumulativeAmount > acceptedCumulative` using the server's durable watermark,
even when on-chain `settled` lags.” So a close voucher either exceeds
`acceptedCumulative` (and advances settlement) or is the accepted voucher
itself (and only authenticates); anything else is refused
(`cumulative-amount-mismatch`). Upstream: say `acceptedCumulative` where the
close text says `settled`.

**SS2. A single-shot voucher has no idempotent replay.** “Voucher submissions
with `cumulativeAmount <= acceptedCumulative` and no matching cached
idempotent response MUST be rejected and MUST NOT reduce channel state.” A
verify vector carries no `Idempotency-Key` and no cached response, so the
exact highest voucher presented again is a reject
(`cumulative-amount-mismatch`); the testee drives the SDK's metered voucher
acceptance at the challenged `amount` (Rust: `verify_voucher_for_amount`).
Retries with an idempotency key are an interop scenario.

**SS3. Codes the spec does not name.** The spec fixes only the problem types
(“Servers MUST use the standard problem types defined in
{{I-D.ryan-httpauth-payment-01}}: `malformed-credential`,
`invalid-challenge`, and `verification-failed`.”), so the vectors refine
them: an `open` envelope that disagrees with the challenge or with the
decoded transaction (payee, mint, splits, grace period, deposit argument,
`openSlot` window, idle-timeout selection, accounts, privileges, blockhash,
`authorizedSigner`) is `open-binding-mismatch`; a declared or decoded channel
that is not the PDA derived from the open parameters is `channel-id-mismatch`
(as is a voucher, close or top-up bound to another channel than the one it
names); an instruction outside the open or top-up is `unexpected-instruction`;
a fee payer other than the policy's is `fee-payer-mismatch`; a deposit below
`minimumDeposit` or zero, a top-up amount that disagrees or is zero, and a
voucher increment below the challenged price are `amount-mismatch`; the
bearer proof is `authentication-invalid` (also a voucher action on an
operator-signed channel); a close that carries the wrong authentication field
for its mode is `close-authorization`; a voucher signature or signer is
`voucher-signature`; monotonicity is `cumulative-amount-mismatch`, the deposit
ceiling `cumulative-exceeds-deposit`; a pending forced close is
`channel-closing`, a sealed channel `close-state`, an unknown channel
`channel-state`; a credential that does not parse is `invalid-payload`; and a
client refusing a challenge is `invalid-challenge`.

**SS4. Offline open verify stops before the broadcast.** Vectors judge every
check the server makes before it signs, pays fees or broadcasts, against the
challenged `recentSlot` (“satisfies the open-slot window relative to both the
challenged `recentSlot` ... and the window against the server's current view
of the cluster slot”). The live-slot window and the post-confirmation
channel-state checks (step 14) need a validator and are interop scenarios.
No session vector pins a version-0 address lookup table: the base draft
resolves them (“Validate the complete compiled message — resolving any
version-0 address-lookup-table entries — not just the channel
instruction.”), the transaction-versions draft rejects them.

**SS5. The operator's own metered voucher is not caller authentication.**
`Action: "voucher"` reads “In `operator` mode, vouchers are
operator-generated settlement artifacts and MUST NOT authenticate the
caller.” Debit Processing authenticates first (“Authenticate `client` mode
with a valid voucher, or `operator` mode with a valid `use` proof.”), then
charges (“For `operator`, sign a voucher for `acceptedCumulative + cost` and
atomically persist that voucher, the new `acceptedCumulative`, and
`spentAmount += cost`.”), and `Action: "use"` says “After authenticating the
request, the operator meters the delivered service and signs the
corresponding cumulative voucher.” When cost is known only after generation
the server MUST “persist the operator-signed voucher before releasing the
response bytes whose cost it authorizes.” So the prohibition covers a voucher
a caller presents: a `voucher` action on an operator-signed channel is
refused (`authentication-invalid`, SS3). The operator signing and persisting
its own cumulative voucher for a request already authenticated with `use` is
the charge the spec requires, and an SDK must let it advance
`acceptedCumulative` by a metered amount, not only by the challenged
`amount`. The `session-use-*` vectors pin it: the persisted voucher's
`cumulativeAmount` is `acceptedCumulative` plus the metered cost; a `use`
whose proof is not the one bound at open, or that reaches a client-signed
server, is `authentication-invalid`; one that would pass the deposit is
`cumulative-exceeds-deposit`. The spec charges a request's cost but does
not say how a request metered as it is served is charged more than once;
this ruling reads `meteredAmount` as the request's running total under its
`(challengeId, Idempotency-Key)`, and each charge as paying only what the
request was not yet charged. So a retry at or below the recorded total
returns the recorded voucher and charges nothing (“Replaying an already
processed request MAY return the cached receipt and MUST NOT change channel
state or deliver additional service.”), a higher total charges the
difference, and the key recorded under another challenge is
`invalid-challenge`. The spec does not say a zero cost is
refused; that part is this ruling. A zero charge would persist a voucher equal
to `acceptedCumulative`, and “Equal or lower amounts MUST be rejected for
metered voucher acceptance unless they are exact idempotent replays handled
per "Concurrency and Idempotency".” (with “unused reserved capacity MUST NOT
advance the voucher”), so a metered cost of zero is `amount-mismatch`: the
host records nothing for a request it did not charge. Upstream:
proposed in tempoxyz/mpp-specs `feat/solana-session-operator-hardening`.

## MPP subscription (Solana)

Pinned as the submodule `external/mpp-specs-solana` at `5c4a528`
(solana-foundation/mpp-specs `feat/solana-subscriptions`):
`specs/methods/solana/draft-solana-subscription-00.md`.

**SUB1. The subscriber's own idempotent ATA creation is tolerated; no other
ATA creation is.** The client list says the activation must “contain no
instructions other than those above plus optional compute-budget and memo
instructions.”, while the server's scope check forbids only “no other
subscriptions-program, system-program, or token-program instructions;
compute-budget and memo instructions are permitted.” Neither names the
Associated Token program. Both SDK clients prepend a `CreateIdempotent` of the
subscriber's own ATA so a first-time wallet can activate; it moves no tokens.
Until the draft lists it, vectors accept that one instruction and reject any
other ATA creation (the recipient's, a third party's) as
`unexpected-instruction`, on the client list's closing MUST: the activation
must “contain no instructions other than those above plus optional
compute-budget and memo instructions.” Creating the recipient's ATA moves no
funds away from `recipient`, so the writable-account rule is not what refuses
it; it is an instruction the list does not name. Upstream: list the
subscriber's idempotent ATA creation explicitly.

**SUB2. Activation is `type="transaction"` only.** “Solana subscription
activation uses type="transaction".” and “Solana transactions containing
standalone SPL Token Approve instructions and push-mode hash credentials do
not provide the per-period enforcement required for this intent.” A
`type="signature"` (push-mode) activation is rejected (`invalid-payload`).

**SUB3. Expiry boundaries are inclusive at `now`.** “The activation
challenge's expires auth-param limits creation of the binding” and “Servers
MUST NOT treat activation as successful if subscriptionExpires is present and
the activation transaction settles at or after that timestamp.” Vectors pin
`nowSeconds`: an `expires` or `subscriptionExpires` equal to it rejects
(`challenge-expired`, `subscription-expired`), one second later accepts. A
cancellation (`delegation.expires_at_ts`) equal to `now` has taken effect:
“a non-zero timestamp only blocks renewal once the current time is at or
after that timestamp.”

**SUB4. The subscription authority is initialized before the activation,
not inside it (spec bug).** The client list says the activation must
“contain an `initialize_subscription_authority` instruction prepended only
when the `(subscriber, mint)` authority does not yet exist on-chain;”. But
`subscribe` commits the subscriber's signature to the authority's `init_id`,
which the program sets when `initialize_subscription_authority` lands (from
that slot), and every later access check must “require its current `init_id`
to equal the delegation header's `init_id`.” A client that signs one
transaction carrying both instructions cannot know the slot it lands in, so
it cannot sign the `init_id` `subscribe` needs: the prescribed shape cannot be
built. The Rust client sends `initialize_subscription_authority` first, in
its own subscriber-signed and subscriber-paid transaction, reads the
resulting `init_id`, then signs the activation; the Rust server refuses an
activation carrying the instruction (`invalid-payload`). The vectors do not
depend on it: every subscription fixture serves an existing authority, so no
conformant activation carries the instruction, and
`subscription-verify-unrelated-authority-init-reject` refuses one for another
mint (`unexpected-instruction`). Upstream: drop the prepended initialization from
the activation list and say the authority MUST exist before the client signs
the activation (or let `subscribe` take the `init_id` from the same
transaction).

**SUB5. An activation carries no address lookup table.** The draft does not
name lookup tables, but the server MUST verify that the activation “uses a
receiver ATA whose token-account owner equals `recipient`;” and the other
accounts of the scope list. An account loaded from a lookup table is not in
the transaction: the server can only check it by trusting the table's
current on-chain contents, which the table's authority may change before the
transaction lands, and under fee sponsorship it co-signs whatever the table
resolves to. As on the charge and session paths, the envelope check refuses
any lookup table before the scope check (`invalid-payload`):
`subscription-verify-receiver-in-lookup-table-reject`, paired with
`subscription-verify-activation`. Upstream: state the static-accounts rule in
the activation's server checks.

## x402 batch-settlement on SVM

Pinned `scheme_batch_settlement_svm.md` (x402 @03b3919b); transaction-version
rules from the x402-txv1 draft (`external/x402-txv1` @3d723dd).

**B1. A client-mode voucher steps the server's watermark by exactly the
amount.** Phase 3: “In client mode, require `maxClaimableAmount ==
chargedCumulativeAmount + PaymentRequirements.amount` and `maxClaimableAmount
<= channel.deposit`.” The verify vectors take the verifying party's role as
the resource server that owns `chargedCumulativeAmount` (the store record is
the vector's `batchServerChannel`), so `charged + amount + 1` is rejected
with `cumulative-amount-mismatch`. A stateless facilitator cannot apply this
rule: it sees only onchain `settled`, and the txv1 draft gives it a floor
instead (“the facilitator MUST require `maxClaimableAmount >= Channel.settled +
PaymentRequirements.amount`”). The vectors whose verdict rests on the store
record alone (above, below and at the charged watermark, a close-pending
mark, a refund at an older accepted cumulative) carry
`batchVerdictFromStore: true`; a testee whose only verify entry point is a
stateless facilitator reports them unsupported, since it cannot express the
resource server they judge.

**B2. A client-mode refund carries the voucher.** “| `voucher` | `BatchVoucher`
| REQUIRED in client mode.” The `request_close` transaction is the retry path
after `invalid_batch_settlement_svm_receiver_binding_unavailable`. A
single-shot verifier holds no receiver binding, so the refund vectors pin
that retry (voucher plus transaction) and judge the `request_close` policy.

**B3. Codes the spec does not name.** An `accepted` that differs from the
requirements is `accepted-mismatch` and a non-v2 envelope `unsupported-version`
(the x402 `exact` vocabulary); a client refusing an offer it may not act on
(untrusted server-mode operator, `extra.operator` in client mode, a malformed
requirement) is `invalid-challenge`; wire objects that do not parse are
`invalid-payload`.

**B4. A voucher signature verifies as the claim's precompile verifies it.**
Phase 3: “In client mode, verify the Ed25519 signature over the 50-byte voucher
message using `channelConfig.payerAuthorizer`.” The text does not say which
Ed25519 verification, but the voucher is only worth what the claim redeems:
“For each claim it emits an Ed25519 precompile instruction immediately
followed by the program `settle` instruction.” The Solana Ed25519 precompile
verifies strictly (ed25519-dalek `verify_strict`): it refuses a small-order or
noncanonical signer key and a small-order `R`, which a cofactorless check
(Go's `ed25519.Verify`, OpenSSL through WebCrypto) accepts. A payer controls
both its `payerAuthorizer` and its signatures, so a server that verifies
loosely serves requests against vouchers it can never claim and the payer
spends its deposit for free. The verify vectors therefore reject an identity
`R` signed by the real authorizer and a small-order `payerAuthorizer` with
`voucher-signature`: `batch-verify-voucher-identity-r-reject` (pairs with
`batch-verify-voucher-accept`) and
`batch-verify-voucher-small-order-authorizer-reject` (pairs with
`batch-verify-voucher-delegated-authorizer-accept`). Upstream: name the
precompile's strict verification in Phase 3 step 1.

## Transaction versions (SIMD-0385)

Pinned drafts: `external/mpp-specs-txv1` (solana-foundation/mpp-specs
feat/solana-transaction-versions `77aa6a1`, charge and session) and
`external/x402-txv1` (x402-foundation/x402 PR 3473, merged; solana-foundation/x402
`f7043a1`, scheme_exact_svm.md §1.5).

**T1. `transactionVersions` is an array of the integers 0 and 1, read as a
set.** MPP: “Each entry is the integer `0` or `1`, the Wallet Standard
`supportedTransactionVersions` vocabulary without `"legacy"`.” x402: “Entries
MUST be the JSON integers `0` and `1` only.” Neither text allows a string entry, a bare
integer or another version, so an MPP charge or session request carrying one
is malformed and the SDK's request type refuses it (`invalid-payload` in the
wire vectors). A repeated entry names the same version: `[1, 1]` advertises
{1}, and a client builds version 1. x402 is explicit about the rest: “A
client or server MUST treat a field containing any non-integer entry (a
string, null, or "legacy") or any integer other than 0 or 1 as invalid and
fail closed with unsupported_transaction_version.” An x402 client therefore
refuses the whole offer (`unsupported-version`) rather than dropping the
entries it does not know and building from the rest
(`x402-build-unknown-entry-reject`, `x402-build-string-entry-reject`,
`x402-build-legacy-only-reject`).

**T2. Present and empty is not absent.** Only an omitted field defaults:
MPP “Defaults to `[0]` when omitted”, x402 “When the field is absent, the
accepted set is `[0]`.” An empty array advertises nothing. MPP: “Clients MUST
build one of the advertised versions”, which no build satisfies; x402: “It
MUST fail with `unsupported_transaction_version` when the intersection is
empty.” A client refuses (`unsupported-version`).

**T3. Legacy.** MPP charge and session: “servers MUST NOT advertise
`"legacy"` and MUST reject a legacy message.” x402: “A facilitator MAY keep
accepting legacy messages from existing clients for backward compatibility”,
so the x402 vectors pin no legacy verify verdict; clients of both protocols
never build legacy.

**T4. Reject codes.** A version the server does not accept is
`unsupported-version` for both protocols (MPP: the `malformed-credential`
problem type “before inspecting any instruction”; x402
`unsupported_transaction_version`), as is a client that can build no
advertised version. A lookup table, a size over the version's limit, or a
version-1 header without `computeUnitLimit` or `loadedAccountsDataSizeLimit`
is `invalid-payload`. A ComputeBudget instruction in a version-1 message is
`unexpected-instruction` for MPP charge (“Any unexpected instructions MUST
cause rejection.”), `invalid-payload` for x402 exact (the static layout
mismatch), `unexpected-instruction` for an upto open (an instruction outside
the open) and `setup-transaction` for a batch top-up. A version-1 header over
the compute caps is `compute-limit-over-cap` / `compute-price-over-cap` for
x402 exact and upto. A charge or session server accepts exactly the versions
its challenge's `methodDetails.transactionVersions` lists; an x402 sponsor
its own configured set (`input.x402ServerTransactionVersions`,
`batchServer.transactionVersions`), since “The sponsor enforces its own
accepted set; it does not read `PaymentRequirements.extra.transactionVersions`.”
That set has no default (“When the field is absent, the accepted set is
`[0]`” is about the advertised field), so every vector whose verdict depends
on it states it; an SDK whose sponsor cannot be narrowed reports those
unsupported.

## Signatures (both protocols)

**SIG1. A server verifies every client signature over the message before it
claims, co-signs or sends it.** Neither text says so in one sentence, but both
assume it. MPP charge pull-mode verification lists “the transfer authority is
signed by the client;” before the server signs, and x402 requires that
“Settlement success MUST reflect actual on-chain effects, not simulation
alone.” A signature that does not verify over this message names some other
transaction: a server that claims it as the payment's id, keeps it as pending
when the send fails without preflight data (the node's signature-failure
reply), and later reconciles it by its on-chain status serves the resource for
a payment that never happened. So the signature list must have exactly
`num_required_signatures` entries, every slot but the server's own must verify,
and a failure is a definite refusal: nothing is claimed, nothing is sent.
Vectors: `charge-verify-forged-client-signature-reject`,
`charge-verify-sponsored-forged-client-signature-reject`,
`charge-verify-sponsored-truncated-signatures-reject`,
`x402-exact-verify-forged-client-signature-reject`,
`x402-exact-verify-truncated-signatures-reject`. Upstream: state the check in
both specs' verification steps.

## Paying clients (both protocols)

**PAY1. A client that sent a credential never pays that request again over
another rail.** Neither spec covers a client that accepts both protocols. MPP
has the client pick one challenge (“clients SHOULD select one based on their
capabilities and user preferences”) and send one credential (“Clients MUST
send only one Payment credential in the subsequent request”). x402 warns that
a failed settlement can still land (“the transaction may still confirm on
chain”) and that the caller must “reconcile on chain before deciding whether
to retry”. Read together: once the paid retry has left the client, its outcome
is final for that request. A transport error, timeout, cancellation or any
error the send raises goes to the caller, and a 402 or 5xx answer is returned
to the caller unchanged. The client never takes either as a reason to build a
credential for the other protocol, because the first one may already be
settled.

The rule, stated once for every client that accepts both protocols: offers
are tried in the caller's preference order, x402 first unless the caller
orders MPP first. Before anything is sent, an offer that is missing, denied
by the client's permissions, or cannot be built and signed (a term the
builder cannot read, an RPC read that fails, an `exact` offer without
`extra.feePayer` per S1) moves the client to the next offer or protocol. The
catch covers building and signing only, never the paid send. When no offer
can pay, the client reports the permission denial if there was one,
otherwise the first build error (Rust, TypeScript; Kotlin from its outermost
interceptor), and sends nothing; Python logs the build error and returns the
402. Registration order of per-protocol handlers never decides.

A vector cannot express this (it is a send, a failure and a second
decision), so every auto-paying client covers it with unit tests: Rust
`client::tests` (`*_falls_back_*`, `build_error_is_returned_*`), Python
`test_paykit_client_permissions.py` (`test_paid_*`), TypeScript
`client.test.ts` (`rail selection and the paid retry`), Kotlin
`StackedInterceptorsTest`. Go and Swift clients answer one protocol each and
have no fallback. Upstream: state the rule in the core spec's client section
and in x402 §9.

## Harness consequences

- Where the specs leave a verdict to the implementation (a sponsor's
  stricter local policy, two checks in no prescribed order, a rule stated for
  another instruction), a vector pins the Rust kit's verdict and lists the
  other conformant ones in `expect.alsoConformant`, with the reason
  (`alsoConformantReason`). The judge passes either; an accepted build is
  still judged on its artifact.
- Vectors encode these rulings. Runners pass chain state through the fixture
  RPC (`input.rpcUrl`) and MUST NOT inject defaults, resolve token programs or
  apply field precedence themselves.
- Every verify vector carries a real transaction filled by `pkc fill`
  (`rust/crates/conformance`): charge verify vectors pin the Rust kit's
  build, x402 verify vectors the §3.1 static layout. Build vectors carry no
  pinned transaction.
