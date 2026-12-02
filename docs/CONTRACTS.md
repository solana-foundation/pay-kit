# Contracts

## x402 exact splits

Rust and Python follow `scheme_exact_svm.md` section 5 in the pinned canonical
x402 checkout. `amount` is the total. `extra.splits` contains at most eight
absolute carve-outs. The primary remainder must be positive. Split labels
stay in `accepted`; only `extra.memo` becomes a transaction Memo.

Sponsors opt in with `max_splits`, default zero, and
`ata_creation_sponsored`, default false. These settings belong to the sponsor,
never to payer-controlled `accepted`. Their supported advertisement uses
`maxSplits` and `ataCreationSponsored`. Issuance and verification use the same
limits. Clients validate terms before signing and always use the named fee
payer for authorized idempotent ATA creation.

Rust exposes `SplitPolicy`, a checked `X402::with_split_policy` builder and
`verify_exact_versioned_transaction_with_policy`. `verify_exact_transaction` and
`verify_exact_versioned_transaction` retain the default policy. Confirmed
receipt matching verifies every declared leg and rejects undeclared asset
transfers. `X402::exact_requirements_with_splits` adds typed split terms to
an ordinary route without changing existing `ExactOptions` literals.
Python adds the same policy fields to `X402Config` and keyword arguments to
`ExactVerifier.verify`. Both SDKs reject undeclared transfers, differing
funding authorities, duplicate recipients and unauthorized ATA instructions.

Python fee-bearing gates preserve their protocol preference. The middleware
only offers exact when `X402Config.max_splits` covers the route. Its
`fee_within` and `fee_on_top` amounts become absolute `extra.splits` entries.
The route's top-level total includes on-top fees. Raw canonical route terms
also support the per-recipient `ataCreationRequired` flags.

Clients reject requests that name the signing payment wallet as `feePayer`
while marking any recipient for ATA creation. Token spend approval does not
authorize extra SOL rent. This check covers primary and split recipients and
runs before recipient-account lookups or signing.

A funded System Program account does not confirm that an ATA exists. Clients
omit creation only after confirming initialized token state for that mint,
recipient and token program at the derived address.
