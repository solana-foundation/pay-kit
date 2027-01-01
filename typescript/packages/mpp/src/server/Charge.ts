import {
    address,
    getBase64Codec,
    getCompiledTransactionMessageDecoder,
    getTransactionDecoder,
    isTransactionPartialSigner,
    type TransactionPartialSigner,
} from '@solana/kit';
import { findAssociatedTokenPda } from '@solana-program/token';
import { Challenge, type Credential, Errors, Method, PaymentRequest, Receipt, Store } from 'mppx';
import { Transport } from 'mppx/server';

import {
    ASSOCIATED_TOKEN_PROGRAM,
    COMPUTE_BUDGET_PROGRAM,
    DEFAULT_RPC_URLS,
    defaultTokenProgramForCurrency,
    MEMO_PROGRAM,
    resolveStablecoinMint,
    stablecoinSymbolForCurrency,
    SYSTEM_PROGRAM,
    TOKEN_2022_PROGRAM,
    TOKEN_PROGRAM,
    validateNetwork,
} from '../constants.js';
import * as Methods from '../Methods.js';
import {
    acceptedTransactionVersions,
    advertisedTransactionVersions,
    checkTransactionEnvelope,
    checkV1BudgetCaps,
    type CompiledMessageView,
    normalizeCompiledMessage,
    type TransactionVersion,
    V1_MAX_TRANSACTION_SIZE,
} from '../utils/transaction-versions.js';
import {
    assertReportedTransactionVersion,
    assertTransactionSignaturesVerify,
    coSignBase64Transaction,
    transactionSignatureFromBase64,
} from '../utils/transactions.js';
import { PAYMENT_UI_JS } from './html-assets.gen.js';
import { checkNetworkBlockhash } from './network-check.js';
import {
    beginGrantReplayKey,
    claimConsumedSignature,
    claimReplayKey,
    confirmLegacyForGrant,
    consumedBeforeLedger,
    consumedSignatureKey,
    consumeReplayKey,
    hasBegunGrant,
    inspectReplayKey,
    legacyConsumedSignatureKey,
    ownsConfirmedLegacy,
    releaseReplayKey,
} from './replay.js';

/**
 * Creates a Solana `charge` method for usage on the server.
 *
 * Supports two settlement modes:
 *
 * - **Pull mode** (`type="transaction"`, default): The server receives a
 *   signed transaction from the client, broadcasts it to Solana, confirms
 *   it, and verifies the transfer on-chain. When `signer` is provided,
 *   the server co-signs as fee payer before broadcasting.
 *
 * - **Push mode** (`type="signature"`, opt-in via `acceptPushMode: true`):
 *   The client has already broadcast and confirmed the transaction.
 *   The server verifies the transfer on-chain using the signature.
 *
 * @example
 * ```ts
 * import { Mppx, solana } from '@solana/mpp/server'
 *
 * const mppx = Mppx.create({
 *   methods: [solana.charge({
 *     recipient: 'RecipientPubkey...',
 *     spl: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
 *     decimals: 6,
 *     network: 'devnet',
 *   })],
 * })
 *
 * export async function handler(request: Request) {
 *   const result = await mppx.charge({ amount: '1000000', currency: 'USDC' })(request)
 *   if (result.status === 402) return result.challenge
 *   return result.withReceipt(Response.json({ data: '...' }))
 * }
 * ```
 */
export function charge(parameters: charge.Parameters) {
    const {
        acceptPushMode = false,
        recipient,
        currency,
        decimals,
        html: htmlEnabled = false,
        tokenProgram: configuredTokenProgram,
        network = 'mainnet',
        recoverExpired = false,
        store = Store.memory(),
        splits,
        signer,
        transactionVersions,
    } = parameters;

    // Reject unknown network slugs at boot (spec: mainnet | devnet | localnet),
    // rather than silently falling back to mainnet for a typo. The legacy
    // `mainnet-beta` spelling is accepted as an alias and normalized below.
    validateNetwork(network);

    const isSplToken = currency !== undefined && currency !== 'sol';
    const tokenProgram = configuredTokenProgram ?? defaultTokenProgramForCurrency(currency, network);

    const rpcUrl = parameters.rpcUrl ?? DEFAULT_RPC_URLS[network] ?? DEFAULT_RPC_URLS['mainnet'];

    if (isSplToken && decimals === undefined) {
        throw new Error('decimals is required when currency is a token mint address');
    }

    if (signer && !isTransactionPartialSigner(signer)) {
        throw new Error(
            'signer must implement signTransactions() for fee payer mode (e.g. KeyPairSigner, SolanaSigner)',
        );
    }

    // A fee-sponsored route always rejects push-mode credentials, so opting in
    // alongside a fee payer would look enabled and refuse every payment.
    if (acceptPushMode === true && signer) {
        throw new Error('acceptPushMode cannot be combined with a fee payer signer');
    }

    // Validate splits at issuance (audit #21): count cap, parseable recipient,
    // positive parseable amount, no duplicate recipients, no aggregate overflow.
    // Invalid splits would otherwise only surface at on-chain settlement.
    validateChargeSplits(splits);
    const advertisedVersions = advertisedTransactionVersions(transactionVersions);

    const hasAtaCreationSplits = splits?.some(split => split.ataCreationRequired === true) === true;
    if (!isSplToken && hasAtaCreationSplits) {
        throw new Error('ataCreationRequired requires an SPL token currency');
    }
    if (hasAtaCreationSplits && (currency === undefined || resolveStablecoinMint(currency, network) !== currency)) {
        throw new Error('ataCreationRequired requires currency to be an SPL token mint address');
    }

    // Audit #38: in fee-sponsored mode the server funds idempotent ATA-create
    // for split recipients. If a split targets the PRIMARY recipient AND sets
    // ataCreationRequired, a malicious recipient can close+recreate that ATA in
    // a loop to drain the server's fee-payer wallet. Having the primary
    // recipient appear in splits is otherwise legitimate, so we narrow the gate
    // to exactly the drain shape (primary-in-splits + ataCreationRequired) and
    // only when the server is acting as fee payer.
    if (signer && splits?.some(split => split.recipient === recipient && split.ataCreationRequired === true)) {
        throw new Error(
            'A split that targets the primary recipient must not set ataCreationRequired in fee-sponsored mode',
        );
    }

    // mppx refuses an expired challenge before `verify` runs. Such a credential
    // goes through `authorize` instead, which looks its payment up.
    const expiredCredentials = new WeakMap<Request, { credential: Credential.Credential; secretKey?: string }>();

    const method = Method.toServer<
        typeof Methods.charge,
        { readonly currency: string; readonly methodDetails: Record<string, never>; readonly recipient: string }
    >(Methods.charge, {
        async authorize({ challenge, input }) {
            const expired = expiredCredentials.get(input);
            if (!expired) return undefined;
            const { credential, secretKey } = expired;
            const issued = credential.challenge;
            if (!secretKey || !Challenge.verify(issued, { secretKey }) || !isSameRoute(issued, challenge)) {
                throw new Errors.InvalidChallengeError({ id: issued.id });
            }
            const payload = Methods.charge.schema.credential.payload.parse(credential.payload);
            const cred = { ...credential, payload } as unknown as CredentialPayload;
            return {
                receipt: await verifyTransaction(
                    cred,
                    cred.challenge.request,
                    rpcUrl,
                    recipient,
                    store,
                    signer,
                    network,
                ),
            };
        },

        defaults: {
            currency: currency ?? 'sol',
            methodDetails: {},
            recipient: '',
        },

        html: htmlEnabled
            ? {
                  config: {},
                  content: PAYMENT_UI_JS as string,
                  formatAmount: (request: { amount: string; currency: string }) => {
                      const dec = decimals ?? (request.currency.toLowerCase() === 'sol' ? 9 : 6);
                      const raw = Number(request.amount) / 10 ** dec;
                      const display = raw % 1 === 0 ? raw.toString() : raw.toFixed(Math.min(dec, 2));
                      if (request.currency.toLowerCase() === 'sol') return `${display} SOL`;
                      const sym = stablecoinSymbolForCurrency(request.currency);
                      if (sym) return `$${display}`;
                      return `${display} ${request.currency.slice(0, 6)}`;
                  },
                  text: undefined,
                  theme: {
                      logo: {
                          dark: 'https://solana.com/src/img/branding/solanaLogoMark.svg',
                          light: 'https://solana.com/src/img/branding/solanaLogoMark.svg',
                      },
                  },
              }
            : undefined,

        preflight({ input, secretKey }) {
            const expired = expiredCredentials.get(input);
            if (expired) expired.secretKey = secretKey;
            return undefined;
        },

        async request({ credential, request }) {
            // Always build the request from the route's options + server config.
            // The mppx framework compares this `request` against
            // `credential.challenge.request` to enforce route-aware binding
            // (amount, currency, recipient, splits, etc). Returning
            // `credential.challenge.request` here would short-circuit that
            // check and let a credential issued for one route succeed at
            // another — i.e. cross-route credential replay.

            // Skip the blockhash fetch on the verify path: the prefetched
            // blockhash is only useful for the client building its own
            // transaction, which only happens when there's no credential.
            let recentBlockhash: string | undefined;
            if (!credential) {
                try {
                    const res = await fetch(rpcUrl, {
                        body: JSON.stringify({
                            id: 1,
                            jsonrpc: '2.0',
                            method: 'getLatestBlockhash',
                            params: [{ commitment: 'confirmed' }],
                        }),
                        headers: { 'Content-Type': 'application/json' },
                        method: 'POST',
                    });
                    const data = (await res.json()) as { result?: { value?: { blockhash?: string } } };
                    recentBlockhash = data.result?.value?.blockhash;
                } catch {
                    // Non-fatal — client will fetch its own blockhash.
                }
            }

            return {
                ...request,
                methodDetails: {
                    network,
                    ...(isSplToken ? { decimals, tokenProgram } : {}),
                    ...(signer ? { feePayer: true, feePayerKey: signer.address } : {}),
                    ...(splits?.length ? { splits } : {}),
                    ...(recentBlockhash ? { recentBlockhash } : {}),
                    ...(advertisedVersions ? { transactionVersions: advertisedVersions } : {}),
                },
                recipient,
            };
        },

        stableBinding: chargeStableBinding,

        ...(recoverExpired ? { transport: recoveryTransport(expiredCredentials) } : {}),

        async verify({ credential }) {
            const cred = credential as unknown as CredentialPayload;
            const challenge = cred.challenge.request;
            const payloadType = resolvePayloadType(cred.payload);

            if (payloadType === 'transaction') {
                return await verifyTransaction(cred, challenge, rpcUrl, recipient, store, signer, network);
            }

            if (acceptPushMode !== true) {
                throw new Error('Push-mode credentials are not accepted by this server');
            }
            // Spec: type="signature" MUST NOT be used with feePayer: true
            if (challenge.methodDetails.feePayer) {
                throw new Error('type="signature" credentials cannot be used with fee sponsorship (feePayer: true)');
            }

            return await verifySignature(cred, challenge, rpcUrl, recipient, store);
        },
    });

    return method;
}

// Route binding: every request field except the per-challenge blockhash must
// match the route, so a credential cannot be replayed at a sibling route that
// differs only by e.g. `externalId`.
function chargeStableBinding(request: ChallengeRequest) {
    const methodDetails = { ...request.methodDetails };
    delete methodDetails.recentBlockhash;
    return {
        amount: request.amount,
        currency: request.currency,
        externalId: request.externalId,
        methodDetails,
        recipient: request.recipient,
    };
}

function isSameRoute(issued: Challenge.Challenge, current: Challenge.Challenge): boolean {
    const binding = ({ intent, method, opaque, realm, request }: Challenge.Challenge) =>
        PaymentRequest.serialize({
            ...(JSON.parse(JSON.stringify(chargeStableBinding(request as ChallengeRequest))) as object),
            route: [method, intent, realm, opaque ?? null],
        });
    return binding(issued) === binding(current);
}

/** HTTP, with expired transaction credentials set aside and no challenge on a 409. */
function recoveryTransport(expired: WeakMap<Request, { credential: Credential.Credential }>) {
    const http = Transport.http();
    return Transport.from({
        ...http,
        getCredential(input: Request) {
            const credential = http.getCredential(input);
            const { expires } = credential?.challenge ?? {};
            const { type } = (credential?.payload ?? {}) as { type?: unknown };
            if (!credential || type !== 'transaction' || !expires || Date.parse(expires) >= Date.now()) {
                return credential;
            }
            expired.set(input, { credential });
            return null;
        },
        async respondChallenge(options) {
            const html = expired.has(options.input) ? undefined : options.html;
            const response = await http.respondChallenge({ ...options, html });
            if (response.status === 409) {
                response.headers.delete('www-authenticate');
                response.headers.set('retry-after', '1');
            }
            return response;
        },
    });
}

// ── Split validation (issuance, audit #21) ──

const MAX_SPLITS = 8;

/**
 * Validates the split set supplied at challenge issuance. Enforces:
 *  - count ≤ {@link MAX_SPLITS}
 *  - each recipient parses as a base58 Solana pubkey
 *  - each amount parses as a non-negative u64 BigInt and is > 0
 *  - the aggregate sum does not overflow u64
 *
 * Without this, malformed splits would only surface much later (a `BigInt`
 * throw while building the transaction, or an on-chain failure).
 *
 * Duplicate recipients are intentionally NOT rejected: two splits to the same
 * recipient (with distinct amounts/memos) is a supported shape, verified
 * element-wise against distinct transfer instructions on-chain.
 */
function validateChargeSplits(splits: charge.Parameters['splits'] | undefined): void {
    if (!splits || splits.length === 0) return;

    if (splits.length > MAX_SPLITS) {
        throw new Error(`splits cannot exceed ${MAX_SPLITS} entries`);
    }

    const U64_MAX = (1n << 64n) - 1n;
    let total = 0n;

    for (const split of splits) {
        try {
            address(split.recipient);
        } catch {
            throw new Error(`Invalid split recipient: ${split.recipient}`);
        }

        let amount: bigint;
        try {
            amount = BigInt(split.amount);
        } catch {
            throw new Error(`Invalid split amount: ${split.amount}`);
        }
        if (amount <= 0n) {
            throw new Error(`Split amount must be positive: ${split.amount}`);
        }

        total += amount;
        if (total > U64_MAX) {
            throw new Error('Split amounts overflow u64');
        }
    }
}

// ── Payload type resolution ──

function resolvePayloadType(payload: {
    signature?: string;
    transaction?: string;
    type?: string;
}): 'signature' | 'transaction' {
    if (payload.type === 'signature') return 'signature';
    if (payload.type === 'transaction') return 'transaction';
    throw new Error('Missing or invalid payload type: must be "transaction" or "signature"');
}

// ── Blockhash extraction ──
//
// Used by the network/blockhash sanity check below to read the lifetime
// blockhash out of a base64-encoded wire transaction without doing a full
// instruction decode. The compiled message decoder gives us a
// `lifetimeToken` (== recent blockhash, base58 string) for non-durable-nonce
// transactions, which is exactly what we need.
//
// Returns `null` if the transaction can't be decoded — we leave the real
// error reporting to the downstream broadcast, same fail-open policy as
// `checkNetworkBlockhash` uses for non-prefixed blockhashes.
function extractRecentBlockhash(clientTxBase64: string): string | null {
    try {
        const txBytes = getBase64Codec().encode(clientTxBase64);
        const decoded = getTransactionDecoder().decode(txBytes);
        const message = getCompiledTransactionMessageDecoder().decode(decoded.messageBytes);
        return message.lifetimeToken;
    } catch {
        return null;
    }
}

const MAX_COMPUTE_UNIT_LIMIT = 200_000;
/** No message version allows more than this; the version's own limit applies after decoding. */
const MAX_DECODED_TRANSACTION_BYTES = V1_MAX_TRANSACTION_SIZE;
const MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS = 5_000_000n;
// Audit #25: in fee-sponsored pull mode the server co-signs as fee payer and
// pays the priority fee, so a client picking a price near the general cap could
// drain the merchant (~0.001 SOL per charge at the general cap × 200k CU). Apply
// a tight cap when the server is the fee payer. Worst-case priority fee at this
// cap: ceil(10_000 × 200_000 / 1_000_000) = 2_000 lamports (~20% of base fee) —
// enough headroom for honest clients to bump priority during congestion.
const MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED = 10_000n;
// Total priority fee a sponsor pays for one co-signed transaction:
// 200_000 CU × 10_000 µL/CU. The per-field caps alone do not bound it when the
// client omits SetComputeUnitLimit, since the runtime then budgets 200_000 CU
// per instruction. Mirrors Rust `core::tx::MAX_SPONSORED_PRIORITY_FEE_LAMPORTS`.
const MAX_SPONSORED_PRIORITY_FEE_LAMPORTS = 2_000n;
const RUNTIME_UNITS_PER_INSTRUCTION = 200_000n;
const RUNTIME_MAX_UNITS = 1_400_000n;

type CompiledMessage = CompiledMessageView;
type CompiledInstruction = CompiledMessageView['instructions'][number];

/**
 * RPC-free pre-broadcast verification of a base64-encoded charge transaction
 * against the challenge it answers: split-count, address-lookup-table,
 * compute-budget, transfer, memo, and instruction-allowlist checks, then the
 * client's signatures (one slot per required signer, each verifying over the
 * message; only a sponsoring server's fee-payer slot may be empty), up to the
 * simulate/send boundary. This is the deterministic half of the charge server
 * verify path; it runs no HMAC challenge step and reaches no live RPC.
 *
 * Exported so the cross-SDK conformance harness can assert the verifier's
 * accept/reject decision against a fixed transaction. A resolved promise means
 * the transaction conforms; a rejected promise carries the rejection reason.
 */
export async function verifyChargeTransaction(clientTxBase64: string, challenge: ChallengeRequest) {
    await verifyChargeTransactionShape(clientTxBase64, challenge);
    // A signature that does not verify over this message names some other
    // transaction (RULINGS SIG1): the slots must match the required signers
    // and every client signature must verify. Only the server's own fee-payer
    // slot may still be empty, since it co-signs after this step;
    // verifyChargeTransactionShape has already pinned that key to slot zero.
    await assertTransactionSignaturesVerify(clientTxBase64, {
        unsignedSigner: challenge.methodDetails.feePayer ? challenge.methodDetails.feePayerKey : undefined,
    });
}

async function verifyChargeTransactionShape(clientTxBase64: string, challenge: ChallengeRequest) {
    let txBytes: Uint8Array;
    try {
        txBytes = new Uint8Array(getBase64Codec().encode(clientTxBase64));
    } catch (e) {
        throw new Error(`Invalid transaction: ${e instanceof Error ? e.message : String(e)}`);
    }
    // A transaction far over every version's size limit is refused before
    // decoding; the per-version limit is applied once the version is known.
    if (txBytes.byteLength > MAX_DECODED_TRANSACTION_BYTES) {
        throw new Error(
            `Transaction is ${txBytes.byteLength} bytes, over the ${MAX_DECODED_TRANSACTION_BYTES}-byte limit`,
        );
    }
    let message: CompiledMessage;
    try {
        const decoded = getTransactionDecoder().decode(txBytes);
        message = normalizeCompiledMessage(getCompiledTransactionMessageDecoder().decode(decoded.messageBytes));
    } catch (e) {
        throw new Error(`Invalid transaction: ${e instanceof Error ? e.message : String(e)}`);
    }

    // mpp-specs-txv1 Transaction Versions, envelope first: "Servers MUST
    // accept every version they list, MUST reject any other version"; legacy
    // messages are rejected; no lookup tables; the version's size limit
    // (1232 bytes for version 0, 4096 for version 1). Then, for version 1, the
    // header compute config is held to the caps the ComputeBudget
    // instructions get on version 0.
    checkTransactionEnvelope(
        message,
        txBytes.byteLength,
        acceptedTransactionVersions(challenge.methodDetails.transactionVersions),
    );
    checkV1BudgetCaps(
        message,
        MAX_COMPUTE_UNIT_LIMIT,
        challenge.methodDetails.feePayer
            ? MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED
            : MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS,
    );

    const splits = challenge.methodDetails.splits ?? [];
    if (splits.length > 8) {
        throw new Error(`Too many splits: ${splits.length} (maximum 8)`);
    }

    const totalAmount = BigInt(challenge.amount);
    const splitsTotal = splits.reduce((sum, split) => sum + BigInt(split.amount), 0n);
    const primaryAmount = totalAmount - splitsTotal;
    if (primaryAmount <= 0n) {
        throw new Error('Splits consume the entire amount — primary recipient must receive a positive amount');
    }

    const feePayer = expectedFeePayer(message, challenge.methodDetails);
    const isNativeSol = challenge.currency.toLowerCase() === 'sol';
    if (isNativeSol && splits.some(split => split.ataCreationRequired === true)) {
        throw new Error('ataCreationRequired requires an SPL token charge');
    }

    const matchedInstructionIndexes = new Set<number>();
    const ataPolicy = expectedAtaCreationPolicy(challenge, feePayer);

    if (isNativeSol) {
        verifySolTransferPreBroadcast(message, challenge.recipient, primaryAmount, feePayer, matchedInstructionIndexes);
        for (const split of splits) {
            verifySolTransferPreBroadcast(
                message,
                split.recipient,
                BigInt(split.amount),
                feePayer,
                matchedInstructionIndexes,
            );
        }
        verifyMemoInstructionsPreBroadcast(message, challenge.externalId, splits, matchedInstructionIndexes);
        await validateInstructionAllowlist(message, matchedInstructionIndexes, {
            allowedAtaOwners: ataPolicy.allowedAtaOwners,
            expectedMint: undefined,
            expectedTokenProgram: undefined,
            feePayer,
            requiredAtaOwners: ataPolicy.requiredAtaOwners,
        });
        return;
    }

    const expectedMint = resolveStablecoinMint(challenge.currency, challenge.methodDetails.network);
    if (!expectedMint) {
        throw new Error('SPL charge is missing a mint address');
    }
    if (ataPolicy.requiredAtaOwners.size > 0 && challenge.currency !== expectedMint) {
        throw new Error('ataCreationRequired requires currency to be an SPL token mint address');
    }
    const expectedTokenProgram =
        challenge.methodDetails.tokenProgram ??
        defaultTokenProgramForCurrency(challenge.currency, challenge.methodDetails.network);

    await verifySplTransferPreBroadcast(
        message,
        challenge.recipient,
        expectedMint,
        primaryAmount,
        expectedTokenProgram,
        challenge.methodDetails.decimals,
        feePayer,
        matchedInstructionIndexes,
    );
    for (const split of splits) {
        await verifySplTransferPreBroadcast(
            message,
            split.recipient,
            expectedMint,
            BigInt(split.amount),
            expectedTokenProgram,
            challenge.methodDetails.decimals,
            feePayer,
            matchedInstructionIndexes,
        );
    }
    verifyMemoInstructionsPreBroadcast(message, challenge.externalId, splits, matchedInstructionIndexes);
    await validateInstructionAllowlist(message, matchedInstructionIndexes, {
        allowedAtaOwners: ataPolicy.allowedAtaOwners,
        expectedMint,
        expectedTokenProgram,
        feePayer,
        requiredAtaOwners: ataPolicy.requiredAtaOwners,
    });
}

function expectedFeePayer(
    message: CompiledMessage,
    methodDetails: ChallengeRequest['methodDetails'],
): string | undefined {
    if (!methodDetails.feePayer) {
        return undefined;
    }

    const feePayerKey = methodDetails.feePayerKey;
    if (!feePayerKey) {
        throw new Error('feePayer=true requires feePayerKey in methodDetails');
    }

    const txFeePayer = message.staticAccounts[0];
    if (txFeePayer !== feePayerKey) {
        throw new Error(`Transaction fee payer must be ${feePayerKey}`);
    }

    return feePayerKey;
}

function expectedAtaCreationPolicy(
    challenge: ChallengeRequest,
    feePayer: string | undefined,
): { allowedAtaOwners: Set<string>; requiredAtaOwners: Set<string> } {
    const splits = challenge.methodDetails.splits ?? [];
    const requiredAtaOwners = new Set(
        splits.filter(split => split.ataCreationRequired === true).map(split => split.recipient),
    );
    if (feePayer) {
        return { allowedAtaOwners: new Set(requiredAtaOwners), requiredAtaOwners };
    }
    return {
        allowedAtaOwners: new Set(splits.map(split => split.recipient)),
        requiredAtaOwners,
    };
}

function verifySolTransferPreBroadcast(
    message: CompiledMessage,
    recipient: string,
    amount: bigint,
    feePayer: string | undefined,
    matchedInstructionIndexes: Set<number>,
) {
    for (const [index, ix] of message.instructions.entries()) {
        if (matchedInstructionIndexes.has(index)) continue;
        if (programAddress(message, ix) !== SYSTEM_PROGRAM) continue;
        if (ix.data.length < 12 || readU32Le(ix.data, 0) !== 2) continue;
        if (readU64Le(ix.data, 4) !== amount) continue;
        if (ix.accountIndices.length < 2) continue;

        const source = accountAddress(message, ix.accountIndices[0], 'source');
        const destination = accountAddress(message, ix.accountIndices[1], 'destination');
        if (destination !== recipient) continue;
        if (feePayer && source === feePayer) {
            throw new Error('Fee payer cannot fund the SOL payment transfer');
        }

        matchedInstructionIndexes.add(index);
        return;
    }

    throw new Error(`No matching SOL transfer of ${amount} lamports to ${recipient}`);
}

async function verifySplTransferPreBroadcast(
    message: CompiledMessage,
    recipient: string,
    expectedMint: string,
    amount: bigint,
    expectedTokenProgram: string,
    expectedDecimals: number | undefined,
    feePayer: string | undefined,
    matchedInstructionIndexes: Set<number>,
) {
    for (const [index, ix] of message.instructions.entries()) {
        if (matchedInstructionIndexes.has(index)) continue;
        const program = programAddress(message, ix);
        if (program !== TOKEN_PROGRAM && program !== TOKEN_2022_PROGRAM) continue;
        if (program !== expectedTokenProgram) continue;
        if (ix.data.length < 10 || ix.data[0] !== 12) continue;
        if (readU64Le(ix.data, 1) !== amount) continue;
        if (expectedDecimals !== undefined && ix.data[9] !== expectedDecimals) continue;
        if (ix.accountIndices.length < 4) continue;

        const sourceAta = accountAddress(message, ix.accountIndices[0], 'source ATA');
        const mint = accountAddress(message, ix.accountIndices[1], 'mint');
        const destinationAta = accountAddress(message, ix.accountIndices[2], 'destination ATA');
        const authority = accountAddress(message, ix.accountIndices[3], 'authority');
        if (mint !== expectedMint) continue;

        if (feePayer) {
            if (authority === feePayer) {
                throw new Error('Fee payer cannot authorize the SPL payment transfer');
            }
            const [feePayerAta] = await findAssociatedTokenPda({
                mint: address(expectedMint),
                owner: address(feePayer),
                tokenProgram: address(program),
            });
            if (sourceAta === feePayerAta) {
                throw new Error('Fee payer token account cannot fund the SPL payment transfer');
            }
        }

        const [expectedAta] = await findAssociatedTokenPda({
            mint: address(expectedMint),
            owner: address(recipient),
            tokenProgram: address(program),
        });
        if (destinationAta !== expectedAta) continue;

        matchedInstructionIndexes.add(index);
        return;
    }

    throw new Error(`No matching SPL transferChecked of ${amount} to ${recipient}`);
}

async function validateInstructionAllowlist(
    message: CompiledMessage,
    matchedPaymentInstructionIndexes: Set<number>,
    options: {
        allowedAtaOwners: Set<string>;
        expectedMint: string | undefined;
        expectedTokenProgram: string | undefined;
        feePayer: string | undefined;
        requiredAtaOwners: Set<string>;
    },
) {
    const txFeePayer = message.staticAccounts[0];
    if (!txFeePayer) {
        throw new Error('Transaction has no fee payer');
    }
    verifyRequiredSigners(message, matchedPaymentInstructionIndexes);
    const expectedAtaPayer = options.feePayer ?? txFeePayer;
    const createdAtaOwners = new Set<string>();
    const budget: ComputeBudgetSeen = { budgetInstructions: 0 };

    for (const [index, ix] of message.instructions.entries()) {
        const program = programAddress(message, ix);

        if (program === COMPUTE_BUDGET_PROGRAM) {
            validateComputeBudgetInstruction(ix, options.feePayer !== undefined, budget);
            continue;
        }

        if (program === MEMO_PROGRAM) {
            if (matchedPaymentInstructionIndexes.has(index)) continue;
            throw new Error('Unexpected Memo Program instruction in payment transaction');
        }

        if (program === SYSTEM_PROGRAM) {
            if (matchedPaymentInstructionIndexes.has(index)) continue;
            throw new Error('Unexpected System Program instruction in payment transaction');
        }

        if (program === TOKEN_PROGRAM || program === TOKEN_2022_PROGRAM) {
            if (matchedPaymentInstructionIndexes.has(index)) continue;
            throw new Error('Unexpected Token Program instruction in payment transaction');
        }

        if (program === ASSOCIATED_TOKEN_PROGRAM) {
            const owner = await validateCreateAtaIdempotentInstruction(
                message,
                ix,
                options.expectedMint,
                options.allowedAtaOwners,
                options.expectedTokenProgram,
                expectedAtaPayer,
            );
            createdAtaOwners.add(owner);
            continue;
        }

        throw new Error(`Unexpected program instruction in payment transaction: ${program}`);
    }

    for (const owner of options.requiredAtaOwners) {
        if (!createdAtaOwners.has(owner)) {
            throw new Error(`Missing required ATA creation instruction for split recipient ${owner}`);
        }
    }

    if (options.feePayer !== undefined) {
        validateSponsoredPriorityFee(budget, message.instructions.length);
    }
}

/**
 * Every required signer must be the fee payer or the one authority that funds
 * every matched payment transfer. Any other signer authorizes nothing and only
 * adds a signature fee, which a sponsor would pay; letting each leg of a split
 * name its own authority would let a payer multiply those fees.
 */
function verifyRequiredSigners(message: CompiledMessage, matchedPaymentInstructionIndexes: Set<number>) {
    let fundingAuthority: string | undefined;
    for (const index of matchedPaymentInstructionIndexes) {
        const ix = message.instructions[index];
        if (!ix) continue;
        const program = programAddress(message, ix);
        const authorityPosition =
            program === SYSTEM_PROGRAM
                ? 0
                : program === TOKEN_PROGRAM || program === TOKEN_2022_PROGRAM
                  ? 3
                  : undefined;
        if (authorityPosition === undefined) continue;
        const authority = accountAddress(message, ix.accountIndices[authorityPosition], 'authority');
        if (fundingAuthority !== undefined && fundingAuthority !== authority) {
            throw new Error('Payment transfers must share one funding authority');
        }
        fundingAuthority = authority;
    }
    const allowed = new Set([message.staticAccounts[0], fundingAuthority]);
    const signers = message.staticAccounts.slice(0, message.header.numSignerAccounts);
    if (signers.some(signer => !allowed.has(signer))) {
        throw new Error('Unexpected signer in payment transaction');
    }
}

type ComputeBudgetSeen = { budgetInstructions: number; unitLimit?: bigint; unitPrice?: bigint };

/**
 * The server pays the priority fee it co-signs: bound limit × price, using the
 * runtime's per-instruction default when no limit is declared.
 */
function validateSponsoredPriorityFee(budget: ComputeBudgetSeen, instructionCount: number) {
    const price = budget.unitPrice ?? 0n;
    if (price === 0n) return;
    const implicit = RUNTIME_UNITS_PER_INSTRUCTION * BigInt(instructionCount - budget.budgetInstructions);
    const limit = budget.unitLimit ?? (implicit < RUNTIME_MAX_UNITS ? implicit : RUNTIME_MAX_UNITS);
    const fee = (limit * price + 999_999n) / 1_000_000n;
    if (fee > MAX_SPONSORED_PRIORITY_FEE_LAMPORTS) {
        throw new Error(
            `Priority fee ${fee} lamports exceeds the sponsored maximum ${MAX_SPONSORED_PRIORITY_FEE_LAMPORTS}`,
        );
    }
}

function validateComputeBudgetInstruction(ix: CompiledInstruction, feeSponsored: boolean, budget: ComputeBudgetSeen) {
    if ((ix.accountIndices ?? []).length !== 0) {
        throw new Error('Compute budget instruction must not have accounts');
    }

    if (ix.data[0] === 2 && ix.data.length === 5) {
        const units = readU32Le(ix.data, 1);
        if (units > MAX_COMPUTE_UNIT_LIMIT) {
            throw new Error(`Compute unit limit ${units} exceeds maximum ${MAX_COMPUTE_UNIT_LIMIT}`);
        }
        if (budget.unitLimit !== undefined) throw new Error('Duplicate SetComputeUnitLimit instruction');
        budget.unitLimit = BigInt(units);
        budget.budgetInstructions += 1;
        return;
    }

    if (ix.data[0] === 3 && ix.data.length === 9) {
        const price = readU64Le(ix.data, 1);
        // Tight cap when the server is the fee payer (audit #25): the merchant,
        // not the client, pays the priority fee in fee-sponsored mode.
        const cap = feeSponsored
            ? MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS_FEE_SPONSORED
            : MAX_COMPUTE_UNIT_PRICE_MICROLAMPORTS;
        if (price > cap) {
            throw new Error(`Compute unit price ${price} exceeds maximum ${cap}`);
        }
        if (budget.unitPrice !== undefined) throw new Error('Duplicate SetComputeUnitPrice instruction');
        budget.unitPrice = price;
        budget.budgetInstructions += 1;
        return;
    }

    throw new Error('Unsupported compute budget instruction');
}

async function validateCreateAtaIdempotentInstruction(
    message: CompiledMessage,
    ix: CompiledInstruction,
    expectedMint: string | undefined,
    allowedAtaOwners: Set<string>,
    expectedTokenProgram: string | undefined,
    expectedPayer: string,
): Promise<string> {
    if (!expectedMint) {
        throw new Error('ATA creation is not allowed for native SOL payments');
    }
    if (ix.data.length !== 1 || ix.data[0] !== 1) {
        throw new Error('Only idempotent ATA creation is allowed');
    }
    if (ix.accountIndices.length !== 6) {
        throw new Error('Unexpected ATA creation account layout');
    }

    const payer = accountAddress(message, ix.accountIndices[0], 'ATA payer');
    const ata = accountAddress(message, ix.accountIndices[1], 'ATA address');
    const owner = accountAddress(message, ix.accountIndices[2], 'ATA owner');
    const mint = accountAddress(message, ix.accountIndices[3], 'ATA mint');
    const systemProgram = accountAddress(message, ix.accountIndices[4], 'ATA system program');
    const tokenProgram = accountAddress(message, ix.accountIndices[5], 'ATA token program');

    if (payer !== expectedPayer) {
        throw new Error('ATA payer must match the transaction fee payer');
    }
    if (mint !== expectedMint) {
        throw new Error('ATA creation mint does not match the charge currency');
    }
    if (systemProgram !== SYSTEM_PROGRAM) {
        throw new Error('ATA creation must reference the System Program');
    }
    if (tokenProgram !== TOKEN_PROGRAM && tokenProgram !== TOKEN_2022_PROGRAM) {
        throw new Error('ATA creation uses an unsupported token program');
    }
    if (expectedTokenProgram && tokenProgram !== expectedTokenProgram) {
        throw new Error('ATA creation token program does not match methodDetails.tokenProgram');
    }

    const [expectedAta] = await findAssociatedTokenPda({
        mint: address(mint),
        owner: address(owner),
        tokenProgram: address(tokenProgram),
    });
    if (ata !== expectedAta) {
        throw new Error('ATA creation address does not match owner/mint/token program');
    }

    if (!allowedAtaOwners.has(owner)) {
        throw new Error('ATA creation owner is not authorized by the challenge');
    }

    return owner;
}

function programAddress(message: CompiledMessage, ix: CompiledInstruction): string {
    return accountAddress(message, ix.programAddressIndex, 'program address');
}

function accountAddress(message: CompiledMessage, index: number, label: string): string {
    const value = message.staticAccounts[index];
    if (!value) {
        throw new Error(`Invalid ${label} index`);
    }
    return value;
}

function readU32Le(data: Uint8Array, offset: number): number {
    return (data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24)) >>> 0;
}

function readU64Le(data: Uint8Array, offset: number): bigint {
    let value = 0n;
    for (let i = 0; i < 8; i += 1) {
        value |= BigInt(data[offset + i]) << BigInt(i * 8);
    }
    return value;
}

// ── Pull mode (type="transaction") ──

async function verifyTransaction(
    credential: CredentialPayload,
    challenge: ChallengeRequest,
    rpcUrl: string,
    recipient: string,
    store: Store.Store,
    signer: TransactionPartialSigner | undefined,
    network: string,
) {
    const { transaction: clientTxBase64 } = credential.payload;
    if (!clientTxBase64) {
        throw new Error('Missing transaction data in credential payload');
    }

    // Reject up-front if the client signed against the wrong network
    // (e.g. mainnet keypair pointed at a sandbox-configured server, or
    // vice versa). Cheaper and clearer than letting the broadcast fail
    // with a confusing "transaction not found" error.
    const recentBlockhash = extractRecentBlockhash(clientTxBase64);
    if (recentBlockhash !== null) {
        checkNetworkBlockhash(network, recentBlockhash);
    }

    await verifyChargeTransaction(clientTxBase64, challenge);

    let txToSend = clientTxBase64;

    // When the server has a fee payer signer, decode the client's partially-signed
    // transaction, add the fee payer signature, and re-encode.
    // NOTE: The fee payer covers all tx costs including ATA rent (~0.002 SOL).
    // Recipients can close ATAs to reclaim rent, forcing re-creation on the next
    // payment. Servers should verify ATA existence before signing or factor rent
    // into pricing to mitigate this drain vector.
    if (signer) {
        // Its signature names the payment: without it an earlier send cannot be looked up.
        txToSend = await coSignBase64Transaction(signer, clientTxBase64).catch(error => {
            throw inProgress('a transaction the fee payer could not sign', error);
        });
    }

    // Every signature must verify before the signature is claimed or the
    // transaction sent. A forged one would otherwise name the charge: the node
    // refuses it without a preflight result, it stays pending, and recovery
    // would confirm the status of whatever landed transaction owns that
    // signature.
    await assertTransactionSignaturesVerify(txToSend);
    const signature = transactionSignatureFromBase64(txToSend);
    // What the store or the node failed to tell is no outcome.
    const unresolved = (error: unknown): never => {
        throw inProgress(signature, error);
    };
    const replayKey = consumedSignatureKey(signature);
    // The same record under the previous release's key, so a replica still on
    // that release sees this settlement (and settles an identical retry the
    // same way) during a rolling upgrade.
    const legacyKey = legacyConsumedSignatureKey(signature);
    const replayBinding = JSON.stringify({ challengeId: credential.challenge.id ?? null, request: challenge });
    let replayStatus = await inspectReplayKey(store, replayKey, replayBinding).catch(unresolved);
    if (replayStatus === 'available') {
        // A replica on the previous release holds only its own key. It settles
        // the payment while its lease lives; after that it is recovered here.
        replayStatus = await inspectReplayKey(store, legacyKey, replayBinding).catch(unresolved);
        if (replayStatus === 'pending') throw new SettlementInProgressError();
    }
    if (replayStatus === 'conflict' || replayStatus === 'retry') {
        throw new Error('Transaction signature already consumed');
    }
    // An earlier presentation of this credential may have sent it. Once it
    // landed every presentation may go on: consumeReplayKey grants it to one.
    const outcome = replayStatus === 'available' ? undefined : await lookUpPayment(rpcUrl, signature);
    if (
        outcome === 'missing' &&
        replayStatus === 'expired' &&
        !(await hasBegunGrant(store, replayKey).catch(unresolved))
    ) {
        // The lease outlives the blockhash, so it can no longer land. Once a
        // grant began it did land, and the node only lost sight of it.
        throw new Error('Transaction was never confirmed');
    }
    if (outcome && outcome !== 'landed') throw new SettlementInProgressError();

    if (replayStatus === 'expired') {
        // Recovery is confirmation-only: an ambiguous send must never reopen
        // the reservation or trigger a blind rebroadcast. A crash after reserving
        // but before sending therefore cannot recover here. If never broadcast,
        // no funds were spent; the client needs a fresh payment challenge.
        const recoveryClaim = await claimReplayKey(store, replayKey, replayBinding).catch(unresolved);
        if (recoveryClaim === 'conflict' || recoveryClaim === 'retry') {
            throw new Error('Transaction signature already consumed');
        }
        if (recoveryClaim === 'pending') {
            throw new SettlementInProgressError();
        }
        const legacyClaim = await claimReplayKey(store, legacyKey, replayBinding).catch(unresolved);
        // A confirmed legacy key is this grant's own unfinished step only when
        // it carries the id of the grant the ledger record has in progress; a
        // previous-release replica confirms it without one.
        const ownUnfinishedGrant =
            legacyClaim === 'retry' &&
            (await ownsConfirmedLegacy(store, replayKey, legacyKey, replayBinding).catch(unresolved));
        if (legacyClaim === 'conflict' || (legacyClaim === 'retry' && !ownUnfinishedGrant)) {
            throw new Error('Transaction signature already consumed');
        }
        if (legacyClaim === 'pending') {
            throw new SettlementInProgressError();
        }
    } else if (replayStatus === 'available') {
        // An expired challenge only finishes a payment it already started.
        const { expires } = credential.challenge;
        if (expires && Date.parse(expires) < Date.now()) throw new Errors.PaymentExpiredError({ expires });
        // Only a transaction with no prior settlement state reaches preflight
        // and broadcast. Exact-wire retries recover by signature above, even
        // after their blockhash or account-state preconditions have changed.
        await simulateTransaction(rpcUrl, txToSend).catch(async error => {
            // It also fails once another presentation of this credential sent the transaction.
            const now = await inspectReplayKey(store, replayKey, replayBinding).catch(unresolved);
            throw now === 'pending' ? inProgress(signature, error) : error;
        });
        const replayClaim = await claimReplayKey(store, replayKey, replayBinding).catch(unresolved);
        if (replayClaim === 'conflict' || replayClaim === 'retry') {
            throw new Error('Transaction signature already consumed');
        }
        if (replayClaim === 'pending') {
            throw new SettlementInProgressError();
        }
        // Nothing is sent until the previous release's key is held too: a
        // replica on that release that claimed it first owns the payment, and
        // the ledger key is given back.
        const legacyClaim = await claimReplayKey(store, legacyKey, replayBinding);
        if (legacyClaim !== 'reserved') {
            await releaseReplayKey(store, replayKey, replayBinding).catch(unresolved);
            if (legacyClaim === 'pending') {
                throw new SettlementInProgressError();
            }
            throw new Error('Transaction signature already consumed');
        }
        // Retain pending state if the RPC accepted the send but lost its response.
        await broadcastTransaction(rpcUrl, txToSend).catch(async error => {
            if (!(error instanceof PreflightRejectedError)) return unresolved(error);
            // Never forwarded, so the same credential may try again.
            if (await releaseReplayKey(store, replayKey, replayBinding)) {
                await releaseReplayKey(store, legacyKey, replayBinding);
            }
            throw error;
        });
    }

    if (!outcome) await waitForConfirmation(rpcUrl, signature);

    // Verify the confirmed transaction matches the challenge.
    const tx = await fetchTransaction(rpcUrl, signature).catch(unresolved);
    if (!tx) return unresolved('confirmed transaction is not retrievable yet');
    await verifyOnChain(tx, challenge, recipient);
    // One grant per payment across both releases. The ledger record is
    // marked as granting under a grant id first. The previous release's key
    // is then confirmed with that id in one atomic step: the single-winner
    // transition a replica on that release takes too, so whichever confirms
    // it first owns the payment, and a confirmed legacy key without this id
    // is someone else's grant. A failure before the ledger key below leaves a
    // state the retry can finish; the ledger transition picks one winner
    // among this release's requests.
    const granted = await (async () => {
        const grant = await beginGrantReplayKey(store, replayKey, replayBinding);
        if (!grant || !(await confirmLegacyForGrant(store, legacyKey, replayBinding, grant))) return false;
        return await consumeReplayKey(store, replayKey, replayBinding);
    })().catch(unresolved);
    if (!granted) throw new Error('Transaction signature already consumed');

    return Receipt.from({
        method: 'solana',
        ...(credential.challenge.id ? { challengeId: credential.challenge.id } : {}),
        reference: signature,
        ...(challenge.externalId ? { externalId: challenge.externalId } : {}),
        status: 'success',
        timestamp: new Date().toISOString(),
    });
}

// ── Push mode (type="signature") ──

async function verifySignature(
    credential: CredentialPayload,
    challenge: ChallengeRequest,
    rpcUrl: string,
    recipient: string,
    store: Store.Store,
) {
    const { signature } = credential.payload;
    if (!signature) {
        throw new Error('Missing signature in credential payload');
    }

    const consumedKey = consumedSignatureKey(signature);

    // Reject obvious replays before RPC work. The authoritative atomic
    // check-and-consume below also coordinates with transaction credentials.
    if ((await store.get(consumedKey)) || (await consumedBeforeLedger(store, signature))) {
        throw new Error('Transaction signature already consumed');
    }

    const tx = await fetchTransaction(rpcUrl, signature);
    if (!tx) throw new Error('Transaction not found or not yet confirmed');
    await verifyOnChain(tx, challenge, recipient);

    // Failed verification must not burn a valid payment. Shared stores with
    // update() coordinate replicas; legacy stores are single-process only.
    if (!(await claimConsumedSignature(store, signature))) {
        throw new Error('Transaction signature already consumed');
    }

    return Receipt.from({
        method: 'solana',
        ...(credential.challenge.id ? { challengeId: credential.challenge.id } : {}),
        reference: signature,
        ...(challenge.externalId ? { externalId: challenge.externalId } : {}),
        status: 'success',
        timestamp: new Date().toISOString(),
    });
}

// ── Shared on-chain verification ──

async function verifyOnChain(tx: ParsedTransaction, challenge: ChallengeRequest, recipient: string) {
    assertReportedTransactionVersion(tx.version);
    // The RPC returns whatever version it was asked for; the challenge's
    // accepted set decides, and MPP refuses legacy messages.
    const accepted = acceptedTransactionVersions(challenge.methodDetails.transactionVersions);
    if (tx.version === 'legacy') {
        throw new Error(`legacy transaction version is not accepted; accepted versions: ${accepted.join(', ')}`);
    }
    if (!accepted.includes(tx.version as TransactionVersion)) {
        throw new Error(
            `transaction version ${String(tx.version)} is not accepted; accepted versions: ${accepted.join(', ')}`,
        );
    }
    if (tx.meta?.err) throw new Error('Transaction failed on-chain');

    const instructions = tx.transaction.message.instructions;
    await verifyInstructions(instructions, challenge, recipient);
}

async function verifyInstructions(instructions: ParsedInstruction[], challenge: ChallengeRequest, recipient: string) {
    const splits = challenge.methodDetails.splits ?? [];
    const splitsTotal = splits.reduce((sum, s) => sum + BigInt(s.amount), 0n);
    const primaryAmount = BigInt(challenge.amount) - splitsTotal;

    if (primaryAmount <= 0n) {
        throw new Error('Splits consume the entire amount — primary recipient must receive a positive amount');
    }

    const mint = resolveStablecoinMint(challenge.currency, challenge.methodDetails.network);
    const matchedInstructionIndexes = new Set<number>();
    const feePayer = challenge.methodDetails.feePayer === true ? challenge.methodDetails.feePayerKey : undefined;
    if (challenge.methodDetails.feePayer === true && !feePayer) {
        throw new Error('feePayer=true requires feePayerKey in methodDetails');
    }
    const ataPolicy = expectedAtaCreationPolicy(challenge, feePayer);

    if (mint) {
        if (splits.some(split => split.ataCreationRequired === true) && challenge.currency !== mint) {
            throw new Error('ataCreationRequired requires currency to be an SPL token mint address');
        }

        // ── SPL token transfers verification ──
        const expectedTokenProgram =
            challenge.methodDetails.tokenProgram ??
            defaultTokenProgramForCurrency(challenge.currency, challenge.methodDetails.network);

        // Verify primary transfer to recipient.
        await verifySplTransfer(
            instructions,
            recipient,
            String(primaryAmount),
            mint,
            expectedTokenProgram,
            matchedInstructionIndexes,
        );

        // Verify each split transfer.
        for (const split of splits) {
            await verifySplTransfer(
                instructions,
                split.recipient,
                split.amount,
                mint,
                expectedTokenProgram,
                matchedInstructionIndexes,
            );
        }
        verifyMemoInstructions(instructions, challenge.externalId, splits, matchedInstructionIndexes);

        await validateParsedInstructionAllowlist(instructions, matchedInstructionIndexes, {
            allowedAtaOwners: ataPolicy.allowedAtaOwners,
            expectedAtaPayer: feePayer,
            expectedMint: mint,
            expectedTokenProgram,
            requiredAtaOwners: ataPolicy.requiredAtaOwners,
        });
    } else {
        if (splits.some(split => split.ataCreationRequired === true)) {
            throw new Error('ataCreationRequired requires an SPL token charge');
        }

        // ── Native SOL transfers verification ──
        // Verify primary transfer to recipient.
        verifySolTransfer(instructions, recipient, String(primaryAmount), matchedInstructionIndexes);

        // Verify each split transfer.
        for (const split of splits) {
            verifySolTransfer(instructions, split.recipient, split.amount, matchedInstructionIndexes);
        }
        verifyMemoInstructions(instructions, challenge.externalId, splits, matchedInstructionIndexes);

        await validateParsedInstructionAllowlist(instructions, matchedInstructionIndexes, {
            allowedAtaOwners: ataPolicy.allowedAtaOwners,
            expectedAtaPayer: undefined,
            expectedMint: undefined,
            expectedTokenProgram: undefined,
            requiredAtaOwners: ataPolicy.requiredAtaOwners,
        });
    }
}

async function verifySplTransfer(
    instructions: ParsedInstruction[],
    recipientAddress: string,
    expectedAmount: string,
    spl: string,
    tokenProgram: string,
    matchedInstructionIndexes: Set<number>,
) {
    const [expectedAta] = await findAssociatedTokenPda({
        mint: address(spl),
        owner: address(recipientAddress),
        tokenProgram: address(tokenProgram),
    });

    for (const [index, ix] of instructions.entries()) {
        if (matchedInstructionIndexes.has(index)) continue;
        if (typeof ix.parsed !== 'object' || ix.parsed?.type !== 'transferChecked') continue;
        if (ix.programId !== tokenProgram) continue;
        const info = ix.parsed.info as { destination?: string; mint?: string; tokenAmount?: { amount?: string } };
        if (info.destination === expectedAta && info.mint === spl && info.tokenAmount?.amount === expectedAmount) {
            matchedInstructionIndexes.add(index);
            return;
        }
    }

    throw new Error(`No TransferChecked instruction found for recipient ${recipientAddress}`);
}

function verifySolTransfer(
    instructions: ParsedInstruction[],
    recipientAddress: string,
    expectedAmount: string,
    matchedInstructionIndexes: Set<number>,
) {
    for (const [index, ix] of instructions.entries()) {
        if (matchedInstructionIndexes.has(index)) continue;
        if (typeof ix.parsed !== 'object' || ix.parsed?.type !== 'transfer' || ix.program !== 'system') continue;
        const info = ix.parsed.info as { destination?: string; lamports?: number | string };
        if (info.destination === recipientAddress && String(info.lamports) === expectedAmount) {
            matchedInstructionIndexes.add(index);
            return;
        }
    }

    throw new Error(`No system transfer instruction found for recipient ${recipientAddress}`);
}

function verifyMemoInstructionsPreBroadcast(
    message: CompiledMessage,
    externalId: string | undefined,
    splits: Array<{ memo?: string }>,
    matchedInstructionIndexes: Set<number>,
) {
    for (const expectedMemo of expectedMemoEntries(externalId, splits)) {
        const expectedData = new TextEncoder().encode(expectedMemo.value);
        if (expectedData.byteLength > 566) {
            throw new Error('memo cannot exceed 566 bytes');
        }

        let found = false;
        for (const [index, ix] of message.instructions.entries()) {
            if (matchedInstructionIndexes.has(index)) continue;
            if (programAddress(message, ix) !== MEMO_PROGRAM) continue;
            if (bytesEqual(ix.data, expectedData)) {
                matchedInstructionIndexes.add(index);
                found = true;
                break;
            }
        }
        if (!found) {
            throw new Error(`No memo instruction found for ${expectedMemo.label} memo "${expectedMemo.value}"`);
        }
    }
}

function verifyMemoInstructions(
    instructions: ParsedInstruction[],
    externalId: string | undefined,
    splits: Array<{ memo?: string }>,
    matchedInstructionIndexes: Set<number>,
) {
    for (const expectedMemo of expectedMemoEntries(externalId, splits)) {
        if (new TextEncoder().encode(expectedMemo.value).byteLength > 566) {
            throw new Error('memo cannot exceed 566 bytes');
        }

        let found = false;
        for (const [index, ix] of instructions.entries()) {
            if (matchedInstructionIndexes.has(index)) continue;
            if (parsedProgramId(ix) !== MEMO_PROGRAM) continue;
            if (parsedMemoText(ix) === expectedMemo.value) {
                matchedInstructionIndexes.add(index);
                found = true;
                break;
            }
        }
        if (!found) {
            throw new Error(`No memo instruction found for ${expectedMemo.label} memo "${expectedMemo.value}"`);
        }
    }
}

function expectedMemoEntries(externalId: string | undefined, splits: Array<{ memo?: string }>) {
    const entries: Array<{ label: 'externalId' | 'split'; value: string }> = [];
    if (externalId) {
        entries.push({ label: 'externalId', value: externalId });
    }
    for (const split of splits) {
        if (split.memo) {
            entries.push({ label: 'split', value: split.memo });
        }
    }
    return entries;
}

function parsedMemoText(ix: ParsedInstruction): string | undefined {
    if (typeof ix.parsed === 'string') return ix.parsed;
    if (typeof ix.parsed?.info?.memo === 'string') return ix.parsed.info.memo;
    if (typeof ix.parsed?.info?.data === 'string') return ix.parsed.info.data;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
        if (a[i] !== b[i]) return false;
    }
    return true;
}

async function validateParsedInstructionAllowlist(
    instructions: ParsedInstruction[],
    matchedPaymentInstructionIndexes: Set<number>,
    options: {
        allowedAtaOwners: Set<string>;
        expectedAtaPayer: string | undefined;
        expectedMint: string | undefined;
        expectedTokenProgram: string | undefined;
        requiredAtaOwners: Set<string>;
    },
) {
    const createdAtaOwners = new Set<string>();

    for (const [index, ix] of instructions.entries()) {
        const programId = parsedProgramId(ix);

        if (programId === COMPUTE_BUDGET_PROGRAM) {
            continue;
        }

        if (programId === MEMO_PROGRAM) {
            if (matchedPaymentInstructionIndexes.has(index)) continue;
            throw new Error('Unexpected Memo Program instruction in payment transaction');
        }

        if (programId === SYSTEM_PROGRAM) {
            if (matchedPaymentInstructionIndexes.has(index)) continue;
            throw new Error('Unexpected System Program instruction in payment transaction');
        }

        if (programId === TOKEN_PROGRAM || programId === TOKEN_2022_PROGRAM) {
            if (matchedPaymentInstructionIndexes.has(index)) continue;
            throw new Error('Unexpected Token Program instruction in payment transaction');
        }

        if (programId === ASSOCIATED_TOKEN_PROGRAM) {
            const owner = await validateParsedAtaCreationInstruction(ix, options);
            createdAtaOwners.add(owner);
            continue;
        }

        throw new Error(`Unexpected program instruction in payment transaction: ${programId ?? 'unknown'}`);
    }

    for (const owner of options.requiredAtaOwners) {
        if (!createdAtaOwners.has(owner)) {
            throw new Error(`Missing required ATA creation instruction for split recipient ${owner}`);
        }
    }
}

function parsedProgramId(ix: ParsedInstruction): string | undefined {
    if (ix.programId) return ix.programId;
    if (ix.program === 'system') return SYSTEM_PROGRAM;
    if (ix.program === 'compute-budget') return COMPUTE_BUDGET_PROGRAM;
    if (ix.program === 'spl-memo') return MEMO_PROGRAM;
    if (ix.program === 'spl-associated-token-account') return ASSOCIATED_TOKEN_PROGRAM;
    return undefined;
}

async function validateParsedAtaCreationInstruction(
    ix: ParsedInstruction,
    options: {
        allowedAtaOwners: Set<string>;
        expectedAtaPayer: string | undefined;
        expectedMint: string | undefined;
        expectedTokenProgram: string | undefined;
    },
): Promise<string> {
    if (!options.expectedMint) {
        throw new Error('ATA creation is not allowed for native SOL payments');
    }
    if (typeof ix.parsed !== 'object' || ix.parsed?.type !== 'createIdempotent') {
        throw new Error('Only idempotent ATA creation is allowed');
    }

    const info = ix.parsed.info;
    const payer = stringField(info, 'source', 'payer');
    const ata = stringField(info, 'account', 'associatedAccount', 'associatedTokenAddress');
    const owner = stringField(info, 'wallet', 'owner');
    const mint = stringField(info, 'mint');
    const tokenProgram = stringField(info, 'tokenProgram') ?? options.expectedTokenProgram;

    if (!payer || !ata || !owner || !mint || !tokenProgram) {
        throw new Error('ATA creation parsed instruction is missing required fields');
    }
    if (options.expectedAtaPayer && payer !== options.expectedAtaPayer) {
        throw new Error('ATA payer must match the transaction fee payer');
    }
    if (mint !== options.expectedMint) {
        throw new Error('ATA creation mint does not match the charge currency');
    }
    if (tokenProgram !== TOKEN_PROGRAM && tokenProgram !== TOKEN_2022_PROGRAM) {
        throw new Error('ATA creation uses an unsupported token program');
    }
    if (options.expectedTokenProgram && tokenProgram !== options.expectedTokenProgram) {
        throw new Error('ATA creation token program does not match methodDetails.tokenProgram');
    }

    const [expectedAta] = await findAssociatedTokenPda({
        mint: address(mint),
        owner: address(owner),
        tokenProgram: address(tokenProgram),
    });
    if (ata !== expectedAta) {
        throw new Error('ATA creation address does not match owner/mint/token program');
    }

    if (!options.allowedAtaOwners.has(owner)) {
        throw new Error('ATA creation owner is not authorized by the challenge');
    }

    return owner;
}

function stringField(info: Record<string, unknown>, ...keys: string[]): string | undefined {
    for (const key of keys) {
        const value = info[key];
        if (typeof value === 'string') return value;
    }
    return undefined;
}

// ── Types ──

/** Credential payload from the mppx framework. */
type CredentialPayload = {
    challenge: {
        expires?: string;
        id?: string;
        request: ChallengeRequest;
    };
    payload: {
        signature?: string;
        transaction?: string;
        type?: string;
    };
};

/** The request portion of a challenge, matching the Methods.ts schema. */
export type ChallengeRequest = {
    amount: string;
    currency: string;
    externalId?: string;
    methodDetails: {
        decimals?: number;
        feePayer?: boolean;
        feePayerKey?: string;
        network?: string;
        recentBlockhash?: string;
        splits?: Array<{ amount: string; ataCreationRequired?: boolean; memo?: string; recipient: string }>;
        tokenProgram?: string;
        /** Transaction message versions the server accepts. Absent means [0]. */
        transactionVersions?: readonly TransactionVersion[];
    };
    recipient: string;
};

/** A parsed instruction from a jsonParsed transaction. */
type ParsedInstruction = {
    parsed?:
        | string
        | {
              info: Record<string, unknown>;
              type: string;
          };
    program?: string;
    programId?: string;
};

/** A parsed transaction result from getTransaction RPC. */
type ParsedTransaction = {
    meta: { err: unknown } | null;
    transaction: {
        message: {
            instructions: ParsedInstruction[];
        };
    };
    version?: unknown;
};

// ── RPC helpers ──

async function fetchTransaction(rpcUrl: string, signature: string): Promise<ParsedTransaction | null> {
    const response = await fetch(rpcUrl, {
        body: JSON.stringify({
            id: 1,
            jsonrpc: '2.0',
            method: 'getTransaction',
            params: [
                signature,
                {
                    commitment: 'confirmed',
                    encoding: 'jsonParsed',
                    maxSupportedTransactionVersion: 1,
                },
            ],
        }),
        headers: { 'Content-Type': 'application/json' },
        method: 'POST',
    });
    const data = (await response.json()) as {
        error?: { message: string };
        result?: ParsedTransaction | null;
    };
    if (data.error) throw new Error(`RPC error: ${data.error.message}`);
    return data.result ?? null;
}

async function simulateTransaction(rpcUrl: string, base64Tx: string): Promise<void> {
    const response = await fetch(rpcUrl, {
        body: JSON.stringify({
            id: 1,
            jsonrpc: '2.0',
            method: 'simulateTransaction',
            params: [base64Tx, { commitment: 'confirmed', encoding: 'base64' }],
        }),
        headers: { 'Content-Type': 'application/json' },
        method: 'POST',
    });
    const data = (await response.json()) as {
        error?: { message: string };
        result?: { value?: { err: unknown; logs?: string[] } };
    };
    if (data.error) throw new Error(`RPC error: ${data.error.message}`);
    const simErr = data.result?.value?.err;
    if (simErr) {
        const logs = data.result?.value?.logs ?? [];
        console.error('[solana-mpp] Simulation failed:', JSON.stringify(simErr));
        for (const log of logs) console.error('[solana-mpp]', log);
        throw new Error(`Transaction simulation failed: ${JSON.stringify(simErr)}`);
    }
}

/**
 * The payment may already be on chain: the client repeats the same credential.
 * A fresh challenge could make it pay twice.
 */
class SettlementInProgressError extends Errors.PaymentError {
    override readonly name = 'SettlementInProgressError';
    override readonly status = 409;
    readonly title = 'Settlement Already In Progress';
    readonly type = 'https://paymentauth.org/problems/settlement-in-progress';

    constructor() {
        super('Transaction settlement is already in progress; retry the same credential shortly');
    }
}

function inProgress(signature: string, cause: unknown): SettlementInProgressError {
    console.warn(`[solana-mpp] settlement of ${signature} is unresolved:`, cause);
    return new SettlementInProgressError();
}

/** The node refused the transaction in preflight and did not forward it. */
class PreflightRejectedError extends Error {}

/** JSON-RPC code of a `sendTransaction` that failed its preflight simulation. */
const PREFLIGHT_FAILURE = -32002;

/** Looks `signature` up in the node's history. Throws if it landed and failed. */
async function lookUpPayment(rpcUrl: string, signature: string): Promise<'landed' | 'missing' | 'unknown'> {
    const status = await fetchSignatureStatus(rpcUrl, signature, { searchTransactionHistory: true }).catch(
        () => undefined,
    );
    if (status === null) return 'missing';
    if (status?.confirmationStatus !== 'confirmed' && status?.confirmationStatus !== 'finalized') return 'unknown';
    if (status.err) throw new Error(`Transaction failed: ${JSON.stringify(status.err)}`);
    return 'landed';
}

async function fetchSignatureStatus(
    rpcUrl: string,
    signature: string,
    ...options: readonly [] | readonly [{ searchTransactionHistory: true }]
) {
    const response = await fetch(rpcUrl, {
        body: JSON.stringify({
            id: 1,
            jsonrpc: '2.0',
            method: 'getSignatureStatuses',
            params: [[signature], ...options],
        }),
        headers: { 'Content-Type': 'application/json' },
        method: 'POST',
    });
    const data = (await response.json()) as {
        result?: { value: ({ confirmationStatus: string; err: unknown } | null)[] };
    };
    return data.result?.value?.[0];
}

async function broadcastTransaction(rpcUrl: string, base64Tx: string): Promise<string> {
    const response = await fetch(rpcUrl, {
        body: JSON.stringify({
            id: 1,
            jsonrpc: '2.0',
            method: 'sendTransaction',
            // Preflight at the commitment the simulation above used: the node default
            // (`finalized`) rejects a fresh `confirmed` blockhash as not found.
            params: [base64Tx, { encoding: 'base64', preflightCommitment: 'confirmed', skipPreflight: false }],
        }),
        headers: { 'Content-Type': 'application/json' },
        method: 'POST',
    });
    const data = (await response.json()) as {
        error?: { code?: number; data?: { err?: unknown }; message: string };
        result?: string;
    };
    if (data.error) {
        const message = `RPC error: ${data.error.message}`;
        // An already processed transaction was sent before: look it up instead.
        const processed = data.error.data?.err === 'AlreadyProcessed' || /already been processed/i.test(message);
        const rejected = data.error.code === PREFLIGHT_FAILURE && !processed;
        throw rejected ? new PreflightRejectedError(message) : new Error(message);
    }
    if (!data.result) throw new Error('No signature returned from sendTransaction');
    return data.result;
}

/**
 * Outcome of the one-shot definitive status check performed after the
 * confirmation-poll loop times out (audit #3). Pure and testable without a live
 * RPC. Mirrors the Rust `interpret_post_timeout_status` four-case interpretation:
 *
 *  - landed cleanly            → `{ kind: 'confirmed' }`     (recover: treat as success)
 *  - landed but failed on-chain → `{ kind: 'failed' }`        (definitive: payment did not go through)
 *  - definitively not on-chain  → `{ kind: 'timeout' }`       (keep the timeout error)
 *  - the recovery RPC itself failed → `{ kind: 'timeout', detail }` (timeout, with RPC detail for triage)
 */
export type PostTimeoutStatus =
    | { detail: string; kind: 'failed' }
    | { detail?: string; kind: 'timeout' }
    | { kind: 'confirmed' };

export function interpretPostTimeoutStatus(status: { err: unknown } | null, rpcError?: string): PostTimeoutStatus {
    if (rpcError !== undefined) {
        return { detail: rpcError, kind: 'timeout' };
    }
    if (status === null) {
        // Definitively not on-chain.
        return { kind: 'timeout' };
    }
    if (status.err) {
        return { detail: JSON.stringify(status.err), kind: 'failed' };
    }
    return { kind: 'confirmed' };
}

async function waitForConfirmation(rpcUrl: string, signature: string, timeoutMs = 30_000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
        // A failed read is no outcome: the payment may still land.
        const status = await fetchSignatureStatus(rpcUrl, signature).catch(() => undefined);
        if (status) {
            if (status.err) {
                throw new Error(`Transaction failed: ${JSON.stringify(status.err)}`);
            }
            if (status.confirmationStatus === 'confirmed' || status.confirmationStatus === 'finalized') {
                return;
            }
        }
        await new Promise(r => setTimeout(r, 2_000));
    }

    // Audit #3: the poll loop timed out, but the tx may have landed during the
    // window while the RPC lagged. Do ONE definitive status check (with
    // `searchTransactionHistory`) to distinguish "landed" from "never landed"
    // before reporting a false-negative timeout.
    const outcome = await fetchPostTimeoutStatus(rpcUrl, signature);
    switch (outcome.kind) {
        case 'confirmed':
            // Landed cleanly during the timeout window — recover.
            console.warn(`[solana-mpp] confirmed_via_status_recovery: ${signature}`);
            return;
        case 'failed':
            throw new Error(`Transaction landed on-chain but failed: ${outcome.detail}`);
        case 'timeout':
            throw inProgress(signature, outcome.detail ?? 'confirmation timeout');
    }
}

async function fetchPostTimeoutStatus(rpcUrl: string, signature: string): Promise<PostTimeoutStatus> {
    try {
        const response = await fetch(rpcUrl, {
            body: JSON.stringify({
                id: 1,
                jsonrpc: '2.0',
                method: 'getSignatureStatuses',
                params: [[signature], { searchTransactionHistory: true }],
            }),
            headers: { 'Content-Type': 'application/json' },
            method: 'POST',
        });
        const data = (await response.json()) as {
            error?: { message: string };
            result?: { value: ({ err: unknown } | null)[] };
        };
        if (data.error) {
            return interpretPostTimeoutStatus(null, data.error.message);
        }
        return interpretPostTimeoutStatus(data.result?.value?.[0] ?? null);
    } catch (e) {
        return interpretPostTimeoutStatus(null, e instanceof Error ? e.message : String(e));
    }
}

export declare namespace charge {
    type Parameters = {
        /**
         * Accept client-broadcast payments without fee sponsorship. Defaults to false.
         * A public signature may match multiple challenges, so another caller can claim it first.
         */
        acceptPushMode?: boolean;
        /**
         * Currency identifier. "sol" (lowercase) for native SOL, or a
         * base58-encoded SPL token mint address. Defaults to "sol".
         */
        currency?: string;
        /** Token decimals (required when currency is a mint address). */
        decimals?: number;
        /**
         * Enable HTML payment link pages for browser requests.
         * When true, 402 responses for requests with `Accept: text/html`
         * will return an interactive payment page instead of JSON.
         *
         * Usage is seamless — just set `html: true` and `result.challenge`
         * automatically returns HTML for browsers:
         *
         * ```ts
         * const mppx = Mppx.create({
         *   methods: [solana.charge({ recipient, html: true, ... })],
         * })
         *
         * // In your handler:
         * const result = await mppx.charge({ amount: '10000' })(request)
         * if (result.status === 402) return result.challenge  // HTML for browsers, JSON for APIs
         * ```
         */
        html?: boolean;
        /**
         * Solana network. One of 'mainnet' | 'devnet' | 'localnet'. Defaults to
         * 'mainnet'. The legacy 'mainnet-beta' spelling is accepted as an alias.
         * Any other value is rejected at construction.
         */
        network?: 'devnet' | 'localnet' | 'mainnet-beta' | 'mainnet' | (string & {});
        /** Base58-encoded recipient public key that receives payments. */
        recipient: string;
        /**
         * Finish a payment whose confirmation was lost when its credential comes
         * back after the challenge expired; otherwise mppx answers with a new
         * challenge and the client pays twice. HTTP only: it replaces the
         * transport configured on `Mppx.create`.
         */
        recoverExpired?: boolean;
        /** Custom RPC URL. Defaults to public RPC for the selected network. */
        rpcUrl?: string;
        /**
         * Server-side signer for fee sponsorship (feePayer mode).
         * When provided, the server's public key is included in the challenge
         * as `feePayerKey`, and the server co-signs the transaction as fee payer
         * before broadcasting.
         *
         * Accepts any TransactionPartialSigner — KeyPairSigner, Keychain SolanaSigner, etc.
         */
        signer?: TransactionPartialSigner;
        /** Additional payment splits. Same asset as primary payment. Max 8 entries. */
        splits?: Array<{
            /** Amount in base units (same asset as primary). */
            amount: string;
            /** If true, create the split recipient ATA idempotently before payment. */
            ataCreationRequired?: boolean;
            /** Optional memo (max 566 bytes). */
            memo?: string;
            /** Base58-encoded recipient of this split. */
            recipient: string;
        }>;
        /**
         * Pluggable key-value store for consumed-signature tracking (replay prevention).
         * Defaults to in-memory. Use a persistent store in production.
         */
        store?: Store.Store;
        /** Token program hint. If omitted, clients fetch the mint owner and fail closed on lookup errors. */
        tokenProgram?: string;
        /**
         * Transaction message versions the server accepts and advertises in
         * `methodDetails.transactionVersions` (mpp-specs-txv1). Defaults to
         * `[0]`, which is not advertised. List `1` only once the cluster has
         * activated the `enable_tx_v1` feature gate. Legacy messages are
         * always refused.
         */
        transactionVersions?: readonly TransactionVersion[];
    };
}
