/**
 * The x402 `exact` SVM client scheme pay-kit registers for x402 v2.
 *
 * It builds the same transaction as `@x402/svm`'s `ExactSvmScheme` and reuses
 * its exported helpers (leg parsing, compute budget, version selection,
 * blockhash), but owns two checks of scheme_exact_svm.md §5 so pay-kit is
 * correct whatever the vendored package does:
 *
 * - §5.1: "Every split shares the top-level `asset`; a split MUST NOT name a
 *   different mint." A split carrying another `asset` is refused before any
 *   RPC work or signing.
 * - §5.4: "The client MUST include a `CreateIdempotent` instruction for each
 *   marked recipient whose ATA it has not confirmed to exist." Only an
 *   initialized (or frozen) token account of the asset and recipient, owned by
 *   the mint's token program, confirms the ATA. A prefunded System Program
 *   account at the derived address does not.
 */
import {
    type Address,
    address,
    appendTransactionMessageInstructions,
    createNoopSigner,
    createTransactionMessage,
    getAddressDecoder,
    getBase16Decoder,
    getBase64EncodedWireTransaction,
    getBase64Encoder,
    getTransactionEncoder,
    type Instruction,
    partiallySignTransactionMessageWithSigners,
    pipe,
    setTransactionMessageFeePayer,
    setTransactionMessageLifetimeUsingBlockhash,
} from '@solana/kit';
import {
    fetchMint,
    findAssociatedTokenPda,
    getCreateAssociatedTokenIdempotentInstruction,
    getTransferCheckedInstruction,
} from '@solana-program/token-2022';
import type { PaymentPayload, PaymentRequirements, SchemeNetworkClient } from '@x402/core/types';
import {
    applyTransactionV1Config,
    ATA_CREATION_COMPUTE_UNITS,
    type ClientSvmConfig,
    type ClientSvmSigner,
    computeBudgetInstructions,
    createRpcClient,
    DEFAULT_COMPUTE_UNIT_LIMIT,
    DEFAULT_COMPUTE_UNIT_PRICE_MICROLAMPORTS,
    DEFAULT_MAX_COMPUTE_UNITS,
    type ExactSvmPayloadV2,
    findDefaultAsset,
    MAX_MEMO_BYTES,
    MAX_SPLITS,
    maxTransactionSize,
    MEMO_PROGRAM_ADDRESS,
    parsePaymentLegs,
    type PaymentLeg,
    resolveBlockhash,
    resolveTransactionVersion,
    SPLIT_TRANSFER_COMPUTE_UNITS,
    SplitsError,
    TOKEN_2022_PROGRAM_ADDRESS,
    TOKEN_PROGRAM_ADDRESS,
} from '@x402/svm';

/** Reason code for a malformed split schema (scheme_exact_svm.md §5.5). */
const SPLITS_INVALID = 'invalid_exact_svm_splits_invalid';

/** The SPL Token account layout both token programs share in its first bytes. */
const TOKEN_ACCOUNT_SIZE_BYTES = 165;
const TOKEN_ACCOUNT_MINT_OFFSET_BYTES = 0;
const TOKEN_ACCOUNT_OWNER_OFFSET_BYTES = 32;
const TOKEN_ACCOUNT_OWNER_END_BYTES = 64;
const TOKEN_ACCOUNT_STATE_OFFSET_BYTES = 108;

/** SPL Token `AccountState` values that mean the account exists: Initialized (1) and Frozen (2). */
const CONFIRMED_TOKEN_ACCOUNT_STATES: ReadonlySet<number> = new Set([1, 2]);

const TOKEN_PROGRAMS: ReadonlySet<string> = new Set([TOKEN_PROGRAM_ADDRESS, TOKEN_2022_PROGRAM_ADDRESS]);

type Rpc = ReturnType<typeof createRpcClient>;

/** An account as `getMultipleAccounts` returns it with base64 encoding. */
type EncodedAccount = { readonly data: readonly [string, string]; readonly owner: string } | null;

/**
 * Validates every payment term of §5.1-§5.2 and returns the payment legs: the
 * primary remainder first, then one leg per split in `extra.splits` order.
 *
 * @throws SplitsError when the requirements violate §5.1 or §5.2
 */
function parseExactPaymentLegs(requirements: PaymentRequirements): PaymentLeg[] {
    const legs = parsePaymentLegs(requirements);
    const splits: unknown = requirements.extra?.splits ?? [];
    // parsePaymentLegs has already checked the array shape and bound.
    if (!Array.isArray(splits) || splits.length > MAX_SPLITS) throw new Error('unreachable: splits unchecked');
    splits.forEach((split: unknown, index: number) => {
        const asset = (split as Record<string, unknown>).asset;
        if (asset !== undefined && asset !== requirements.asset) {
            throw new SplitsError(SPLITS_INVALID, `extra.splits[${index}].asset must equal the top-level asset`);
        }
    });
    if (legs.length !== splits.length + 1) throw new Error('unreachable: one leg per split plus the primary');
    return legs;
}

/**
 * Whether account data is an initialized or frozen token account for `mint`
 * owned by `owner`, which is what confirms an ATA exists (§5.4).
 */
function isConfirmedTokenAccount(
    account: EncodedAccount,
    tokenProgram: Address,
    mint: Address,
    owner: Address,
): boolean {
    if (account === null || account.owner !== tokenProgram || account.data[1] !== 'base64') return false;
    const data = getBase64Encoder().encode(account.data[0]);
    if (data.byteLength < TOKEN_ACCOUNT_SIZE_BYTES) return false;
    const decoder = getAddressDecoder();
    const accountMint = decoder.decode(
        data.subarray(TOKEN_ACCOUNT_MINT_OFFSET_BYTES, TOKEN_ACCOUNT_OWNER_OFFSET_BYTES),
    );
    const accountOwner = decoder.decode(data.subarray(TOKEN_ACCOUNT_OWNER_OFFSET_BYTES, TOKEN_ACCOUNT_OWNER_END_BYTES));
    const state = data[TOKEN_ACCOUNT_STATE_OFFSET_BYTES];
    return (
        accountMint === mint &&
        accountOwner === owner &&
        state !== undefined &&
        CONFIRMED_TOKEN_ACCOUNT_STATES.has(state)
    );
}

/**
 * For each ATA, whether it is confirmed to exist as a token account. One
 * bounded batch call; an RPC failure confirms nothing, so every marked
 * recipient then gets the idempotent creation rather than a transfer that
 * could fail (§5.4).
 */
async function confirmAtas(
    rpc: Rpc,
    atas: readonly { readonly ata: Address; readonly owner: Address }[],
    mint: Address,
    tokenProgram: Address,
): Promise<boolean[]> {
    if (atas.length === 0) return [];
    if (atas.length > MAX_SPLITS + 1) throw new Error('unreachable: more ATAs than payment legs');
    let accounts: readonly EncodedAccount[];
    try {
        const { value } = await rpc
            .getMultipleAccounts(
                atas.map(entry => entry.ata),
                { encoding: 'base64' },
            )
            .send();
        accounts = value;
    } catch {
        return atas.map(() => false);
    }
    if (accounts.length !== atas.length) return atas.map(() => false);
    return atas.map((entry, index) => isConfirmedTokenAccount(accounts[index], tokenProgram, mint, entry.owner));
}

/** The leg instructions: creations for marked, unconfirmed ATAs, then one transfer per leg (§5.7). */
async function legInstructions(
    rpc: Rpc,
    legs: readonly PaymentLeg[],
    context: {
        readonly decimals: number;
        readonly feePayer: Address;
        readonly mint: Address;
        readonly signer: ClientSvmSigner;
        readonly tokenProgram: Address;
    },
): Promise<{ readonly creations: Instruction[]; readonly transfers: Instruction[] }> {
    const { mint, tokenProgram } = context;
    const [source] = await findAssociatedTokenPda({ mint, owner: context.signer.address, tokenProgram });
    const destinations = await Promise.all(
        legs.map(async leg => {
            const owner = address(leg.owner);
            const [ata] = await findAssociatedTokenPda({ mint, owner, tokenProgram });
            return { ata, leg, owner };
        }),
    );
    const marked = destinations.filter(entry => entry.leg.ataCreationRequired);
    const confirmed = await confirmAtas(rpc, marked, mint, tokenProgram);
    // One signer instance: kit rejects distinct signers for the same address.
    const payer = createNoopSigner(context.feePayer);
    const creations = marked
        .filter((_, index) => !confirmed[index])
        .map(({ ata, owner }) =>
            getCreateAssociatedTokenIdempotentInstruction({ ata, mint, owner, payer, tokenProgram }),
        );
    const transfers = destinations.map(({ ata, leg }) =>
        getTransferCheckedInstruction(
            {
                amount: leg.amount,
                authority: context.signer,
                decimals: context.decimals,
                destination: ata,
                mint,
                source,
            },
            { programAddress: tokenProgram },
        ),
    );
    return { creations, transfers };
}

/** The single Memo: the seller's `extra.memo`, else a random nonce that keeps each payment unique. */
function memoInstruction(requirements: PaymentRequirements): Instruction {
    const sellerMemo = requirements.extra?.memo;
    let data: Uint8Array;
    if (typeof sellerMemo === 'string' && sellerMemo !== '') {
        data = new TextEncoder().encode(sellerMemo);
        if (data.byteLength > MAX_MEMO_BYTES) throw new Error(`extra.memo exceeds maximum ${MAX_MEMO_BYTES} bytes`);
    } else {
        const nonce = crypto.getRandomValues(new Uint8Array(16));
        data = new TextEncoder().encode(getBase16Decoder().decode(nonce));
    }
    return { accounts: [], data, programAddress: address(MEMO_PROGRAM_ADDRESS) };
}

/**
 * SVM client for the x402 v2 `exact` scheme. Valid `extra.splits` distribute
 * the quoted total among several recipients; recipient policy runs before
 * this, in pay-kit's permissions.
 */
export class PayKitExactSvmScheme implements SchemeNetworkClient {
    readonly scheme = 'exact';
    readonly findDefaultAsset = findDefaultAsset;

    constructor(
        private readonly signer: ClientSvmSigner,
        private readonly config: ClientSvmConfig,
    ) {}

    async createPaymentPayload(
        x402Version: number,
        requirements: PaymentRequirements,
    ): Promise<Pick<PaymentPayload, 'payload' | 'x402Version'>> {
        const transactionVersion = resolveTransactionVersion(requirements.extra, this.config.transactionVersions);
        // Every term is validated before RPC work and signing (§5.6).
        const legs = parseExactPaymentLegs(requirements);
        const feePayer = requirements.extra?.feePayer;
        if (typeof feePayer !== 'string' || feePayer === '') {
            // scheme_exact_svm.md requires `extra.feePayer` (RULINGS S1).
            throw new Error('x402 exact offer is missing the required extra.feePayer (scheme_exact_svm.md)');
        }
        const rpc = createRpcClient(requirements.network, this.config.rpcUrl);
        const mint = await fetchMint(rpc, address(requirements.asset));
        if (!TOKEN_PROGRAMS.has(mint.programAddress)) {
            throw new Error('Asset was not created by a known token program');
        }
        const { creations, transfers } = await legInstructions(rpc, legs, {
            decimals: mint.data.decimals,
            feePayer: address(feePayer),
            mint: mint.address,
            signer: this.signer,
            tokenProgram: mint.programAddress,
        });
        const budget = {
            computeUnitLimit: Math.min(
                DEFAULT_MAX_COMPUTE_UNITS,
                DEFAULT_COMPUTE_UNIT_LIMIT +
                    (legs.length - 1) * SPLIT_TRANSFER_COMPUTE_UNITS +
                    creations.length * ATA_CREATION_COMPUTE_UNITS,
            ),
            computeUnitPriceMicroLamports: DEFAULT_COMPUTE_UNIT_PRICE_MICROLAMPORTS,
        };
        const lifetime = await resolveBlockhash(rpc, requirements);
        // Version 0 carries the budget as a ComputeBudget prefix; version 1 in
        // the message config, which already allows the maximum loaded data.
        const message = pipe(
            createTransactionMessage({ version: transactionVersion }),
            tx => applyTransactionV1Config(transactionVersion, budget, tx),
            tx => setTransactionMessageFeePayer(address(feePayer), tx),
            tx =>
                appendTransactionMessageInstructions(
                    [
                        ...computeBudgetInstructions(transactionVersion, budget),
                        ...creations,
                        ...transfers,
                        memoInstruction(requirements),
                    ],
                    tx,
                ),
            tx => setTransactionMessageLifetimeUsingBlockhash(lifetime, tx),
        );
        const signed = await partiallySignTransactionMessageWithSigners(message);
        // Each split adds a transfer and possibly a creation (§5.2): fail here
        // with the reason rather than send a transaction that cannot land.
        const sizeBytes = getTransactionEncoder().encode(signed).byteLength;
        const sizeLimitBytes = maxTransactionSize(transactionVersion);
        if (sizeBytes > sizeLimitBytes) {
            throw new Error(
                `Transaction is ${sizeBytes} bytes, over the ${sizeLimitBytes}-byte limit; reduce extra.splits or ATA creations`,
            );
        }
        const payload: ExactSvmPayloadV2 = { transaction: getBase64EncodedWireTransaction(signed) };
        return { payload, x402Version };
    }
}
