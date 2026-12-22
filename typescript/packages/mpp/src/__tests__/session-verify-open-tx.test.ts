/**
 * verifyOpenTx / submitOpenTx hardening coverage.
 *
 * Reinstates the server-side on-chain hardening tests that lived in the
 * deleted `session-server-on-chain.test.ts`, ported to the challenge-bound
 * verifyOpenTx API, plus coverage for the verifier checks that landed with
 * it:
 *
 *   - verifyOpenTx admits the transaction version first: version 0 by
 *     default, version 1 when `transactionVersions` lists it (with the
 *     version-1 header budget caps), never legacy; it rejects malformed wire
 *     bytes.
 *   - verifyOpenTx rejects v0 opens carrying address-lookup tables — every
 *     account it inspects must be static.
 *   - verifyOpenTx binds the open instruction's accounts (payee, mint,
 *     tokenProgram, authorizedSigner, rentPayer, fee payer) and args
 *     (deposit, minimumDeposit, openSlot) to the challenge.
 *   - waitForSignatureConfirmation accepts confirmed/finalized (and RPC
 *     endpoints that omit confirmationStatus), rejects on-chain errors,
 *     times out, and honors abort signals.
 *   - submitOpenTx verifies before broadcasting, waits for confirmation,
 *     and binds the confirmed channel account to the verified open.
 *
 * The blockhash/slot challenge-binding and distributionSplits-binding legs
 * are covered in `session-open-context.test.ts` — not duplicated here.
 */
import { createHash } from 'node:crypto';

import {
    address,
    generateKeyPairSigner,
    getBase64Codec,
    getCompiledTransactionMessageDecoder,
    getCompiledTransactionMessageEncoder,
    getTransactionDecoder,
    getTransactionEncoder,
    type KeyPairSigner,
    type Signature,
} from '@solana/kit';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import { stubClusterRpc } from './cluster-rpc-stub.js';
import { reencodeAsV1, V1_LOADED_ACCOUNTS_DATA_SIZE, VALID_SESSION_V1_CONFIG } from './reencode-v1.js';

import { buildOpenPaymentChannelTransaction } from '../client/PaymentChannels.js';
import type { SessionRequest } from '../client/Session.js';
import { getChannelEncoder } from '../generated/payment-channels/accounts/channel.js';
import { ChannelStatus } from '../generated/payment-channels/types/channelStatus.js';
import {
    PAYMENT_CHANNELS_PROGRAM_ID,
    type SignatureStatus,
    submitOpenTx,
    verifyOpenTx,
    type VerifyOpenTxExpected,
    waitForSignatureConfirmation,
} from '../server/session/on-chain.js';
import type { OpenPayload } from '../shared/session-types.js';

// The open builder checks the challenged blockhash against the client's
// cluster RPC before signing; answer it locally.
beforeEach(() => {
    stubClusterRpc();
});
afterEach(() => {
    vi.unstubAllGlobals();
});

const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_2022_PROGRAM = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
// resolveStablecoinMint('USDC', 'devnet') / ('USDC', 'mainnet')
const USDC_DEVNET_MINT = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';
const USDC_MAINNET_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const ADDRESS_LOOKUP_TABLE_PROGRAM = 'AddressLookupTab1e1111111111111111111111111';
const CHALLENGED_BLOCKHASH = 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N';
const CHALLENGED_SLOT = 314n;
const OPEN_SIGNATURE = 'OpenSig1111111111111111111111111111111111111111111111111111111' as Signature;

// ── fixtures (same conventions as session-open-context.test.ts) ────────

function challengeRequest(recipient: string, methodDetails: Record<string, unknown> = {}) {
    return {
        amount: '100',
        currency: 'USDC',
        recipient,
        suggestedDeposit: '5000',
        methodDetails: {
            channelProgram: PAYMENT_CHANNELS_PROGRAM_ID.toString(),
            decimals: 6,
            gracePeriodSeconds: 900,
            network: 'devnet',
            recentBlockhash: CHALLENGED_BLOCKHASH,
            recentSlot: CHALLENGED_SLOT.toString(),
            tokenProgram: TOKEN_PROGRAM,
            ...methodDetails,
        },
    };
}

async function clientOpenFixture() {
    const payer = await generateKeyPairSigner();
    const sessionSigner = await generateKeyPairSigner();
    const payee = await generateKeyPairSigner();
    const request = challengeRequest(payee.address) as unknown as SessionRequest;
    return { payee, payer, request, sessionSigner };
}

async function verifiedOpenFixture() {
    const { payee, payer, request, sessionSigner } = await clientOpenFixture();
    const open = await buildOpenPaymentChannelTransaction({
        authorizedSigner: sessionSigner.address,
        request,
        salt: 7n,
        signer: payer,
    });
    const openPayload: OpenPayload = {
        authorizedSigner: sessionSigner.address,
        channelId: open.channelId,
        depositAmount: open.deposit,
        gracePeriodSeconds: open.gracePeriod,
        mint: open.mint,
        openSlot: open.openSlot,
        payee: open.payee,
        payer: open.payer,
        salt: open.salt,
        transaction: open.transaction,
    };
    const expected: VerifyOpenTxExpected = {
        authorizedSigner: sessionSigner.address,
        channelProgram: PAYMENT_CHANNELS_PROGRAM_ID.toString(),
        currency: 'USDC',
        feePayer: payer.address,
        network: 'devnet',
        openSlot: CHALLENGED_SLOT,
        recentBlockhash: CHALLENGED_BLOCKHASH,
        recipient: open.payee,
        rentPayer: payer.address,
        splits: [],
        tokenProgram: TOKEN_PROGRAM,
    };
    return { expected, open, openPayload, payee, payer, sessionSigner };
}

/** Re-encode a v0 wire transaction as a legacy wire transaction, re-signed by `signer`. */
async function reencodeAsLegacy(transactionBase64: string, signer: KeyPairSigner): Promise<string> {
    const tx = getTransactionDecoder().decode(getBase64Codec().encode(transactionBase64));
    const compiled = getCompiledTransactionMessageDecoder().decode(tx.messageBytes);
    const legacyMessageBytes = getCompiledTransactionMessageEncoder().encode({
        ...compiled,
        version: 'legacy',
    } as never);
    const [signature] = await signer.signMessages([{ content: legacyMessageBytes as Uint8Array } as never]);
    const legacyTx = getTransactionEncoder().encode({
        messageBytes: legacyMessageBytes as never,
        signatures: { ...tx.signatures, ...signature } as never,
    });
    return getBase64Codec().decode(legacyTx);
}

/** Re-encode a v0 wire transaction with an injected address-lookup table. */
function injectAddressTableLookup(transactionBase64: string): string {
    const tx = getTransactionDecoder().decode(getBase64Codec().encode(transactionBase64));
    const compiled = getCompiledTransactionMessageDecoder().decode(tx.messageBytes);
    const messageBytes = getCompiledTransactionMessageEncoder().encode({
        ...compiled,
        addressTableLookups: [
            {
                lookupTableAddress: address(ADDRESS_LOOKUP_TABLE_PROGRAM),
                readonlyIndexes: [0],
                writableIndexes: [],
            },
        ],
    } as never);
    const withLookup = getTransactionEncoder().encode({
        messageBytes: messageBytes as never,
        signatures: tx.signatures,
    });
    return getBase64Codec().decode(withLookup);
}

/** Replace the payer's signature with a null (all-zero placeholder) entry. */
function stripSignature(transactionBase64: string, signer: string): string {
    const tx = getTransactionDecoder().decode(getBase64Codec().encode(transactionBase64));
    const signatures = { ...tx.signatures, [signer]: null };
    const stripped = getTransactionEncoder().encode({
        messageBytes: tx.messageBytes,
        signatures: signatures as never,
    });
    return getBase64Codec().decode(stripped);
}

// ── verifyOpenTx: transaction versions ──────────────────────────────────

describe('verifyOpenTx transaction versions', () => {
    test('rejects a version-1 open when the server accepts only the default [0]', async () => {
        const { expected, open, openPayload, payer } = await verifiedOpenFixture();
        const v1 = await reencodeAsV1(open.transaction, payer, VALID_SESSION_V1_CONFIG);
        for (const transactionVersions of [undefined, [0] as const]) {
            await expect(
                verifyOpenTx({
                    expected: { ...expected, transactionVersions },
                    openPayload: { ...openPayload, transaction: v1 },
                }),
            ).rejects.toThrow('transaction version 1 is not accepted; accepted versions: 0');
        }
    });

    test('accepts a version-1 open when transactionVersions lists 1', async () => {
        const { expected, open, openPayload, payer } = await verifiedOpenFixture();
        const v1 = await reencodeAsV1(open.transaction, payer, VALID_SESSION_V1_CONFIG);
        const verified = await verifyOpenTx({
            expected: { ...expected, transactionVersions: [0, 1] },
            openPayload: { ...openPayload, transaction: v1 },
        });
        expect(verified.channelId).toBe(open.channelId);
        expect(verified.deposit).toBe(5_000n);
    });

    test('rejects a version-0 open when the server accepts only version 1', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        await expect(
            verifyOpenTx({ expected: { ...expected, transactionVersions: [1] }, openPayload }),
        ).rejects.toThrow('transaction version 0 is not accepted; accepted versions: 1');
    });

    test('holds the version-1 header budget to the session caps', async () => {
        const { expected, open, openPayload, payer } = await verifiedOpenFixture();
        const accepting = { ...expected, transactionVersions: [0, 1] as const };
        const attempt = async (config: Parameters<typeof reencodeAsV1>[2]) =>
            await verifyOpenTx({
                expected: accepting,
                openPayload: { ...openPayload, transaction: await reencodeAsV1(open.transaction, payer, config) },
            });
        const { computeUnitLimit: _limit, ...withoutLimit } = VALID_SESSION_V1_CONFIG;
        await expect(attempt(withoutLimit)).rejects.toThrow('version 1 transaction config must set computeUnitLimit');
        await expect(attempt({ ...VALID_SESSION_V1_CONFIG, computeUnitLimit: 200_001 })).rejects.toThrow(
            'compute unit limit 200001 exceeds maximum 200000',
        );
        // 1_000_001 lamports over 200_000 units is a 5_000_005 micro-lamport price, over the 5_000_000 cap.
        await expect(attempt({ ...VALID_SESSION_V1_CONFIG, priorityFeeLamports: 1_000_001n })).rejects.toThrow(
            /compute unit price \d+ exceeds maximum 5000000/,
        );
        await expect(
            attempt({ ...VALID_SESSION_V1_CONFIG, loadedAccountsDataSizeLimit: V1_LOADED_ACCOUNTS_DATA_SIZE - 1 }),
        ).rejects.toThrow('version 1 loaded accounts data size limit must be 67108864');
        await expect(attempt({ ...VALID_SESSION_V1_CONFIG, priorityFeeLamports: 1_000_000n })).resolves.toBeDefined();
    });

    test('applies the sponsored price cap to a version-1 open the server pays for', async () => {
        const { expected, open, openPayload, payer } = await verifiedOpenFixture();
        // Judged as sponsored (the expected fee payer is not the channel payer):
        // 2_001 lamports over 200_000 units is a 10_005 micro-lamport price, over the 10_000 cap.
        const sponsored = { ...expected, feePayer: open.payee, transactionVersions: [0, 1] as const };
        const v1 = await reencodeAsV1(open.transaction, payer, {
            ...VALID_SESSION_V1_CONFIG,
            priorityFeeLamports: 2_001n,
        });
        await expect(
            verifyOpenTx({ expected: sponsored, openPayload: { ...openPayload, transaction: v1 } }),
        ).rejects.toThrow(/compute unit price \d+ exceeds maximum 10000/);
    });

    test('rejects ComputeBudget instructions in a version-1 open', async () => {
        const { expected, open, openPayload, payer } = await verifiedOpenFixture();
        // SetComputeUnitPrice(1): the budget belongs in the version-1 header.
        const setPrice = new Uint8Array([3, 1, 0, 0, 0, 0, 0, 0, 0]);
        const v1 = await reencodeAsV1(open.transaction, payer, VALID_SESSION_V1_CONFIG, {
            computeBudgetInstruction: setPrice,
        });
        await expect(
            verifyOpenTx({
                expected: { ...expected, transactionVersions: [0, 1] },
                openPayload: { ...openPayload, transaction: v1 },
            }),
        ).rejects.toThrow('version 1 transactions must not contain ComputeBudget instructions');
    });
});

// ── verifyOpenTx: transaction shape ─────────────────────────────────────

describe('verifyOpenTx transaction shape', () => {
    test('accepts a well-formed v0 open and returns the channel facts', async () => {
        const { expected, open, openPayload } = await verifiedOpenFixture();
        const verified = await verifyOpenTx({ expected, openPayload });
        expect(verified.channelId).toBe(open.channelId);
        expect(verified.deposit).toBe(5_000n);
        expect(verified.gracePeriod).toBe(900);
        expect(verified.openSlot).toBe(CHALLENGED_SLOT);
        expect(verified.payer).toBe(open.payer);
        expect(verified.salt).toBe(7n);
    });

    test('rejects a legacy-encoded open transaction, whatever the accepted set', async () => {
        const { expected, open, openPayload, payer } = await verifiedOpenFixture();
        const legacyTransaction = await reencodeAsLegacy(open.transaction, payer);
        expect(legacyTransaction).not.toBe(open.transaction);

        for (const transactionVersions of [undefined, [0, 1] as const]) {
            await expect(
                verifyOpenTx({
                    expected: { ...expected, transactionVersions },
                    openPayload: { ...openPayload, transaction: legacyTransaction },
                }),
            ).rejects.toThrow(/legacy transaction version is not accepted/);
        }
    });

    test('rejects a v0 open carrying an address-lookup table', async () => {
        const { expected, open, openPayload } = await verifiedOpenFixture();
        const withLookup = injectAddressTableLookup(open.transaction);

        await expect(
            verifyOpenTx({ expected, openPayload: { ...openPayload, transaction: withLookup } }),
        ).rejects.toThrow(/address lookup tables are not supported/);
    });

    test('rejects a payload without a transaction', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        await expect(verifyOpenTx({ expected, openPayload: { ...openPayload, transaction: '' } })).rejects.toThrow(
            /openPayload\.transaction is required/,
        );
    });

    test('rejects a transaction that is not base64', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        await expect(
            verifyOpenTx({ expected, openPayload: { ...openPayload, transaction: '@@@not-base64@@@' } }),
        ).rejects.toThrow();
    });

    test('rejects truncated transaction bytes', async () => {
        const { expected, open, openPayload } = await verifiedOpenFixture();
        const truncated = open.transaction.slice(0, 32);
        await expect(
            verifyOpenTx({ expected, openPayload: { ...openPayload, transaction: truncated } }),
        ).rejects.toThrow();
    });
});

// ── verifyOpenTx: Compute Budget policy ─────────────────────────────────

const COMPUTE_BUDGET_PROGRAM = 'ComputeBudget111111111111111111111111111111';

function unitLimit(units: number): Uint8Array {
    const data = new Uint8Array(5);
    data[0] = 2;
    new DataView(data.buffer).setUint32(1, units, true);
    return data;
}

function unitPrice(microLamports: bigint): Uint8Array {
    const data = new Uint8Array(9);
    data[0] = 3;
    new DataView(data.buffer).setBigUint64(1, microLamports, true);
    return data;
}

/** Open fixture whose fee payer is an operator (sponsored) or the channel payer. */
async function budgetOpenFixture(sponsored: boolean) {
    const { payee, payer, sessionSigner } = await clientOpenFixture();
    const operator = await generateKeyPairSigner();
    const request = challengeRequest(
        payee.address,
        sponsored ? { feePayer: true, feePayerKey: operator.address } : {},
    ) as unknown as SessionRequest;
    const open = await buildOpenPaymentChannelTransaction({
        authorizedSigner: sessionSigner.address,
        request,
        salt: 7n,
        signer: payer,
    });
    const feePayer = sponsored ? operator.address : payer.address;
    const openPayload: OpenPayload = {
        authorizedSigner: sessionSigner.address,
        channelId: open.channelId,
        depositAmount: open.deposit,
        gracePeriodSeconds: open.gracePeriod,
        mint: open.mint,
        openSlot: open.openSlot,
        payee: open.payee,
        payer: open.payer,
        salt: open.salt,
        transaction: open.transaction,
    };
    const expected: VerifyOpenTxExpected = {
        authorizedSigner: sessionSigner.address,
        channelProgram: PAYMENT_CHANNELS_PROGRAM_ID.toString(),
        currency: 'USDC',
        feePayer,
        network: 'devnet',
        openSlot: CHALLENGED_SLOT,
        recentBlockhash: CHALLENGED_BLOCKHASH,
        recipient: open.payee,
        rentPayer: feePayer,
        splits: [],
        tokenProgram: TOKEN_PROGRAM,
    };

    /** Prepend Compute Budget instructions to the open and re-sign it as the payer. */
    const withBudget = async (instructions: readonly { accounts?: number[]; data: Uint8Array }[]) => {
        const tx = getTransactionDecoder().decode(getBase64Codec().encode(open.transaction));
        const compiled = getCompiledTransactionMessageDecoder().decode(tx.messageBytes) as unknown as {
            header: { numReadonlyNonSignerAccounts: number };
            instructions: readonly unknown[];
            staticAccounts: readonly string[];
        };
        const programIndex = compiled.staticAccounts.length;
        const messageBytes = getCompiledTransactionMessageEncoder().encode({
            ...compiled,
            header: {
                ...compiled.header,
                numReadonlyNonSignerAccounts: compiled.header.numReadonlyNonSignerAccounts + 1,
            },
            instructions: [
                ...instructions.map(ix => ({
                    accountIndices: ix.accounts ?? [],
                    data: ix.data,
                    programAddressIndex: programIndex,
                })),
                ...compiled.instructions,
            ],
            staticAccounts: [...compiled.staticAccounts, COMPUTE_BUDGET_PROGRAM],
        } as never);
        const [payerSignature] = await payer.signMessages([{ content: messageBytes as Uint8Array } as never]);
        const signed = getTransactionEncoder().encode({
            messageBytes: messageBytes as never,
            signatures: { ...tx.signatures, ...payerSignature } as never,
        });
        const transaction = getBase64Codec().decode(signed);
        return await verifyOpenTx({ expected, openPayload: { ...openPayload, transaction } });
    };
    return { open, withBudget };
}

describe('verifyOpenTx Compute Budget policy', () => {
    test('a sponsored open with a client-selected excessive priority fee is rejected', async () => {
        const { withBudget } = await budgetOpenFixture(true);
        await expect(withBudget([{ data: unitPrice(1_000_000n) }, { data: unitLimit(1_000_000) }])).rejects.toThrow(
            /compute unit (price|limit) .* exceeds maximum/,
        );
    });

    test('sponsored opens accept the caps exactly and reject one past them', async () => {
        const { open, withBudget } = await budgetOpenFixture(true);
        const verified = await withBudget([{ data: unitLimit(200_000) }, { data: unitPrice(10_000n) }]);
        expect(verified.channelId).toBe(open.channelId);

        await expect(withBudget([{ data: unitPrice(10_001n) }])).rejects.toThrow(
            /compute unit price 10001 exceeds maximum 10000/,
        );
        await expect(withBudget([{ data: unitLimit(200_001) }])).rejects.toThrow(
            /compute unit limit 200001 exceeds maximum 200000/,
        );
    });

    test('payer-funded opens keep the general caps', async () => {
        const { open, withBudget } = await budgetOpenFixture(false);
        const verified = await withBudget([{ data: unitLimit(400_000) }, { data: unitPrice(5_000_000n) }]);
        expect(verified.channelId).toBe(open.channelId);

        await expect(withBudget([{ data: unitPrice(5_000_001n) }])).rejects.toThrow(/exceeds maximum 5000000/);
        await expect(withBudget([{ data: unitLimit(400_001) }])).rejects.toThrow(/exceeds maximum 400000/);
    });

    test('duplicate, unsupported, malformed and account-bearing instructions are rejected', async () => {
        const { withBudget } = await budgetOpenFixture(true);
        await expect(withBudget([{ data: unitPrice(1n) }, { data: unitPrice(1n) }])).rejects.toThrow(
            /duplicate SetComputeUnitPrice/,
        );
        await expect(withBudget([{ data: unitLimit(1) }, { data: unitLimit(1) }])).rejects.toThrow(
            /duplicate SetComputeUnitLimit/,
        );
        // SetLoadedAccountsDataSizeLimit
        await expect(withBudget([{ data: new Uint8Array([4, 0, 0, 1, 0]) }])).rejects.toThrow(
            /unsupported compute budget instruction/,
        );
        await expect(withBudget([{ data: unitPrice(1n).slice(0, 8) }])).rejects.toThrow(
            /unsupported compute budget instruction/,
        );
        await expect(withBudget([{ accounts: [0], data: unitPrice(1n) }])).rejects.toThrow(/must not have accounts/);
    });
});

// ── verifyOpenTx: instruction allowlist ────────────────────────────────

describe('verifyOpenTx instruction allowlist', () => {
    /**
     * Sponsored open with extra payment-channels instructions appended after
     * the real open, re-signed by the channel payer. The operator's fee-payer
     * slot stays empty so the server would co-sign it.
     */
    async function sponsoredOpenWithExtra(extra: readonly Uint8Array[]) {
        const { payee, payer, sessionSigner } = await clientOpenFixture();
        const operator = await generateKeyPairSigner();
        const request = challengeRequest(payee.address, {
            feePayer: true,
            feePayerKey: operator.address,
        }) as unknown as SessionRequest;
        const open = await buildOpenPaymentChannelTransaction({
            authorizedSigner: sessionSigner.address,
            request,
            salt: 7n,
            signer: payer,
        });
        const tx = getTransactionDecoder().decode(getBase64Codec().encode(open.transaction));
        const compiled = getCompiledTransactionMessageDecoder().decode(tx.messageBytes) as unknown as {
            instructions: readonly { accountIndices?: readonly number[]; programAddressIndex: number }[];
            staticAccounts: readonly string[];
        };
        const programIndex = compiled.staticAccounts.indexOf(PAYMENT_CHANNELS_PROGRAM_ID.toString());
        expect(programIndex).toBeGreaterThan(0);
        const openIx = compiled.instructions.find(ix => ix.programAddressIndex === programIndex);
        const messageBytes = getCompiledTransactionMessageEncoder().encode({
            ...compiled,
            instructions: [
                ...compiled.instructions,
                ...extra.map(data => ({
                    accountIndices: openIx?.accountIndices ?? [],
                    data,
                    programAddressIndex: programIndex,
                })),
            ],
        } as never);
        const [payerSignature] = await payer.signMessages([{ content: messageBytes as Uint8Array } as never]);
        const signed = getTransactionEncoder().encode({
            messageBytes: messageBytes as never,
            signatures: { ...tx.signatures, ...payerSignature } as never,
        });
        const transaction = getBase64Codec().decode(signed);
        const openPayload: OpenPayload = {
            authorizedSigner: sessionSigner.address,
            channelId: open.channelId,
            depositAmount: open.deposit,
            gracePeriodSeconds: open.gracePeriod,
            mint: open.mint,
            openSlot: open.openSlot,
            payee: open.payee,
            payer: open.payer,
            salt: open.salt,
            transaction,
        };
        const expected: VerifyOpenTxExpected = {
            authorizedSigner: sessionSigner.address,
            channelProgram: PAYMENT_CHANNELS_PROGRAM_ID.toString(),
            currency: 'USDC',
            feePayer: operator.address,
            network: 'devnet',
            openSlot: CHALLENGED_SLOT,
            recentBlockhash: CHALLENGED_BLOCKHASH,
            recipient: open.payee,
            rentPayer: operator.address,
            splits: [],
            tokenProgram: TOKEN_PROGRAM,
        };
        let operatorSignCalls = 0;
        const payerSigner = {
            address: operator.address,
            signTransactions: async (transactions: readonly unknown[]) => {
                operatorSignCalls += 1;
                return await operator.signTransactions(transactions as never);
            },
        };
        return { expected, openPayload, operatorSignCalls: () => operatorSignCalls, payerSigner };
    }

    test('the sponsored fixture without extras verifies', async () => {
        const { expected, openPayload } = await sponsoredOpenWithExtra([]);
        await expect(verifyOpenTx({ expected, openPayload })).resolves.toBeDefined();
    });

    test.each([
        ['a different payment-channels discriminator (topUp)', new Uint8Array([2, 0, 0, 0, 0, 0, 0, 0, 0])],
        ['empty instruction data', new Uint8Array([])],
        ['arbitrary data', new Uint8Array([0xff, 1, 2, 3])],
    ])('refuses an open carrying %s before co-signing', async (_label, data) => {
        const { expected, openPayload, operatorSignCalls, payerSigner } = await sponsoredOpenWithExtra([data]);
        await expect(verifyOpenTx({ expected, openPayload })).rejects.toThrow(
            /open transaction contains an unexpected instruction/,
        );
        const rpc = submitRpc([{ confirmationStatus: 'confirmed', err: null }]);
        await expect(
            submitOpenTx({
                confirm: { pollIntervalMs: 1, timeoutMs: 2_000 },
                expected,
                openPayload,
                payerSigner: payerSigner as never,
                rpc: rpc as never,
            }),
        ).rejects.toThrow(/open transaction contains an unexpected instruction/);
        expect(operatorSignCalls()).toBe(0);
        expect(rpc.sends).toHaveLength(0);
    });

    test('refuses an open carrying a second open instruction', async () => {
        const { openPayload: base } = await sponsoredOpenWithExtra([]);
        const tx = getTransactionDecoder().decode(getBase64Codec().encode(base.transaction!));
        const compiled = getCompiledTransactionMessageDecoder().decode(tx.messageBytes) as unknown as {
            instructions: readonly { data?: Uint8Array; programAddressIndex: number }[];
            staticAccounts: readonly string[];
        };
        const programIndex = compiled.staticAccounts.indexOf(PAYMENT_CHANNELS_PROGRAM_ID.toString());
        const openData = compiled.instructions.find(ix => ix.programAddressIndex === programIndex)?.data;
        expect(openData?.[0]).toBe(1);
        const { expected, openPayload } = await sponsoredOpenWithExtra([openData!]);
        await expect(verifyOpenTx({ expected, openPayload })).rejects.toThrow(
            /open transaction contains an unexpected instruction/,
        );
    });
});

// ── verifyOpenTx: challenge binding of accounts and args ────────────────

describe('verifyOpenTx binds the open instruction to the challenge', () => {
    test('rejects a payee that is not the expected recipient', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        const other = await generateKeyPairSigner();
        await expect(
            verifyOpenTx({ expected: { ...expected, recipient: other.address }, openPayload }),
        ).rejects.toThrow(/payee .* != expected recipient/);
    });

    test('rejects a mint that does not match the challenge currency', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        await expect(verifyOpenTx({ expected: { ...expected, mint: USDC_MAINNET_MINT }, openPayload })).rejects.toThrow(
            /mint .* != expected mint/,
        );
    });

    test('rejects a token program that does not match the challenge', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        await expect(
            verifyOpenTx({ expected: { ...expected, tokenProgram: TOKEN_2022_PROGRAM }, openPayload }),
        ).rejects.toThrow(/tokenProgram .* != expected/);
    });

    test('rejects an authorizedSigner that does not match the challenge', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        const other = await generateKeyPairSigner();
        await expect(
            verifyOpenTx({ expected: { ...expected, authorizedSigner: other.address }, openPayload }),
        ).rejects.toThrow(/authorizedSigner .* != expected/);
    });

    test('rejects a rentPayer that is not the expected operator', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        const other = await generateKeyPairSigner();
        await expect(
            verifyOpenTx({ expected: { ...expected, rentPayer: other.address }, openPayload }),
        ).rejects.toThrow(/rentPayer .* != expected/);
    });

    test('rejects a transaction fee payer that does not match the challenge policy', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        const other = await generateKeyPairSigner();
        await expect(verifyOpenTx({ expected: { ...expected, feePayer: other.address }, openPayload })).rejects.toThrow(
            /transaction fee payer .* != expected/,
        );
    });

    test('rejects an open the channel payer never signed', async () => {
        const { expected, open, openPayload, payer } = await verifiedOpenFixture();
        const unsigned = stripSignature(open.transaction, payer.address);
        await expect(
            verifyOpenTx({ expected, openPayload: { ...openPayload, transaction: unsigned } }),
        ).rejects.toThrow(/channel payer must sign the open transaction/);
    });

    test('rejects a deposit below the challenged minimumDeposit', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        await expect(verifyOpenTx({ expected: { ...expected, minimumDeposit: 5_001n }, openPayload })).rejects.toThrow(
            /deposit 5000 is below minimumDeposit 5001/,
        );
    });

    test('rejects a declared depositAmount that disagrees with the instruction', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        await expect(
            verifyOpenTx({ expected, openPayload: { ...openPayload, depositAmount: '4999' } }),
        ).rejects.toThrow(/deposit 5000 != payload depositAmount 4999/);
    });

    test('rejects an openSlot that disagrees with the challenged slot', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        await expect(
            verifyOpenTx({ expected: { ...expected, openSlot: CHALLENGED_SLOT - 1n }, openPayload }),
        ).rejects.toThrow(/openSlot .* does not match the payload/);
    });
});

// ── waitForSignatureConfirmation: RPC status polling ────────────────────

function statusRpc(statusSequence: (SignatureStatus | null)[]) {
    let statusCalls = 0;
    return {
        getSignatureStatuses: (_signatures: readonly Signature[]) => ({
            send: async () => {
                const status =
                    statusCalls < statusSequence.length
                        ? statusSequence[statusCalls]
                        : statusSequence[statusSequence.length - 1];
                statusCalls += 1;
                return { value: [status ?? null] };
            },
        }),
        statusCallCount: () => statusCalls,
    };
}

describe('waitForSignatureConfirmation status polling', () => {
    test("resolves once the signature reaches 'confirmed'", async () => {
        const rpc = statusRpc([{ confirmationStatus: 'confirmed', err: null }]);
        await waitForSignatureConfirmation({
            options: { pollIntervalMs: 1, timeoutMs: 2_000 },
            rpc,
            signature: OPEN_SIGNATURE,
        });
        expect(rpc.statusCallCount()).toBe(1);
    });

    test("resolves once the signature reaches 'finalized'", async () => {
        const rpc = statusRpc([{ confirmationStatus: 'finalized', err: null }]);
        await waitForSignatureConfirmation({
            options: { pollIntervalMs: 1, timeoutMs: 2_000 },
            rpc,
            signature: OPEN_SIGNATURE,
        });
        expect(rpc.statusCallCount()).toBe(1);
    });

    test('treats an RPC response that omits confirmationStatus as confirmed', async () => {
        const rpc = statusRpc([{ err: null }]);
        await waitForSignatureConfirmation({
            options: { pollIntervalMs: 1, timeoutMs: 2_000 },
            rpc,
            signature: OPEN_SIGNATURE,
        });
        expect(rpc.statusCallCount()).toBe(1);
    });

    test("keeps polling through null and 'processed' statuses", async () => {
        const rpc = statusRpc([
            null,
            { confirmationStatus: 'processed', err: null },
            { confirmationStatus: 'confirmed', err: null },
        ]);
        await waitForSignatureConfirmation({
            options: { pollIntervalMs: 1, timeoutMs: 2_000 },
            rpc,
            signature: OPEN_SIGNATURE,
        });
        expect(rpc.statusCallCount()).toBe(3);
    });

    test('rejects as soon as the status carries an on-chain error, even before confirmed', async () => {
        const rpc = statusRpc([{ confirmationStatus: 'processed', err: { InstructionError: [0, 'Custom'] } }]);
        await expect(
            waitForSignatureConfirmation({
                options: { pollIntervalMs: 1, timeoutMs: 2_000 },
                rpc,
                signature: OPEN_SIGNATURE,
            }),
        ).rejects.toThrow(/failed on-chain/);
    });

    test('times out when the signature never lands', async () => {
        const rpc = statusRpc([null]);
        await expect(
            waitForSignatureConfirmation({
                options: { pollIntervalMs: 1, timeoutMs: 20 },
                rpc,
                signature: OPEN_SIGNATURE,
            }),
        ).rejects.toThrow(/timed out/);
    });

    test('aborts without polling when the signal already fired', async () => {
        const rpc = statusRpc([null]);
        const controller = new AbortController();
        controller.abort();
        await expect(
            waitForSignatureConfirmation({
                options: { pollIntervalMs: 1, signal: controller.signal, timeoutMs: 2_000 },
                rpc,
                signature: OPEN_SIGNATURE,
            }),
        ).rejects.toThrow(/aborted/);
        expect(rpc.statusCallCount()).toBe(0);
    });
});

// ── submitOpenTx: verify → broadcast → confirm → bind channel state ─────

interface ChannelAccountFacts {
    readonly authorizedSigner: string;
    readonly deposit: bigint;
    readonly mint: string;
    readonly payee: string;
    readonly payer: string;
    readonly rentPayer: string;
    /** Defaults to the commitment of an empty distribution (no splits). */
    readonly distributionHash?: number[];
}

/** SHA-256 of the empty distribution preimage (u32 LE count 0). */
const EMPTY_DISTRIBUTION_HASH = Array.from(createHash('sha256').update(new Uint8Array(4)).digest());

/** Base64 account data for a confirmed Channel account with the given facts. */
function channelAccountData(facts: ChannelAccountFacts): string {
    const data = getChannelEncoder().encode({
        authorizedSigner: address(facts.authorizedSigner),
        bump: 255,
        closureStartedAt: 0n,
        deposit: facts.deposit,
        discriminator: 1,
        distributionHash: facts.distributionHash ?? EMPTY_DISTRIBUTION_HASH,
        gracePeriod: 900,
        mint: address(facts.mint),
        openSlot: CHALLENGED_SLOT,
        payee: address(facts.payee),
        payer: address(facts.payer),
        payerWithdrawnAt: 0n,
        rentPayer: address(facts.rentPayer),
        salt: 7n,
        settlement: { payoutWatermark: 0n, settled: 0n },
        status: Number(ChannelStatus.Open),
        version: 1,
    });
    return getBase64Codec().decode(data as Uint8Array);
}

function submitRpc(statusSequence: (SignatureStatus | null)[], channelData?: string) {
    const sends: string[] = [];
    const accountLookups: string[] = [];
    let statusCalls = 0;
    return {
        accountLookups,
        getAccountInfo: (accountAddress: string) => ({
            send: async () => {
                accountLookups.push(accountAddress);
                return {
                    context: { slot: 1n },
                    value:
                        channelData === undefined
                            ? null
                            : {
                                  data: [channelData, 'base64'],
                                  executable: false,
                                  lamports: 1_000_000n,
                                  owner: PAYMENT_CHANNELS_PROGRAM_ID.toString(),
                                  rentEpoch: 0n,
                                  space: BigInt(getBase64Codec().encode(channelData).byteLength),
                              },
                };
            },
        }),
        getSignatureStatuses: (_signatures: readonly Signature[]) => ({
            send: async () => {
                const status =
                    statusCalls < statusSequence.length
                        ? statusSequence[statusCalls]
                        : statusSequence[statusSequence.length - 1];
                statusCalls += 1;
                return { value: [status ?? null] };
            },
        }),
        sendTransaction: (wire: string) => ({
            send: async () => {
                sends.push(wire);
                return OPEN_SIGNATURE;
            },
        }),
        sends,
        statusCallCount: () => statusCalls,
    };
}

describe('submitOpenTx confirmation gating', () => {
    test('a verification failure rejects before anything is broadcast', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        const other = await generateKeyPairSigner();
        const rpc = submitRpc([{ confirmationStatus: 'confirmed', err: null }]);

        await expect(
            submitOpenTx({
                confirm: { pollIntervalMs: 1, timeoutMs: 2_000 },
                expected: { ...expected, recipient: other.address },
                openPayload,
                rpc: rpc as never,
            }),
        ).rejects.toThrow(/payee .* != expected recipient/);
        expect(rpc.sends).toHaveLength(0);
    });

    test('polls until confirmed, then binds the confirmed channel account', async () => {
        const { expected, open, openPayload, payer, sessionSigner } = await verifiedOpenFixture();
        const rpc = submitRpc(
            [null, { confirmationStatus: 'processed', err: null }, { confirmationStatus: 'confirmed', err: null }],
            channelAccountData({
                authorizedSigner: sessionSigner.address,
                deposit: 5_000n,
                mint: USDC_DEVNET_MINT,
                payee: open.payee,
                payer: payer.address,
                rentPayer: payer.address,
            }),
        );

        const result = await submitOpenTx({
            confirm: { pollIntervalMs: 1, timeoutMs: 2_000 },
            expected,
            openPayload,
            rpc: rpc as never,
        });
        expect(result.channelId).toBe(open.channelId);
        expect(result.signature).toBe(OPEN_SIGNATURE);
        expect(rpc.sends).toEqual([open.transaction]);
        expect(rpc.statusCallCount()).toBeGreaterThanOrEqual(3);
        expect(rpc.accountLookups).toEqual([open.channelId]);
    });

    test('a preflight-rejected duplicate whose open landed is rescued by the confirmed account', async () => {
        // First submission landed but the response (or the persist after it)
        // was lost; the retry dies at preflight like mainnet. The confirmed
        // channel account matches the verified open params only if this
        // exact open succeeded, so the retry must succeed.
        const { expected, open, openPayload, payer, sessionSigner } = await verifiedOpenFixture();
        const rpc = submitRpc(
            [{ confirmationStatus: 'confirmed', err: null }],
            channelAccountData({
                authorizedSigner: sessionSigner.address,
                deposit: 5_000n,
                mint: USDC_DEVNET_MINT,
                payee: open.payee,
                payer: payer.address,
                rentPayer: payer.address,
            }),
        );
        rpc.sendTransaction = () => ({
            send: async () => {
                throw new Error('Transaction simulation failed: This transaction has already been processed');
            },
        });

        const result = await submitOpenTx({
            confirm: { pollIntervalMs: 1, timeoutMs: 2_000 },
            expected,
            openPayload,
            rpc: rpc as never,
        });
        expect(result.channelId).toBe(open.channelId);
        expect(rpc.accountLookups).toEqual([open.channelId]);
    });

    test('a confirmed channel committing the configured splits is accepted', async () => {
        // Positive control for the distribution commitment with two splits.
        // The hash is the program golden shared with Go
        // (TestSessionDistributionHashMatchesProgramGolden).
        const splits = [
            { recipient: '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi', shareBps: 7500 },
            { recipient: '8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR', shareBps: 2500 },
        ];
        const golden = Array.from(
            Buffer.from('54c8975587750e8821e93f5d4af607d20d55a58ba1b9a4b49f72a542ed874a3f', 'hex'),
        );
        const { payee, payer, request, sessionSigner } = await clientOpenFixture();
        const challenged = {
            ...request,
            methodDetails: { ...request.methodDetails, distributionSplits: splits },
        } as unknown as SessionRequest;
        const open = await buildOpenPaymentChannelTransaction({
            authorizedSigner: sessionSigner.address,
            request: challenged,
            salt: 7n,
            signer: payer,
        });
        const openPayload: OpenPayload = {
            authorizedSigner: sessionSigner.address,
            channelId: open.channelId,
            depositAmount: open.deposit,
            distributionSplits: splits,
            gracePeriodSeconds: open.gracePeriod,
            mint: open.mint,
            openSlot: open.openSlot,
            payee: open.payee,
            payer: open.payer,
            salt: open.salt,
            transaction: open.transaction,
        };
        const expected: VerifyOpenTxExpected = {
            authorizedSigner: sessionSigner.address,
            channelProgram: PAYMENT_CHANNELS_PROGRAM_ID.toString(),
            currency: 'USDC',
            feePayer: payer.address,
            network: 'devnet',
            openSlot: CHALLENGED_SLOT,
            recentBlockhash: CHALLENGED_BLOCKHASH,
            recipient: payee.address,
            rentPayer: payer.address,
            splits,
            tokenProgram: TOKEN_PROGRAM,
        };
        const rpc = submitRpc(
            [{ confirmationStatus: 'confirmed', err: null }],
            channelAccountData({
                authorizedSigner: sessionSigner.address,
                deposit: 5_000n,
                distributionHash: golden,
                mint: USDC_DEVNET_MINT,
                payee: open.payee,
                payer: payer.address,
                rentPayer: payer.address,
            }),
        );

        const result = await submitOpenTx({
            confirm: { pollIntervalMs: 1, timeoutMs: 2_000 },
            expected,
            openPayload,
            rpc: rpc as never,
        });
        expect(result.channelId).toBe(open.channelId);
    });

    test('a preflight-rejected open over a channel with another distribution keeps the broadcast error', async () => {
        // The client opened this PDA earlier with its own splits; every other
        // field matches, so only the distribution commitment tells them apart.
        const { expected, open, openPayload, payer, sessionSigner } = await verifiedOpenFixture();
        const otherDistribution = Array.from(
            createHash('sha256')
                .update(
                    Buffer.concat([
                        Buffer.from([1, 0, 0, 0]),
                        Buffer.from(new Uint8Array(32).fill(9)),
                        Buffer.from([0x10, 0x27]),
                    ]),
                )
                .digest(),
        );
        const rpc = submitRpc(
            [{ confirmationStatus: 'confirmed', err: null }],
            channelAccountData({
                authorizedSigner: sessionSigner.address,
                deposit: 5_000n,
                distributionHash: otherDistribution,
                mint: USDC_DEVNET_MINT,
                payee: open.payee,
                payer: payer.address,
                rentPayer: payer.address,
            }),
        );
        rpc.sendTransaction = () => ({
            send: async () => {
                throw new Error('Transaction simulation failed: Allocate: account already in use');
            },
        });

        await expect(
            submitOpenTx({
                confirm: { pollIntervalMs: 1, timeoutMs: 2_000 },
                expected,
                openPayload,
                rpc: rpc as never,
            }),
        ).rejects.toThrow(/already in use/);
        expect(rpc.accountLookups).toEqual([open.channelId]);
    });

    test('a preflight-rejected open without a matching confirmed account keeps the broadcast error', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        const rpc = submitRpc([{ confirmationStatus: 'confirmed', err: null }]);
        rpc.sendTransaction = () => ({
            send: async () => {
                throw new Error('Transaction simulation failed: This transaction has already been processed');
            },
        });

        await expect(
            submitOpenTx({
                confirm: { pollIntervalMs: 1, timeoutMs: 2_000 },
                expected,
                openPayload,
                rpc: rpc as never,
            }),
        ).rejects.toThrow(/already been processed/);
    });

    test('throws when confirmation never arrives within the timeout', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        const rpc = submitRpc([null]);

        await expect(
            submitOpenTx({
                confirm: { pollIntervalMs: 1, timeoutMs: 20 },
                expected,
                openPayload,
                rpc: rpc as never,
            }),
        ).rejects.toThrow(/timed out/);
    });

    test('throws when the transaction failed on-chain', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        const rpc = submitRpc([{ confirmationStatus: 'confirmed', err: { InstructionError: [0, 'Custom'] } }]);

        await expect(
            submitOpenTx({
                confirm: { pollIntervalMs: 1, timeoutMs: 2_000 },
                expected,
                openPayload,
                rpc: rpc as never,
            }),
        ).rejects.toThrow(/failed on-chain/);
    });

    test('aborts when the signal fires', async () => {
        const { expected, openPayload } = await verifiedOpenFixture();
        const rpc = submitRpc([null]);
        const controller = new AbortController();
        controller.abort();

        await expect(
            submitOpenTx({
                confirm: { pollIntervalMs: 1, signal: controller.signal, timeoutMs: 2_000 },
                expected,
                openPayload,
                rpc: rpc as never,
            }),
        ).rejects.toThrow(/aborted/);
    });

    test('rejects when the confirmed channel account does not match the verified open', async () => {
        const { expected, open, openPayload, payer, sessionSigner } = await verifiedOpenFixture();
        const rpc = submitRpc(
            [{ confirmationStatus: 'confirmed', err: null }],
            channelAccountData({
                authorizedSigner: sessionSigner.address,
                // The chain reports a smaller deposit than the open declared.
                deposit: 4_000n,
                mint: USDC_DEVNET_MINT,
                payee: open.payee,
                payer: payer.address,
                rentPayer: payer.address,
            }),
        );

        await expect(
            submitOpenTx({
                confirm: { pollIntervalMs: 1, timeoutMs: 2_000 },
                expected,
                openPayload,
                rpc: rpc as never,
            }),
        ).rejects.toThrow(/confirmed channel state does not match/);
    });
});
