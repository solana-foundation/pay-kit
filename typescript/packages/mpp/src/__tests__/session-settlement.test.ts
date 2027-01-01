// Server settlement money-path coverage for the MPP session method.
//
// Reinstates the topUp / close coverage from the deleted
// session-server.test.ts against the reworked API:
//
//   - topUp: deposit update on success, and the reject paths (unknown
//     channel, sealed channel, mismatched payload, failed on-chain
//     verification).
//   - close: final-voucher monotonicity, idempotent close replay, and
//     failed-settlement retry (a close whose on-chain settle throws must be
//     retryable without losing the voucher watermark).
//   - operator-vs-client close authorization (server/Session.ts
//     handleClose): the operator-authorized and client-authorized paths and
//     the rejection of an unauthorized closer.

import {
    address,
    appendTransactionMessageInstructions,
    type Blockhash,
    compileTransaction,
    createTransactionMessage,
    generateKeyPairSigner,
    getBase64EncodedWireTransaction,
    getBase58Decoder,
    getBase64Codec,
    getCompiledTransactionMessageDecoder,
    getCompiledTransactionMessageEncoder,
    getTransactionDecoder,
    getTransactionEncoder,
    type KeyPairSigner,
    partiallySignTransaction,
    pipe,
    setTransactionMessageFeePayer,
    setTransactionMessageLifetimeUsingBlockhash,
    SOLANA_ERROR__JSON_RPC__SERVER_ERROR_NODE_UNHEALTHY,
    SOLANA_ERROR__JSON_RPC__SERVER_ERROR_SEND_TRANSACTION_PREFLIGHT_FAILURE,
    SOLANA_ERROR__TRANSACTION_ERROR__ALREADY_PROCESSED,
    SOLANA_ERROR__TRANSACTION_ERROR__BLOCKHASH_NOT_FOUND,
    SolanaError,
    verifySignature,
} from '@solana/kit';
import { getSetComputeUnitLimitInstruction, getSetComputeUnitPriceInstruction } from '@solana-program/compute-budget';
import { findAssociatedTokenPda } from '@solana-program/token';
import { afterEach, describe, expect, test, vi } from 'vitest';

import { reencodeAsV1, VALID_SESSION_V1_CONFIG } from './reencode-v1.js';

import { ActiveSession, signSessionAuthentication } from '../client/Session.js';
import { ASSOCIATED_TOKEN_PROGRAM, SYSTEM_PROGRAM } from '../constants.js';
import { getChannelEncoder } from '../generated/payment-channels/accounts/channel.js';
import { ChannelStatus } from '../generated/payment-channels/types/channelStatus.js';
import { session } from '../server/Session.js';
import {
    buildTopUpInstruction,
    PAYMENT_CHANNELS_PROGRAM_ID,
    type ServerInstruction,
    transactionSignatureFromWire,
} from '../server/session/on-chain.js';
import { type ChannelState, createMemorySessionStore, type SessionStore } from '../server/session/store.js';
import { buildAndSignWireTransaction } from '../server/session/wire-tx.js';

const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
// resolveStablecoinMint('USDC', 'devnet')
const USDC_DEVNET_MINT = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';
const BLOCKHASH = 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N';

/** What Kit throws when a node refuses a transaction at preflight. */
function preflightFailure(
    cause:
        | typeof SOLANA_ERROR__TRANSACTION_ERROR__ALREADY_PROCESSED
        | typeof SOLANA_ERROR__TRANSACTION_ERROR__BLOCKHASH_NOT_FOUND = SOLANA_ERROR__TRANSACTION_ERROR__BLOCKHASH_NOT_FOUND,
): Error {
    return new SolanaError(SOLANA_ERROR__JSON_RPC__SERVER_ERROR_SEND_TRANSACTION_PREFLIGHT_FAILURE, {
        cause: new SolanaError(cause),
    } as never);
}

// ── Fixtures ──────────────────────────────────────────────────────────────

/**
 * Minimal RPC mock covering the settlement money path:
 * `getLatestBlockhash` (settle-tx compilation), `sendTransaction`
 * (open/topUp/settle broadcast), and `getSignatureStatuses`
 * (submitTopUpTx confirmation).
 */
function mockRpc(
    options: {
        accountData?: string;
        confirmErr?: unknown;
        /** Confirmation levels served by successive status polls; the last one repeats. */
        confirmationLevels?: readonly string[];
        sendErrors?: number;
        /** Addresses served as existing system-owned accounts. */
        foreignAccounts?: ReadonlySet<string>;
        /** Addresses served as existing token accounts. */
        tokenAccounts?: ReadonlySet<string>;
    } = {},
) {
    let sendErrors = options.sendErrors ?? 0;
    const sent: string[] = [];
    const statusCalls: string[] = [];
    const accountCommitments: unknown[] = [];
    const levels = options.confirmationLevels ?? ['finalized'];
    let statusPolls = 0;
    const rpc = {
        getAccountInfo: (account: string, config?: { commitment?: unknown }) => {
            accountCommitments.push(config?.commitment);
            return {
                send: () =>
                    options.tokenAccounts?.has(account) || options.foreignAccounts?.has(account)
                        ? Promise.resolve({
                              context: { slot: 314n },
                              value: { owner: options.tokenAccounts?.has(account) ? TOKEN_PROGRAM : SYSTEM_PROGRAM },
                          })
                        : Promise.resolve({
                              context: { slot: 314n },
                              value:
                                  options.accountData === undefined
                                      ? null
                                      : {
                                            data: [options.accountData, 'base64'],
                                            executable: false,
                                            lamports: 1_000_000n,
                                            owner: PAYMENT_CHANNELS_PROGRAM_ID.toString(),
                                            rentEpoch: 0n,
                                            space: BigInt(getBase64Codec().encode(options.accountData).byteLength),
                                        },
                          }),
            };
        },
        getLatestBlockhash: () => ({
            send: () =>
                Promise.resolve({
                    context: { slot: 314n },
                    value: { blockhash: BLOCKHASH, lastValidBlockHeight: 100n },
                }),
        }),
        getSignatureStatuses: (sigs: readonly string[]) => ({
            send: () => {
                statusCalls.push(...sigs);
                const confirmationStatus = levels[Math.min(statusPolls++, levels.length - 1)];
                return Promise.resolve({
                    value: sigs.map(() => ({ confirmationStatus, err: options.confirmErr ?? null, slot: 314n })),
                });
            },
        }),
        sendTransaction: (wire: string) => ({
            send: () => {
                if (sendErrors > 0) {
                    sendErrors -= 1;
                    return Promise.reject(preflightFailure());
                }
                sent.push(wire);
                return Promise.resolve(`MockSig${sent.length}`);
            },
        }),
    };
    return { accountCommitments, rpc, sent, statusCalls };
}

interface Fixture {
    readonly channel: KeyPairSigner;
    readonly merchant: KeyPairSigner;
    readonly payer: KeyPairSigner;
    readonly sessionSigner: KeyPairSigner;
    readonly store: SessionStore;
}

async function makeFixture(): Promise<Fixture> {
    return {
        channel: await generateKeyPairSigner(),
        merchant: await generateKeyPairSigner(),
        payer: await generateKeyPairSigner(),
        sessionSigner: await generateKeyPairSigner(),
        store: createMemorySessionStore(),
    };
}

function channelState(f: Fixture, overrides: Partial<ChannelState> = {}): ChannelState {
    return {
        authorizedSigner: f.sessionSigner.address,
        channelId: f.channel.address,
        closeRequestedAt: undefined,
        committedDeliveries: [],
        cumulative: 0n,
        deposit: 1_000n,
        highestVoucherExpiresAt: undefined,
        highestVoucherSignature: undefined,
        idleTimeoutSeconds: 300,
        lastActivityAt: Date.now(),
        nextDeliverySequence: 0n,
        openSlot: 314n,
        openingChallengeId: 'open-challenge',
        payer: f.payer.address,
        pendingDeliveries: [],
        processedUses: [],
        rentPayer: f.payer.address,
        sealed: false,
        settledOnChain: 0n,
        spentAmount: 0n,
        voucherSigner: 'client',
        ...overrides,
    };
}

async function seedChannel(f: Fixture, overrides: Partial<ChannelState> = {}): Promise<ChannelState> {
    return await f.store.updateChannel(f.channel.address, () => channelState(f, overrides));
}

/**
 * Base64 account data for the fixture channel as `fetchChannel` returns it,
 * with the given confirmed deposit — served to `submitTopUpTx`'s
 * post-confirm re-check.
 */
function channelAccountData(f: Fixture, deposit: bigint, status = ChannelStatus.Open): string {
    const data = getChannelEncoder().encode({
        authorizedSigner: address(f.sessionSigner.address),
        bump: 255,
        closureStartedAt: 0n,
        deposit,
        discriminator: 1,
        distributionHash: new Array<number>(32).fill(0),
        gracePeriod: 900,
        mint: address(USDC_DEVNET_MINT),
        openSlot: 314n,
        payee: address(f.merchant.address),
        payer: address(f.payer.address),
        payerWithdrawnAt: 0n,
        rentPayer: address(f.payer.address),
        salt: 7n,
        settlement: { payoutWatermark: 0n, settled: 0n },
        status: Number(status),
        version: 1,
    });
    return getBase64Codec().decode(data as Uint8Array);
}

function makeMethod(f: Fixture, rpc: unknown, overrides: Record<string, unknown> = {}) {
    return session({
        amount: 100n,
        currency: 'USDC',
        gracePeriodSeconds: 900,
        network: 'devnet',
        recipient: f.merchant.address,
        rpc: rpc as never,
        signer: f.merchant,
        store: f.store,
        ...overrides,
    } as never);
}

function makeCred(f: Fixture, payload: Record<string, unknown>, challengeId = 'challenge-1') {
    return {
        challenge: {
            id: challengeId,
            intent: 'session' as const,
            method: 'solana' as const,
            realm: 'api.test',
            request: {
                amount: '100',
                currency: 'USDC',
                recipient: f.merchant.address,
                methodDetails: {
                    channelProgram: PAYMENT_CHANNELS_PROGRAM_ID.toString(),
                    gracePeriodSeconds: 900,
                    network: 'devnet',
                    tokenProgram: TOKEN_PROGRAM,
                },
            },
        },
        payload,
    };
}

type Method = ReturnType<typeof makeMethod>;

async function verify(method: Method, credential: ReturnType<typeof makeCred>) {
    return await method.verify({ credential, request: credential.challenge.request } as never);
}

/** Build a real, signed top-up wire transaction bound to the fixture channel. */
async function buildTopUpWire(
    f: Fixture,
    rpc: unknown,
    amount: bigint,
    payerSigner?: KeyPairSigner,
    prefix: readonly ServerInstruction[] = [],
): Promise<string> {
    const payer = payerSigner ?? f.payer;
    const instruction = await buildTopUpInstruction({
        amount,
        channelId: f.channel.address,
        mint: USDC_DEVNET_MINT,
        payer,
        tokenProgram: TOKEN_PROGRAM,
    });
    return await buildAndSignWireTransaction(rpc as never, payer, [...prefix, instruction]);
}

/** Re-encode a v0 wire transaction as a legacy (unversioned) wire transaction, re-signed by `signer`. */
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

// ── request() — transactionVersions ─────────────────────────────────────

describe('session() advertises transactionVersions', () => {
    const methodDetails = async (transactionVersions?: ReadonlyArray<0 | 1>) => {
        const f = await makeFixture();
        const method = makeMethod(f, mockRpc().rpc, transactionVersions ? { transactionVersions } : {});
        // A credential skips the blockhash prefetch.
        const built = await (
            method as unknown as {
                request: (args: unknown) => Promise<{ methodDetails: Record<string, unknown> }>;
            }
        ).request({ credential: {}, request: {} });
        return built.methodDetails;
    };

    test('omits the default [0] and lists any other set', async () => {
        expect(await methodDetails()).not.toHaveProperty('transactionVersions');
        expect(await methodDetails([0])).not.toHaveProperty('transactionVersions');
        expect((await methodDetails([1, 0])).transactionVersions).toEqual([0, 1]);
        expect((await methodDetails([1])).transactionVersions).toEqual([1]);
    });

    test('refuses an empty or unknown set at construction', async () => {
        const f = await makeFixture();
        expect(() => makeMethod(f, mockRpc().rpc, { transactionVersions: [] })).toThrow('at least one');
        expect(() => makeMethod(f, mockRpc().rpc, { transactionVersions: [2] })).toThrow('must be 0 or 1');
    });
});

// ── verify() — topUp ────────────────────────────────────────────────────

describe('session() verify() topUp', () => {
    test('topUp verifies the wire transaction, confirms it on-chain, and raises the deposit', async () => {
        const f = await makeFixture();
        const { rpc, sent, statusCalls } = mockRpc({ accountData: channelAccountData(f, 5_000n) });
        const method = makeMethod(f, rpc);
        await seedChannel(f);

        const wire = await buildTopUpWire(f, rpc, 4_000n);
        const receipt = await verify(
            method,
            makeCred(f, {
                action: 'topUp',
                additionalAmount: '4000',
                channelId: f.channel.address,
                transaction: wire,
            }),
        );

        expect(receipt.status).toBe('success');
        expect(receipt.reference).toBe(f.channel.address);
        // txHash is reserved for the close receipt's settlement signature
        // (draft-solana-session-00 receipt table); a top-up carries none.
        expect(receipt).toMatchObject({
            acceptedCumulative: '0',
            idleTimeoutSeconds: 300,
            intent: 'session',
            spent: '0',
        });
        expect(receipt).not.toHaveProperty('txHash');
        expect(sent).toHaveLength(1);
        expect(statusCalls).toContain('MockSig1');
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.deposit).toBe(5_000n);
    });

    test('topUp is credited only once its signature finalizes, against finalized state', async () => {
        const f = await makeFixture();
        const { accountCommitments, rpc, statusCalls } = mockRpc({
            accountData: channelAccountData(f, 5_000n),
            confirmationLevels: ['confirmed', 'finalized'],
        });
        const method = makeMethod(f, rpc);
        await seedChannel(f);

        const wire = await buildTopUpWire(f, rpc, 4_000n);
        accountCommitments.length = 0;
        const receipt = await verify(
            method,
            makeCred(f, { action: 'topUp', additionalAmount: '4000', channelId: f.channel.address, transaction: wire }),
        );

        expect(receipt.status).toBe('success');
        expect(statusCalls.filter(sig => sig === 'MockSig1')).toHaveLength(2);
        expect(accountCommitments).toEqual(['finalized']);
        expect((await f.store.getChannel(f.channel.address))?.deposit).toBe(5_000n);
    });

    test('topUp accepts Compute Budget instructions within the caps', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc({ accountData: channelAccountData(f, 5_000n) });
        const method = makeMethod(f, rpc);
        await seedChannel(f);

        const budget = [
            getSetComputeUnitLimitInstruction({ units: 400_000 }),
            getSetComputeUnitPriceInstruction({ microLamports: 5_000_000n }),
        ] as unknown as ServerInstruction[];
        const wire = await buildTopUpWire(f, rpc, 4_000n, undefined, budget);
        const receipt = await verify(
            method,
            makeCred(f, { action: 'topUp', additionalAmount: '4000', channelId: f.channel.address, transaction: wire }),
        );
        expect(receipt.status).toBe('success');
        expect(sent).toHaveLength(1);
    });

    test('topUp rejects an excessive Compute Budget price before broadcasting', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc({ accountData: channelAccountData(f, 5_000n) });
        const method = makeMethod(f, rpc);
        await seedChannel(f);

        const budget = [
            getSetComputeUnitPriceInstruction({ microLamports: 5_000_001n }),
        ] as unknown as ServerInstruction[];
        const wire = await buildTopUpWire(f, rpc, 4_000n, undefined, budget);
        await expect(
            verify(
                method,
                makeCred(f, {
                    action: 'topUp',
                    additionalAmount: '4000',
                    channelId: f.channel.address,
                    transaction: wire,
                }),
            ),
        ).rejects.toThrow(/submitTopUpTx: compute unit price 5000001 exceeds maximum 5000000/);
        expect(sent).toHaveLength(0);
    });

    test('a resubmitted top-up transaction credits the deposit exactly once', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc({ accountData: channelAccountData(f, 5_000n) });
        const method = makeMethod(f, rpc);
        await seedChannel(f);

        const wire = await buildTopUpWire(f, rpc, 4_000n);
        const cred = makeCred(f, {
            action: 'topUp',
            additionalAmount: '4000',
            channelId: f.channel.address,
            transaction: wire,
        });
        await verify(method, cred);
        const replayed = await verify(method, cred);

        expect(replayed.status).toBe('success');
        // The replay is answered from the recorded signature — no second
        // broadcast, no second credit.
        expect(sent).toHaveLength(1);
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.deposit).toBe(5_000n);
        expect(state?.processedTopUpSignatures).toHaveLength(1);
    });

    test('concurrently duplicated top-ups credit the deposit exactly once', async () => {
        const f = await makeFixture();
        const { rpc } = mockRpc({ accountData: channelAccountData(f, 5_000n) });
        const method = makeMethod(f, rpc);
        await seedChannel(f);

        const wire = await buildTopUpWire(f, rpc, 4_000n);
        const cred = makeCred(f, {
            action: 'topUp',
            additionalAmount: '4000',
            channelId: f.channel.address,
            transaction: wire,
        });
        // Both submissions read the pre-credit state and pass the replay
        // pre-check; the signature dedupe inside the atomic mutator is what
        // guarantees a single credit.
        const [first, second] = await Promise.all([verify(method, cred), verify(method, cred)]);

        expect(first.status).toBe('success');
        expect(second.status).toBe('success');
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.deposit).toBe(5_000n);
        expect(state?.processedTopUpSignatures).toHaveLength(1);
    });

    test('topUp rejects a legacy-encoded wire transaction before broadcasting it', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc({ accountData: channelAccountData(f, 5_000n) });
        const method = makeMethod(f, rpc, { transactionVersions: [0, 1] });
        await seedChannel(f);

        // MPP refuses legacy messages whatever the accepted set.
        const wire = await reencodeAsLegacy(await buildTopUpWire(f, rpc, 4_000n), f.payer);
        await expect(
            verify(
                method,
                makeCred(f, {
                    action: 'topUp',
                    additionalAmount: '4000',
                    channelId: f.channel.address,
                    transaction: wire,
                }),
            ),
        ).rejects.toThrow('legacy transaction version is not accepted; accepted versions: 0, 1');
        expect(sent).toHaveLength(0);
    });

    test('topUp admits a version-1 wire transaction only when transactionVersions lists 1', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc({ accountData: channelAccountData(f, 5_000n) });
        await seedChannel(f);
        const wire = await reencodeAsV1(await buildTopUpWire(f, rpc, 4_000n), f.payer, VALID_SESSION_V1_CONFIG);
        const cred = makeCred(f, {
            action: 'topUp',
            additionalAmount: '4000',
            channelId: f.channel.address,
            transaction: wire,
        });

        await expect(verify(makeMethod(f, rpc), cred)).rejects.toThrow(
            'transaction version 1 is not accepted; accepted versions: 0',
        );
        expect(sent).toHaveLength(0);

        const receipt = await verify(makeMethod(f, rpc, { transactionVersions: [0, 1] }), cred);
        expect(receipt.status).toBe('success');
        expect(sent).toHaveLength(1);
    });

    test('topUp holds a version-1 header budget to the session caps', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc({ accountData: channelAccountData(f, 5_000n) });
        const method = makeMethod(f, rpc, { transactionVersions: [1] });
        await seedChannel(f);
        const { computeUnitLimit: _limit, ...withoutLimit } = VALID_SESSION_V1_CONFIG;
        const wire = await reencodeAsV1(await buildTopUpWire(f, rpc, 4_000n), f.payer, withoutLimit);
        await expect(
            verify(
                method,
                makeCred(f, {
                    action: 'topUp',
                    additionalAmount: '4000',
                    channelId: f.channel.address,
                    transaction: wire,
                }),
            ),
        ).rejects.toThrow('version 1 transaction config must set computeUnitLimit');
        expect(sent).toHaveLength(0);
    });

    test('topUp rejects an unknown channel before touching the network', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc();
        const method = makeMethod(f, rpc);
        const ghost = await generateKeyPairSigner();

        const wire = await buildTopUpWire(f, rpc, 4_000n);
        await expect(
            verify(
                method,
                makeCred(f, { action: 'topUp', additionalAmount: '4000', channelId: ghost.address, transaction: wire }),
            ),
        ).rejects.toThrow(/not found/);
        expect(sent).toHaveLength(0);
    });

    test('topUp rejects a sealed channel', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc();
        const method = makeMethod(f, rpc);
        await seedChannel(f, { sealed: true });

        const wire = await buildTopUpWire(f, rpc, 4_000n);
        await expect(
            verify(
                method,
                makeCred(f, {
                    action: 'topUp',
                    additionalAmount: '4000',
                    channelId: f.channel.address,
                    transaction: wire,
                }),
            ),
        ).rejects.toThrow(/already sealed/);
        expect(sent).toHaveLength(0);
        expect((await f.store.getChannel(f.channel.address))?.deposit).toBe(1_000n);
    });

    test('topUp rejects when close is pending', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc();
        const method = makeMethod(f, rpc);
        await seedChannel(f, { closeRequestedAt: 123n });

        const wire = await buildTopUpWire(f, rpc, 4_000n);
        await expect(
            verify(
                method,
                makeCred(f, {
                    action: 'topUp',
                    additionalAmount: '4000',
                    channelId: f.channel.address,
                    transaction: wire,
                }),
            ),
        ).rejects.toThrow(/close is pending/);
        expect(sent).toHaveLength(0);
    });

    test('topUp rejects a zero additionalAmount', async () => {
        const f = await makeFixture();
        const { rpc } = mockRpc();
        const method = makeMethod(f, rpc);
        await seedChannel(f);

        await expect(
            verify(
                method,
                makeCred(f, {
                    action: 'topUp',
                    additionalAmount: '0',
                    channelId: f.channel.address,
                    transaction: 'wire',
                }),
            ),
        ).rejects.toThrow(/additionalAmount must be positive/);
    });

    test('topUp rejects a transaction whose payer does not match the persisted channel payer', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc();
        const method = makeMethod(f, rpc);
        await seedChannel(f);
        const intruder = await generateKeyPairSigner();

        // Self-consistent transaction, but funded by a different payer than
        // the one recorded at open: it pays its own fee, so the fee payer is
        // not the channel payer the policy requires.
        const wire = await buildTopUpWire(f, rpc, 4_000n, intruder);
        await expect(
            verify(
                method,
                makeCred(f, {
                    action: 'topUp',
                    additionalAmount: '4000',
                    channelId: f.channel.address,
                    transaction: wire,
                }),
            ),
        ).rejects.toThrow(/top-up transaction fee payer does not match the challenge policy/);
        expect(sent).toHaveLength(0);
        expect((await f.store.getChannel(f.channel.address))?.deposit).toBe(1_000n);
    });

    test('topUp rejects when the declared additionalAmount mismatches the instruction amount', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc();
        const method = makeMethod(f, rpc);
        await seedChannel(f);

        const wire = await buildTopUpWire(f, rpc, 999n);
        await expect(
            verify(
                method,
                makeCred(f, {
                    action: 'topUp',
                    additionalAmount: '4000',
                    channelId: f.channel.address,
                    transaction: wire,
                }),
            ),
        ).rejects.toThrow(/amount does not match additionalAmount/);
        expect(sent).toHaveLength(0);
        expect((await f.store.getChannel(f.channel.address))?.deposit).toBe(1_000n);
    });

    test('topUp rejects when the transaction fails on-chain and leaves the deposit unchanged', async () => {
        const f = await makeFixture();
        const { rpc, sent } = mockRpc({ confirmErr: { InstructionError: [0, 'Custom'] } });
        const method = makeMethod(f, rpc);
        await seedChannel(f);

        const wire = await buildTopUpWire(f, rpc, 4_000n);
        await expect(
            verify(
                method,
                makeCred(f, {
                    action: 'topUp',
                    additionalAmount: '4000',
                    channelId: f.channel.address,
                    transaction: wire,
                }),
            ),
        ).rejects.toThrow(/failed on-chain/);
        expect(sent).toHaveLength(1);
        expect((await f.store.getChannel(f.channel.address))?.deposit).toBe(1_000n);
    });
});

// ── verify() — sponsored topUp ──────────────────────────────────────────

/**
 * A top-up whose fee payer is the channel's sponsor, signed by the channel
 * payer only: the sponsor's slot is left for the server to co-sign.
 */
async function buildSponsoredTopUpWire(f: Fixture, sponsor: KeyPairSigner, amount: bigint): Promise<string> {
    const instruction = await buildTopUpInstruction({
        amount,
        channelId: f.channel.address,
        mint: USDC_DEVNET_MINT,
        payer: f.payer,
        tokenProgram: TOKEN_PROGRAM,
    });
    const message = pipe(
        createTransactionMessage({ version: 0 }),
        m => setTransactionMessageFeePayer(sponsor.address, m),
        m =>
            setTransactionMessageLifetimeUsingBlockhash(
                { blockhash: BLOCKHASH as Blockhash, lastValidBlockHeight: 100n },
                m,
            ),
        m => appendTransactionMessageInstructions([instruction], m),
    );
    const signed = await partiallySignTransaction([f.payer.keyPair], compileTransaction(message));
    return getBase64EncodedWireTransaction(signed);
}

describe('session() verify() sponsored topUp', () => {
    async function sponsoredFixture() {
        const f = await makeFixture();
        const sponsor = await generateKeyPairSigner();
        const mock = mockRpc({ accountData: channelAccountData(f, 5_000n) });
        const method = makeMethod(f, mock.rpc, { feePayer: true, feePayerSigner: sponsor });
        await seedChannel(f, { rentPayer: sponsor.address });
        const credential = (transaction: string) =>
            makeCred(f, { action: 'topUp', additionalAmount: '4000', channelId: f.channel.address, transaction });
        return { ...mock, credential, f, method, sponsor };
    }

    test('the sponsor co-signs the client top-up before broadcast', async () => {
        const { credential, f, method, sent, sponsor } = await sponsoredFixture();
        const wire = await buildSponsoredTopUpWire(f, sponsor, 4_000n);
        const clientTx = getTransactionDecoder().decode(getBase64Codec().encode(wire));
        expect(clientTx.signatures[sponsor.address]).toBeNull();

        const receipt = await verify(method, credential(wire));
        expect(receipt.status).toBe('success');
        expect(sent).toHaveLength(1);
        const broadcast = getTransactionDecoder().decode(getBase64Codec().encode(sent[0]!));
        // Same message, now carrying a valid sponsor signature next to the payer's.
        expect(broadcast.messageBytes).toEqual(clientTx.messageBytes);
        const sponsorSignature = broadcast.signatures[sponsor.address];
        expect(sponsorSignature).toBeTruthy();
        expect(
            await verifySignature(sponsor.keyPair.publicKey, sponsorSignature as never, broadcast.messageBytes),
        ).toBe(true);
        expect(
            await verifySignature(
                f.payer.keyPair.publicKey,
                broadcast.signatures[f.payer.address] as never,
                broadcast.messageBytes,
            ),
        ).toBe(true);
        expect((await f.store.getChannel(f.channel.address))?.deposit).toBe(5_000n);
    });

    test('a resubmitted sponsored top-up credits the deposit exactly once', async () => {
        const { credential, f, method, sent, sponsor } = await sponsoredFixture();
        const wire = await buildSponsoredTopUpWire(f, sponsor, 4_000n);

        await verify(method, credential(wire));
        const replay = await verify(method, credential(wire));
        expect(replay.status).toBe('success');
        expect(sent).toHaveLength(1);
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.deposit).toBe(5_000n);
        expect(state?.processedTopUpSignatures).toHaveLength(1);
    });

    test('a pre-filled sponsor signature slot is refused before broadcast', async () => {
        const { credential, f, method, sent, sponsor } = await sponsoredFixture();
        const wire = await buildSponsoredTopUpWire(f, sponsor, 4_000n);
        const tx = getTransactionDecoder().decode(getBase64Codec().encode(wire));
        const prefilled = getBase64Codec().decode(
            getTransactionEncoder().encode({
                messageBytes: tx.messageBytes,
                signatures: { ...tx.signatures, [sponsor.address]: new Uint8Array(64).fill(7) } as never,
            }),
        );

        await expect(verify(method, credential(prefilled))).rejects.toThrow(
            /fee-payer signature slot must be empty before server co-signing/,
        );
        expect(sent).toHaveLength(0);
        expect((await f.store.getChannel(f.channel.address))?.deposit).toBe(1_000n);
    });

    test('a top-up the client paid for itself under a sponsored channel is refused', async () => {
        const { credential, f, method, rpc, sent } = await sponsoredFixture();
        const selfPaid = await buildTopUpWire(f, rpc, 4_000n);

        await expect(verify(method, credential(selfPaid))).rejects.toThrow(
            /fee payer does not match the challenge policy/,
        );
        expect(sent).toHaveLength(0);
        expect((await f.store.getChannel(f.channel.address))?.deposit).toBe(1_000n);
    });
});

// ── verify() — close final-voucher monotonicity + idempotent replay ──────

async function watermarkedFixture(
    rpcOptions: Parameters<typeof mockRpc>[0] = {},
    methodOverrides: Record<string, unknown> = {},
    fixture?: Fixture,
) {
    const f = fixture ?? (await makeFixture());
    const mock = mockRpc(rpcOptions);
    const method = makeMethod(f, mock.rpc, methodOverrides);
    await seedChannel(f);

    const active = new ActiveSession({ channelId: f.channel.address, signer: f.sessionSigner });
    const voucher = await active.prepareVoucher(250n);
    const receipt = await verify(method, makeCred(f, { action: 'voucher', channelId: f.channel.address, voucher }));
    return { ...mock, active, f, method, receipt, voucher };
}

describe('session() verify() close monotonicity', () => {
    test('an accepted voucher advances the watermark', async () => {
        const { active, f, method, receipt, voucher } = await watermarkedFixture();
        expect(receipt.status).toBe('success');
        expect(receipt.reference).toBe(f.channel.address);
        expect(receipt).toMatchObject({
            acceptedCumulative: '250',
            idleTimeoutSeconds: 300,
            intent: 'session',
            spent: '100',
        });

        const state = await f.store.getChannel(f.channel.address);
        expect(state?.cumulative).toBe(250n);
        expect(state?.highestVoucherSignature).toBe(voucher.signature);

        // A replay of the accepted voucher authorizes no further request and
        // leaves the channel untouched.
        const before = await f.store.getChannel(f.channel.address);
        await expect(
            verify(method, makeCred(f, { action: 'voucher', channelId: f.channel.address, voucher })),
        ).rejects.toThrow(/already accepted/);
        expect(await f.store.getChannel(f.channel.address)).toEqual(before);

        // The next request is paid with a fresh voucher.
        const next = await active.prepareVoucher(500n);
        const fresh = await verify(
            method,
            makeCred(f, { action: 'voucher', channelId: f.channel.address, voucher: next }),
        );
        expect(fresh).toMatchObject({ acceptedCumulative: '500', spent: '200' });
    });

    test('a voucher action whose top-level channelId diverges from the signed voucher is rejected', async () => {
        const { f, method } = await watermarkedFixture();
        const voucher = await new ActiveSession({
            channelId: f.channel.address,
            signer: f.sessionSigner,
        }).prepareVoucher(300n);

        await expect(
            verify(method, makeCred(f, { action: 'voucher', channelId: '11111111111111111111111111111111', voucher })),
        ).rejects.toThrow(/does not match the signed voucher/);

        const state = await f.store.getChannel(f.channel.address);
        expect(state?.cumulative).toBe(250n);
    });

    test('a close whose nested voucher is bound to another channel is rejected', async () => {
        const { f, method, sent } = await watermarkedFixture();
        const foreign = await new ActiveSession({
            channelId: '11111111111111111111111111111111',
            signer: f.sessionSigner,
        }).prepareVoucher(300n);

        await expect(
            verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher: foreign })),
        ).rejects.toThrow(/does not match the close channelId/);

        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeUndefined();
        expect(sent).toHaveLength(0);
    });

    test('close rejects a non-monotonic final voucher and does not flip close-pending', async () => {
        const { f, method, sent } = await watermarkedFixture();
        const stale = await new ActiveSession({ channelId: f.channel.address, signer: f.sessionSigner }).prepareVoucher(
            100n,
        );

        await expect(
            verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher: stale })),
        ).rejects.toThrow(/cumulative-not-monotonic/);

        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeUndefined();
        expect(state?.cumulative).toBe(250n);
        expect(state?.sealed).toBe(false);
        expect(sent).toHaveLength(0);
    });

    test('close accepts an idempotent replay of the current highest voucher and settles it', async () => {
        const { f, method, sent, voucher } = await watermarkedFixture();

        const receipt = await verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher }));
        expect(receipt.status).toBe('success');
        expect(receipt.reference).toBe(f.channel.address);
        expect(receipt).toMatchObject({ refunded: '750', txHash: 'MockSig1' });
        expect(sent).toHaveLength(1);

        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeDefined();
        expect(state?.cumulative).toBe(250n);
        expect(state?.sealed).toBe(true);
        expect(state?.settledOnChain).toBe(250n);
        expect(state?.settledSignature).toBe('MockSig1');
    });

    test('close with an advancing final voucher raises the watermark before settling', async () => {
        const { active, f, method, sent } = await watermarkedFixture();
        const finalVoucher = await active.prepareVoucher(750n);

        const receipt = await verify(
            method,
            makeCred(f, { action: 'close', channelId: f.channel.address, voucher: finalVoucher }),
        );
        expect(receipt.status).toBe('success');
        expect(sent).toHaveLength(1);

        const state = await f.store.getChannel(f.channel.address);
        expect(state?.cumulative).toBe(750n);
        expect(state?.highestVoucherSignature).toBe(finalVoucher.signature);
        expect(state?.sealed).toBe(true);
        expect(state?.settledOnChain).toBe(750n);
    });
});

describe('session() close does not bill unauthenticated reservations', () => {
    // Reservations come only from POST /__402/session/deliveries, which checks
    // no credential: they prove neither the payer's request nor a delivery.
    async function withForeignReservation() {
        const fixture = await watermarkedFixture();
        await fixture.f.store.updateChannel(fixture.f.channel.address, current => ({
            ...current!,
            // Reserved by anyone who knows the channel id, never committed.
            pendingDeliveries: [{ amount: 100n, deliveryId: 'delivery-1', expiresAt: 1n, sequence: 1n }],
        }));
        return fixture;
    }

    test('a reservation neither blocks the close nor raises what it settles', async () => {
        const { f, method, sent, voucher } = await withForeignReservation();
        const before = await f.store.getChannel(f.channel.address);
        const receipt = await verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher }));
        expect(receipt.status).toBe('success');
        expect(sent).toHaveLength(1);
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.settledOnChain).toBe(before!.cumulative);
        expect(state?.spentAmount).toBe(before!.spentAmount);
    });
});

/** Decode a sent wire transaction into program / account addresses / data per instruction. */
function decodeSent(wire: string): { accounts: string[]; data: Uint8Array; program: string }[] {
    const tx = getTransactionDecoder().decode(getBase64Codec().encode(wire));
    const message = getCompiledTransactionMessageDecoder().decode(tx.messageBytes) as unknown as {
        instructions: readonly {
            accountIndices?: readonly number[];
            data?: Uint8Array;
            programAddressIndex: number;
        }[];
        staticAccounts: readonly string[];
    };
    return message.instructions.map(ix => ({
        accounts: (ix.accountIndices ?? []).map(index => message.staticAccounts[index]!),
        data: ix.data ?? new Uint8Array(),
        program: message.staticAccounts[ix.programAddressIndex]!,
    }));
}

async function usdcAta(owner: string): Promise<string> {
    const [ata] = await findAssociatedTokenPda({
        mint: address(USDC_DEVNET_MINT),
        owner: address(owner),
        tokenProgram: address(TOKEN_PROGRAM),
    });
    return ata;
}

describe('session() preserves the stored channel ABI', () => {
    test.each([undefined, 1] as const)('V1 channel (%s) closes after switching the server to V2', async version => {
        const { f, sent, voucher, rpc } = await watermarkedFixture();
        await f.store.updateChannel(f.channel.address, current => ({ ...current!, channelVersion: version }));
        const method = makeMethod(f, rpc, { channelVersion: 2 });
        await verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher }));
        expect(
            decodeSent(sent[0]!)
                .filter(ix => ix.program === PAYMENT_CHANNELS_PROGRAM_ID.toString())
                .map(ix => ix.data[0]),
        ).toContain(7);
    });

    test('V2 close keeps its stored distribution hook after server configuration changes', async () => {
        const { f, sent, voucher, rpc } = await watermarkedFixture();
        const hookProgram = (await generateKeyPairSigner()).address;
        await f.store.updateChannel(f.channel.address, current => ({
            ...current!,
            channelVersion: 2,
            channelHooks: { postDistribute: { programId: hookProgram, entrypoint: [1, 2, 3, 4, 5, 6, 7, 8] } },
        }));
        const method = makeMethod(f, rpc, { channelVersion: 2, channelHooks: {} });
        await verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher }));
        const distribute = decodeSent(sent[0]!).find(
            ix => ix.program === PAYMENT_CHANNELS_PROGRAM_ID.toString() && ix.data[0] === 12,
        );
        expect(distribute).toBeDefined();
        expect(distribute!.accounts).toContain(hookProgram);
    });
});

describe('session() close settlement treasury', () => {
    // ATA(4zTeC5mVqWLruDexgU2mV66p9t5vCA9JyiZqdGDUspap, USDC_DEVNET_MINT, TOKEN_PROGRAM)
    const DEVNET_TREASURY_ATA = 'BSMX9adNvtMHhBSbiuDeaPZZbF82cmPJkSHyptJSHecz';
    // ATA(Cs2zdfUNonRdRGsiZUQQLdTxzxVvJZmgiX2mpLYKuEqP, USDC_DEVNET_MINT, TOKEN_PROGRAM)
    const MAINNET_TREASURY_ATA = 'FhCMrXE7ciBXZpSwuNwPT4HTkWcsUaMkFrUvDGJD8sP2';

    test('a devnet close distributes to the devnet treasury ATA', async () => {
        const { f, method, sent, voucher } = await watermarkedFixture();

        const receipt = await verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher }));
        expect(receipt.status).toBe('success');
        expect(sent).toHaveLength(1);

        const distribute = decodeSent(sent[0]!).find(
            ix => ix.program === PAYMENT_CHANNELS_PROGRAM_ID.toString() && ix.data[0] === 7,
        );
        expect(distribute).toBeDefined();
        const treasuryAta = distribute!.accounts[6];
        expect(treasuryAta).toBe(DEVNET_TREASURY_ATA);
        expect(treasuryAta).not.toBe(MAINNET_TREASURY_ATA);
    });

    test('session construction rejects a network without a known deployment', async () => {
        const f = await makeFixture();
        expect(() => makeMethod(f, mockRpc().rpc, { currency: USDC_DEVNET_MINT, network: 'testnet' })).toThrow(
            /Unsupported network "testnet"/,
        );
    });
});

describe('session() close settlement destination ATAs', () => {
    const DEVNET_TREASURY = '4zTeC5mVqWLruDexgU2mV66p9t5vCA9JyiZqdGDUspap';

    /**
     * Close a watermarked channel and return every idempotent ATA create in
     * the settle transaction. `existing` / `foreign` pick owners whose USDC
     * ATA address is served as a token account / a system-owned account.
     */
    async function closeAndInspect(options: {
        existing?: (f: Fixture) => readonly string[];
        foreign?: (f: Fixture) => readonly string[];
        splits?: (f: Fixture) => readonly { recipient: string; shareBps: number }[];
    }) {
        const f = await makeFixture();
        const atasOf = async (owners: readonly string[]) => new Set(await Promise.all(owners.map(usdcAta)));
        const tokenAccounts = await atasOf(options.existing?.(f) ?? []);
        const foreignAccounts = await atasOf(options.foreign?.(f) ?? []);
        const { method, sent, voucher } = await watermarkedFixture(
            { foreignAccounts, tokenAccounts },
            options.splits ? { distributionSplits: options.splits(f) } : {},
            f,
        );

        const receipt = await verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher }));
        expect(receipt.status).toBe('success');
        expect(sent).toHaveLength(1);
        const instructions = decodeSent(sent[0]!);
        const creates = instructions
            .filter(ix => ix.program === ASSOCIATED_TOKEN_PROGRAM)
            .map(ix => ({
                ata: ix.accounts[1],
                data: Array.from(ix.data),
                owner: ix.accounts[2],
                payer: ix.accounts[0],
            }));
        const distributeIndex = instructions.findIndex(
            ix => ix.program === PAYMENT_CHANNELS_PROGRAM_ID.toString() && ix.data[0] === 7,
        );
        const lastCreateIndex = instructions.map(ix => ix.program).lastIndexOf(ASSOCIATED_TOKEN_PROGRAM);
        return { creates, distributeIndex, f, lastCreateIndex };
    }

    test('missing payee and treasury ATAs are created before distribute', async () => {
        const { creates, distributeIndex, f, lastCreateIndex } = await closeAndInspect({
            existing: f => [f.payer.address],
        });

        expect(creates).toEqual(
            await Promise.all(
                [f.merchant.address, DEVNET_TREASURY].map(async owner => ({
                    ata: await usdcAta(owner),
                    data: [1],
                    owner,
                    payer: f.merchant.address,
                })),
            ),
        );
        expect(lastCreateIndex).toBeLessThan(distributeIndex);
    });

    test('a missing payer ATA is never created by the merchant', async () => {
        const { creates, f } = await closeAndInspect({ existing: f => [f.merchant.address, DEVNET_TREASURY] });

        expect(creates).toEqual([]);
        expect(creates.map(create => create.ata)).not.toContain(await usdcAta(f.payer.address));
    });

    test('only the missing payee ATA is created', async () => {
        const { creates, f } = await closeAndInspect({ existing: f => [f.payer.address, DEVNET_TREASURY] });

        expect(creates.map(create => create.owner)).toEqual([f.merchant.address]);
    });

    test('existing destination ATAs add no create instructions', async () => {
        const { creates } = await closeAndInspect({
            existing: f => [f.payer.address, f.merchant.address, DEVNET_TREASURY],
        });

        expect(creates).toEqual([]);
    });

    test('a system-owned account at the ATA address is still created', async () => {
        // Lamports sent to an uninitialized ATA address leave it system-owned.
        const { creates, f } = await closeAndInspect({
            existing: f => [f.payer.address, DEVNET_TREASURY],
            foreign: f => [f.merchant.address],
        });

        expect(creates.map(create => create.owner)).toEqual([f.merchant.address]);
    });

    test('split recipient ATAs are created once each, deduplicated against the payee', async () => {
        const splitRecipient = (await generateKeyPairSigner()).address;
        const { creates, f } = await closeAndInspect({
            existing: f => [f.payer.address, DEVNET_TREASURY],
            splits: f => [
                { recipient: splitRecipient, shareBps: 500 },
                { recipient: f.merchant.address, shareBps: 250 },
            ],
        });

        expect(creates.map(create => create.owner)).toEqual([f.merchant.address, splitRecipient]);
    });
});

// ── verify() — close retry after a failed settlement ─────────────────────

describe('session() verify() close retry', () => {
    test('a failed settlement leaves close re-drivable without losing the watermark; the retry settles', async () => {
        const { f, method, sent, voucher } = await watermarkedFixture({ sendErrors: 1 });

        // First close: the on-chain settle submit fails — close stays
        // pending, and the voucher watermark survives untouched.
        await expect(
            verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher })),
        ).rejects.toThrow(/simulation failed/i);
        let state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeDefined();
        expect(state?.sealed).toBe(false);
        expect(state?.settledSignature).toBeUndefined();
        expect(state?.cumulative).toBe(250n);
        expect(state?.highestVoucherSignature).toBe(voucher.signature);

        // Retry succeeds and seals the channel.
        const receipt = await verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher }));
        expect(receipt.status).toBe('success');
        expect(sent).toHaveLength(1);
        state = await f.store.getChannel(f.channel.address);
        expect(state?.sealed).toBe(true);
        expect(state?.settledOnChain).toBe(250n);
        expect(state?.settledSignature).toBe('MockSig1');

        // A third close on the sealed channel rejects.
        await expect(
            verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher })),
        ).rejects.toThrow(/sealed/);
        expect(sent).toHaveLength(1);
    });
});

/**
 * A node whose settlements land, fail or vanish as told. `send` answers a
 * settlement; `statuses` holds what the chain knows, by signature.
 */
function settlementNode(send: (signature: string, attempt: number) => Promise<string>) {
    const mock = mockRpc();
    const sent: string[] = [];
    const statuses = new Map<string, { confirmationStatus: string | null; err: unknown; slot: bigint }>();
    const chain: {
        account: string | null;
        blockHeight: bigint;
        finalizedSlot: bigint;
        history: { err: unknown }[];
        owner: string;
    } = {
        account: null,
        blockHeight: 1_000n,
        finalizedSlot: 315n,
        history: [{ err: null }],
        owner: PAYMENT_CHANNELS_PROGRAM_ID,
    };
    const rpc = {
        ...mock.rpc,
        getAccountInfo: () => ({
            send: () =>
                Promise.resolve({
                    context: { slot: chain.finalizedSlot },
                    value: chain.account === null ? null : { data: [chain.account, 'base64'], owner: chain.owner },
                }),
        }),
        getLatestBlockhash: () => ({
            send: () =>
                Promise.resolve({
                    context: { slot: 314n },
                    value: { blockhash: BLOCKHASH, lastValidBlockHeight: chain.blockHeight + 150n },
                }),
        }),
        getSignatureStatuses: (signatures: readonly string[]) => ({
            send: () => Promise.resolve({ value: signatures.map(signature => statuses.get(signature) ?? null) }),
        }),
        getSignaturesForAddress: () => ({ send: () => Promise.resolve(chain.history) }),
        sendTransaction: (wire: string) => ({
            send: () => {
                const signature = transactionSignatureFromWire(wire);
                sent.push(signature);
                return send(signature, sent.length);
            },
        }),
    };
    const land = (signature: string, err: unknown = null, confirmationStatus: string | null = 'confirmed') =>
        void statuses.set(signature, { confirmationStatus, err, slot: 315n });
    return { chain, land, rpc, sent };
}

/** A channel with an accepted 250-unit voucher, and a way to close it. */
async function closableChannel(node: ReturnType<typeof settlementNode>, overrides: Partial<ChannelState> = {}) {
    const f = await makeFixture();
    const active = new ActiveSession({ channelId: f.channel.address, signer: f.sessionSigner });
    const voucher = await active.prepareVoucher(250n);
    await seedChannel(f, {
        cumulative: 250n,
        highestVoucherExpiresAt: BigInt(voucher.voucher.expiresAt ?? 0),
        highestVoucherSignature: voucher.signature,
        ...overrides,
    });
    const method = makeMethod(f, node.rpc);
    const close = () => verify(method, makeCred(f, { action: 'close', channelId: f.channel.address, voucher }));
    const channel = async () => (await f.store.getChannel(f.channel.address))!;
    return { channel, close, f, method };
}

const realSetTimeout = globalThis.setTimeout;

/** Advances the fake clock until `done`. Signing runs on real time, so each step yields to it. */
async function elapseUntil(done: () => Promise<boolean> | boolean): Promise<void> {
    while (!(await done())) {
        await vi.advanceTimersByTimeAsync(1_000);
        await new Promise(resolve => realSetTimeout(resolve, 2));
    }
}

/** The result of a close that waits out the confirmation timeout. */
async function outcomeOf<T>(work: Promise<T>): Promise<PromiseSettledResult<T>> {
    let result: PromiseSettledResult<T> | undefined;
    void Promise.allSettled([work]).then(([settled]) => (result = settled));
    await elapseUntil(() => result !== undefined);
    return result!;
}

describe('session() seals a channel only by a settlement that landed', () => {
    afterEach(() => vi.useRealTimers());

    test('control: a confirmed settlement seals the channel', async () => {
        const node = settlementNode(signature => {
            node.land(signature);
            return Promise.resolve(signature);
        });
        const { channel, close } = await closableChannel(node);

        const receipt = await close();
        expect(receipt).toMatchObject({ status: 'success', txHash: node.sent[0] });

        expect(await channel()).toMatchObject({ sealed: true, settledOnChain: 250n, settledSignature: node.sent[0] });
        expect((await channel()).pendingSettlement).toBeUndefined();
    });

    test('a settlement that never confirms does not seal; one that lands late is found, not sent again', async () => {
        vi.useFakeTimers();
        const node = settlementNode(signature => Promise.resolve(signature));
        const { channel, close } = await closableChannel(node);

        expect(await outcomeOf(close())).toMatchObject({ status: 'rejected' });
        expect(await channel()).toMatchObject({ pendingSettlement: { signature: node.sent[0] }, sealed: false });

        // It can still land, up to its last valid block: a retry sends nothing.
        node.chain.blockHeight += 150n;
        await expect(close()).rejects.toThrow(/in progress/);
        for (const level of ['processed', null]) {
            node.land(node.sent[0]!, null, level);
            await expect(close()).rejects.toThrow(/in progress/);
        }

        node.land(node.sent[0]!);
        const receipt = await close();
        expect(receipt).toMatchObject({ status: 'success', txHash: node.sent[0] });
        expect(await channel()).toMatchObject({ sealed: true, settledSignature: node.sent[0] });
        expect(node.sent).toHaveLength(1);
    });

    test.each([
        { answer: () => new TypeError('fetch failed'), name: 'was lost' },
        {
            answer: () => preflightFailure(SOLANA_ERROR__TRANSACTION_ERROR__ALREADY_PROCESSED),
            name: 'says already processed',
        },
    ])('a settlement that landed seals the channel when the send answer $name', async ({ answer }) => {
        const node = settlementNode(signature => {
            node.land(signature);
            return Promise.reject(answer());
        });
        const { channel, close } = await closableChannel(node);

        const receipt = await close();
        expect(receipt).toMatchObject({ status: 'success', txHash: node.sent[0] });
        expect(await channel()).toMatchObject({ sealed: true, settledSignature: node.sent[0] });
    });

    test.each([
        { name: 'expired', then: (node: ReturnType<typeof settlementNode>) => void (node.chain.blockHeight += 151n) },
        {
            name: 'failed on-chain',
            then: (node: ReturnType<typeof settlementNode>) => node.land(node.sent[0]!, { InstructionError: [1, 0] }),
        },
    ])('a settlement that $name is replaced by a new one', async ({ then }) => {
        vi.useFakeTimers();
        const node = settlementNode((signature, attempt) => {
            if (attempt === 2) node.land(signature);
            return Promise.resolve(signature);
        });
        const { channel, close, f } = await closableChannel(node);
        expect(await outcomeOf(close())).toMatchObject({ status: 'rejected' });
        then(node);
        // The stub's blockhash never changes, so the second settlement needs other bytes.
        await f.store.updateChannel(f.channel.address, current => ({ ...current!, rentPayer: f.merchant.address }));

        await expect(close()).resolves.toMatchObject({ status: 'success' });

        expect(node.sent).toHaveLength(2);
        expect(await channel()).toMatchObject({ sealed: true, settledSignature: node.sent[1] });
    });

    test('a settlement refused by an unhealthy node is sent again at once', async () => {
        const node = settlementNode((signature, attempt) => {
            if (attempt === 1) {
                return Promise.reject(
                    new SolanaError(SOLANA_ERROR__JSON_RPC__SERVER_ERROR_NODE_UNHEALTHY, {
                        __serverMessage: 'Node is behind',
                        numSlotsBehind: 200n,
                    } as never),
                );
            }
            node.land(signature);
            return Promise.resolve(signature);
        });
        const { channel, close } = await closableChannel(node);

        await expect(close()).rejects.toThrow();
        expect((await channel()).pendingSettlement).toBeUndefined();
        await close();
        expect((await channel()).sealed).toBe(true);
    });

    test('a sent settlement whose status names no level does not seal the channel yet', async () => {
        vi.useFakeTimers();
        const node = settlementNode(signature => {
            node.land(signature, null, null);
            return Promise.resolve(signature);
        });
        const { channel, close } = await closableChannel(node);

        expect(await outcomeOf(close())).toMatchObject({ status: 'rejected' });
        expect(await channel()).toMatchObject({ pendingSettlement: { signature: node.sent[0] }, sealed: false });
        node.land(node.sent[0]!);
        expect(await close()).toMatchObject({ txHash: node.sent[0] });
    });

    test.each([
        { account: ChannelStatus.Distributed, finalizedSlot: 315n, name: 'distributed', sealed: true },
        { account: null, finalizedSlot: 314n + 1_501n, name: 'gone after the open window', sealed: true },
        { account: null, finalizedSlot: 314n + 1_500n, name: 'not seen by the node yet', sealed: false },
        { account: null, finalizedSlot: 5_000n, history: [], name: 'unknown to another cluster', sealed: false },
        { account: null, finalizedSlot: 5_000n, history: [{ err: {} }], name: 'never opened', sealed: false },
        { account: 'dust', finalizedSlot: 5_000n, name: 'gone, with SOL sent to its address', sealed: true },
        { account: ChannelStatus.Open, finalizedSlot: 5_000n, name: 'open', sealed: false },
        { account: ChannelStatus.Sealed, finalizedSlot: 5_000n, name: 'sealed but not paid out', sealed: false },
    ])('after a refusal, a channel that is $name on-chain: sealed $sealed', async ({ account, sealed, ...at }) => {
        const node = settlementNode(() => Promise.reject(preflightFailure()));
        const { channel, close, f } = await closableChannel(node);
        node.chain.finalizedSlot = at.finalizedSlot;
        if (at.history) node.chain.history = at.history;
        if (account === 'dust') Object.assign(node.chain, { account: '', owner: SYSTEM_PROGRAM });
        else if (typeof account === 'number') node.chain.account = channelAccountData(f, 1_000n, account);
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);

        const [result] = await Promise.allSettled([close()]);
        const warnings = warn.mock.calls.length;
        warn.mockRestore();

        expect(result.status).toBe(sealed ? 'fulfilled' : 'rejected');
        // Somebody else closed it, so the server does not know what the payer got back.
        if (result.status === 'fulfilled') expect(result.value).not.toHaveProperty('refunded');
        const state = await channel();
        expect(state.sealed).toBe(sealed);
        expect(state.settledSignature).toBeUndefined();
        expect(state.settledOnChain).toBe(0n);
        expect(warnings).toBe(sealed ? 1 : 0);
    });

    test('two closes at once send one settlement', async () => {
        // The first send is answered only after the other close has given up or sent as well.
        let release = () => {};
        const otherCloseDone = new Promise<void>(resolve => (release = resolve));
        const node = settlementNode(async (signature, attempt) => {
            if (attempt === 2) release();
            await otherCloseDone;
            node.land(signature);
            return signature;
        });
        // Both closes read the channel before either stores its settlement.
        const blockhash = node.rpc.getLatestBlockhash;
        let bothRead = () => {};
        const read = new Promise<void>(resolve => (bothRead = resolve));
        let reads = 0;
        node.rpc.getLatestBlockhash = () => ({
            send: async () => {
                if (++reads === 2) bothRead();
                await read;
                return await blockhash().send();
            },
        });
        const { channel, close } = await closableChannel(node);
        const closes = [close(), close()];
        for (const attempt of closes) attempt.catch(release);

        const results = await Promise.allSettled(closes);

        expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
        expect(node.sent).toHaveLength(1);
        expect((await channel()).sealed).toBe(true);
    });

    test.each(['idle', 'requested'] as const)('a refused %s close is driven again without the payer', async kind => {
        vi.useFakeTimers();
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
        const node = settlementNode((signature, attempt) => {
            if (attempt === 1) return Promise.reject(preflightFailure());
            node.land(signature);
            return Promise.resolve(signature);
        });
        const { channel, close } = await closableChannel(node, { idleTimeoutSeconds: kind === 'idle' ? 2 : 86_400 });
        if (kind === 'requested') await expect(close()).rejects.toThrow(/simulation failed/i);

        await elapseUntil(() => node.sent.length === 1);
        expect(await channel()).toMatchObject({ closeRequestedAt: expect.any(BigInt), sealed: false });

        await elapseUntil(async () => (await channel()).sealed);
        expect(node.sent).toHaveLength(2);
        expect(await channel()).toMatchObject({ sealed: true, settledSignature: node.sent[1] });
        warn.mockRestore();
    });

    test('a settlement left behind by an earlier process is found at start', async () => {
        const node = settlementNode(signature => Promise.resolve(signature));
        const signature = getBase58Decoder().decode(new Uint8Array(64).fill(7));
        node.land(signature);
        const { channel } = await closableChannel(node, {
            closeRequestedAt: 1n,
            pendingSettlement: { lastValidBlockHeight: 1n, signature },
        });

        await vi.waitFor(async () => expect((await channel()).sealed).toBe(true));
        expect((await channel()).settledSignature).toBe(signature);
        expect(node.sent).toHaveLength(0);
    });

    test('a close left behind by an earlier process is settled at start', async () => {
        const node = settlementNode(signature => {
            node.land(signature);
            return Promise.resolve(signature);
        });
        const { channel } = await closableChannel(node, { closeRequestedAt: 1n });

        await vi.waitFor(async () => expect((await channel()).sealed).toBe(true));
        expect(node.sent).toHaveLength(1);
    });
});

// ── verify() — operator-vs-client close authorization ────────────────────

describe('session() verify() close authorization', () => {
    test('client-mode close without a voucher is rejected', async () => {
        const { f, method, sent } = await watermarkedFixture();

        await expect(verify(method, makeCred(f, { action: 'close', channelId: f.channel.address }))).rejects.toThrow(
            /client-mode close requires a voucher/,
        );
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeUndefined();
        expect(sent).toHaveLength(0);
    });

    test('client-mode close with an authentication proof is rejected', async () => {
        const { f, method, sent } = await watermarkedFixture();
        const authentication = await signSessionAuthentication({
            challengeId: 'open-challenge',
            channelId: f.channel.address,
            signer: f.payer,
        });

        await expect(
            verify(method, makeCred(f, { action: 'close', authentication, channelId: f.channel.address })),
        ).rejects.toThrow(/client-mode close must not include authentication/);
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeUndefined();
        expect(sent).toHaveLength(0);
    });

    async function operatorFixture(rpcOptions: { sendErrors?: number } = {}) {
        const f = await makeFixture();
        const operator = await generateKeyPairSigner();
        const mock = mockRpc(rpcOptions);
        const method = makeMethod(f, mock.rpc, {
            operatorVoucherSigner: operator,
            voucherSigner: 'operator',
        });
        const authentication = await signSessionAuthentication({
            challengeId: 'open-challenge',
            channelId: f.channel.address,
            signer: f.payer,
        });
        await seedChannel(f, {
            authentication,
            authorizedSigner: operator.address,
            voucherSigner: 'operator',
        });
        return { ...mock, authentication, f, method, operator };
    }

    test('operator-mode close with the bound authentication proof succeeds and settles', async () => {
        const { authentication, f, method, sent } = await operatorFixture();

        const receipt = await verify(
            method,
            makeCred(f, { action: 'close', authentication, channelId: f.channel.address }),
        );
        expect(receipt.status).toBe('success');
        expect(receipt.reference).toBe(f.channel.address);
        expect(receipt).toMatchObject({ refunded: '1000', txHash: 'MockSig1' });
        expect(sent).toHaveLength(1);

        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeDefined();
        expect(state?.sealed).toBe(true);
        expect(state?.settledSignature).toBe('MockSig1');
    });

    test('operator-mode close must not include a voucher', async () => {
        const { authentication, f, method, operator, sent } = await operatorFixture();
        const voucher = await new ActiveSession({ channelId: f.channel.address, signer: operator }).prepareVoucher(
            100n,
        );

        await expect(
            verify(method, makeCred(f, { action: 'close', authentication, channelId: f.channel.address, voucher })),
        ).rejects.toThrow(/operator-mode close must not include a voucher/);
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeUndefined();
        expect(sent).toHaveLength(0);
    });

    test('operator-mode close without the bound authentication proof is rejected', async () => {
        const { f, method, sent } = await operatorFixture();

        await expect(verify(method, makeCred(f, { action: 'close', channelId: f.channel.address }))).rejects.toThrow(
            /operator-mode close requires the bound authentication proof/,
        );
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeUndefined();
        expect(sent).toHaveLength(0);
    });

    test('operator-mode close from an unauthorized closer is rejected', async () => {
        const { f, method, sent } = await operatorFixture();
        const intruder = await generateKeyPairSigner();
        // The intruder signs a valid-looking proof for this channel, but it
        // is not the proof bound at open (different payer + signature).
        const forged = await signSessionAuthentication({
            challengeId: 'open-challenge',
            channelId: f.channel.address,
            signer: intruder,
        });

        await expect(
            verify(method, makeCred(f, { action: 'close', authentication: forged, channelId: f.channel.address })),
        ).rejects.toThrow(/close authentication does not match the proof bound at open/);
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeUndefined();
        expect(state?.sealed).toBe(false);
        expect(sent).toHaveLength(0);
    });

    test('operator-mode close against a record with no proof binding names the wiped/legacy state', async () => {
        const { authentication, f, method, sent } = await operatorFixture();
        // Simulate a record rewritten by a pre-binding writer: the binding
        // fields are gone, indistinguishable from a pre-binding record.
        await seedChannel(f, { authentication: undefined, openingChallengeId: '', voucherSigner: undefined });

        await expect(
            verify(method, makeCred(f, { action: 'close', authentication, channelId: f.channel.address })),
        ).rejects.toThrow(/session channel predates proof binding/);
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeUndefined();
        expect(sent).toHaveLength(0);
    });

    test('use against a record with no proof binding names the wiped/legacy state', async () => {
        const { authentication, f, method } = await operatorFixture();
        await seedChannel(f, { authentication: undefined, openingChallengeId: '', voucherSigner: undefined });

        const credential = makeCred(f, { action: 'use', authentication, channelId: f.channel.address });
        const envelope = {
            capturedRequest: {
                headers: new Headers({ 'Idempotency-Key': 'request-1' }),
                method: 'POST',
                url: new URL('https://api.test/inference'),
            },
            challenge: credential.challenge,
            credential,
            request: credential.challenge.request,
        };
        await expect(
            method.verify({ credential, envelope, request: credential.challenge.request } as never),
        ).rejects.toThrow(/session channel predates proof binding/);
    });

    test('operator-mode close rejects a bound proof whose signature does not verify for this channel', async () => {
        const f = await makeFixture();
        const operator = await generateKeyPairSigner();
        const otherChannel = await generateKeyPairSigner();
        const { rpc, sent } = mockRpc();
        const method = makeMethod(f, rpc, {
            operatorVoucherSigner: operator,
            voucherSigner: 'operator',
        });
        // The stored proof was signed over a DIFFERENT channel id, so a close
        // replaying it matches the bound proof byte-for-byte yet fails
        // cryptographic verification against this channel.
        const mismatched = await signSessionAuthentication({
            challengeId: 'open-challenge',
            channelId: otherChannel.address,
            signer: f.payer,
        });
        await seedChannel(f, {
            authentication: mismatched,
            authorizedSigner: operator.address,
            voucherSigner: 'operator',
        });

        await expect(
            verify(method, makeCred(f, { action: 'close', authentication: mismatched, channelId: f.channel.address })),
        ).rejects.toThrow(/close authentication does not match the proof bound at open/);
        const state = await f.store.getChannel(f.channel.address);
        expect(state?.closeRequestedAt).toBeUndefined();
        expect(sent).toHaveLength(0);
    });
});
