/**
 * A replayed session request is answered with its receipt alone and never
 * reaches the route handler. draft-solana-session-00 §Concurrency and
 * Idempotency: "Replaying an already processed request MAY return the cached
 * receipt and MUST NOT change channel state or deliver additional service."
 *
 * Each case drives the session method through mppx the way its middlewares
 * do: a management response from `withReceipt()` is sent as-is, otherwise
 * the route handler runs and its response is sealed with the receipt.
 */
import { address, generateKeyPairSigner, getBase64Codec, type KeyPairSigner } from '@solana/kit';
import { Challenge, Credential } from 'mppx';
import { Mppx } from 'mppx/server';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import { stubClusterRpc } from './cluster-rpc-stub.js';

import { buildOpenPaymentChannelTransaction } from '../client/PaymentChannels.js';
import { type SessionRequest, signSessionAuthentication } from '../client/Session.js';
import { getChannelEncoder } from '../generated/payment-channels/accounts/channel.js';
import { ChannelStatus } from '../generated/payment-channels/types/channelStatus.js';
import { session } from '../server/Session.js';
import { buildTopUpInstruction, PAYMENT_CHANNELS_PROGRAM_ID } from '../server/session/on-chain.js';
import { type ChannelState, createMemorySessionStore, type SessionStore } from '../server/session/store.js';
import { buildAndSignWireTransaction } from '../server/session/wire-tx.js';

const SECRET_KEY = 'session-replay-test-secret-at-least-32-bytes';
const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
// resolveStablecoinMint('USDC', 'devnet')
const USDC_DEVNET_MINT = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';
const BLOCKHASH = 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N';
const SLOT = 314n;
const PRICE = 100n;
const REPLAYS = 10;

beforeEach(() => {
    stubClusterRpc();
});
afterEach(() => {
    vi.unstubAllGlobals();
});

/** RPC answering the challenge, open and top-up paths; `channelData` is the confirmed channel account. */
function mockRpc(channelData: { value: string | undefined }) {
    const sent: string[] = [];
    const rpc = {
        getAccountInfo: () => ({
            send: () =>
                Promise.resolve({
                    context: { slot: SLOT },
                    value:
                        channelData.value === undefined
                            ? null
                            : {
                                  data: [channelData.value, 'base64'],
                                  executable: false,
                                  lamports: 1_000_000n,
                                  owner: PAYMENT_CHANNELS_PROGRAM_ID.toString(),
                                  rentEpoch: 0n,
                                  space: BigInt(getBase64Codec().encode(channelData.value).byteLength),
                              },
                }),
        }),
        getLatestBlockhash: () => ({
            send: () =>
                Promise.resolve({
                    context: { slot: SLOT },
                    value: { blockhash: BLOCKHASH, lastValidBlockHeight: 400n },
                }),
        }),
        getSignatureStatuses: (signatures: readonly string[]) => ({
            send: () =>
                Promise.resolve({
                    value: signatures.map(() => ({ confirmationStatus: 'finalized', err: null, slot: SLOT })),
                }),
        }),
        getSlot: () => ({ send: () => Promise.resolve(SLOT) }),
        sendTransaction: (wire: string) => ({
            send: () => {
                sent.push(wire);
                return Promise.resolve(`MockSig${sent.length}`);
            },
        }),
    };
    return { rpc, sent };
}

interface Fixture {
    readonly channelData: { value: string | undefined };
    readonly merchant: KeyPairSigner;
    readonly payer: KeyPairSigner;
    readonly sent: string[];
    readonly serve: (authorization: string, idempotencyKey?: string) => Promise<Response>;
    readonly served: () => number;
    readonly store: SessionStore;
    readonly challenge: () => Promise<Challenge.Challenge>;
}

async function makeFixture(overrides: Record<string, unknown> = {}): Promise<Fixture> {
    const merchant = await generateKeyPairSigner();
    const payer = await generateKeyPairSigner();
    const store = createMemorySessionStore();
    const channelData: { value: string | undefined } = { value: undefined };
    const { rpc, sent } = mockRpc(channelData);
    const mppx = Mppx.create({
        methods: [
            session({
                amount: PRICE,
                currency: 'USDC',
                gracePeriodSeconds: 900,
                network: 'devnet',
                recipient: merchant.address,
                rpc: rpc as never,
                signer: merchant,
                store,
                ...overrides,
            } as never),
        ],
        realm: 'api.example.com',
        secretKey: SECRET_KEY,
    });
    const handle = mppx.session({
        amount: PRICE.toString(),
        currency: USDC_DEVNET_MINT,
        methodDetails: { channelProgram: PAYMENT_CHANNELS_PROGRAM_ID.toString(), network: 'devnet' },
        recipient: merchant.address,
    });
    let served = 0;
    // What mppx's middlewares do with a verified request.
    const serveRequest = async (request: Request): Promise<Response> => {
        const result = await handle(request);
        if (result.status === 402) return result.challenge;
        let management: Response | null;
        try {
            management = (result.withReceipt as () => Response)();
        } catch (error) {
            if (!Mppx.isMissingReceiptResponseError(error)) throw error;
            management = null;
        }
        if (management) return management;
        served += 1;
        return result.withReceipt(Response.json({ content: 'paid' }));
    };
    return {
        challenge: async () => {
            const response = await serveRequest(new Request('https://api.example.com/paid'));
            expect(response.status).toBe(402);
            return Challenge.fromResponse(response);
        },
        channelData,
        merchant,
        payer,
        sent,
        serve: (authorization, idempotencyKey) =>
            serveRequest(
                new Request('https://api.example.com/paid', {
                    headers: {
                        Authorization: authorization,
                        ...(idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}),
                    },
                }),
            ),
        served: () => served,
        store,
    };
}

function credential(challenge: Challenge.Challenge, payload: Record<string, unknown>): string {
    return Credential.serialize(Credential.from({ challenge, payload: payload as never }));
}

/** The receipt a replay answers with, in both the header and the body. */
async function expectReceiptOnly(response: Response): Promise<void> {
    expect(response.status).toBe(200);
    const header = response.headers.get('Payment-Receipt');
    expect(header).toBeTruthy();
    const body = (await response.json()) as Record<string, unknown>;
    expect(body).not.toHaveProperty('content');
    expect(body.intent).toBe('session');
    expect(body.status).toBe('success');
}

function channelState(f: Fixture, channelId: string, overrides: Partial<ChannelState>): ChannelState {
    return {
        authorizedSigner: f.payer.address,
        channelId,
        closeRequestedAt: undefined,
        committedDeliveries: [],
        cumulative: 0n,
        deposit: 1_000n,
        highestVoucherExpiresAt: undefined,
        highestVoucherSignature: undefined,
        idleTimeoutSeconds: 300,
        lastActivityAt: Date.now(),
        nextDeliverySequence: 0n,
        openSlot: SLOT,
        openingChallengeId: 'opening-challenge',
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

/** Base64 channel account as `fetchChannel` decodes it. */
function channelAccountData(
    fields: {
        authorizedSigner: string;
        deposit: bigint;
        gracePeriod: number;
        openSlot: bigint;
        payee: string;
        payer: string;
        salt: bigint;
    },
    distributionHash: Uint8Array,
): string {
    const data = getChannelEncoder().encode({
        authorizedSigner: address(fields.authorizedSigner),
        bump: 255,
        closureStartedAt: 0n,
        deposit: fields.deposit,
        discriminator: 1,
        distributionHash: Array.from(distributionHash),
        gracePeriod: fields.gracePeriod,
        mint: address(USDC_DEVNET_MINT),
        openSlot: fields.openSlot,
        payee: address(fields.payee),
        payer: address(fields.payer),
        payerWithdrawnAt: 0n,
        rentPayer: address(fields.payer),
        salt: fields.salt,
        settlement: { payoutWatermark: 0n, settled: 0n },
        status: Number(ChannelStatus.Open),
        version: 1,
    });
    return getBase64Codec().decode(data as Uint8Array);
}

async function operatorFixture() {
    const operator = await generateKeyPairSigner();
    const channel = await generateKeyPairSigner();
    const f = await makeFixture({ operatorVoucherSigner: operator, voucherSigner: 'operator' });
    const authentication = await signSessionAuthentication({
        challengeId: 'opening-challenge',
        channelId: channel.address,
        signer: f.payer,
    });
    await f.store.updateChannel(channel.address, () =>
        channelState(f, channel.address, {
            authentication,
            authorizedSigner: operator.address,
            voucherSigner: 'operator',
        }),
    );
    const use = credential(await f.challenge(), { action: 'use', authentication, channelId: channel.address });
    return { channelId: channel.address, f, use };
}

describe('a replayed session request is answered with its receipt and not served', () => {
    test('ten uses under one Idempotency-Key are served and charged once', async () => {
        const { channelId, f, use } = await operatorFixture();

        const first = await f.serve(use, 'request-1');
        expect(first.status).toBe(200);
        expect(await first.json()).toEqual({ content: 'paid' });
        for (let replay = 1; replay < REPLAYS; replay += 1) {
            await expectReceiptOnly(await f.serve(use, 'request-1'));
        }

        expect(f.served()).toBe(1);
        const state = await f.store.getChannel(channelId);
        expect(state?.cumulative).toBe(PRICE);
        expect(state?.spentAmount).toBe(PRICE);
    });

    test('uses under distinct Idempotency-Keys are each served and charged', async () => {
        const { channelId, f, use } = await operatorFixture();
        const keys = ['request-1', 'request-2', 'request-3'];

        for (const key of keys) {
            const response = await f.serve(use, key);
            expect(await response.json()).toEqual({ content: 'paid' });
        }

        expect(f.served()).toBe(keys.length);
        expect((await f.store.getChannel(channelId))?.cumulative).toBe(PRICE * BigInt(keys.length));
    });

    test('a repeated landed topUp is served once and credited once', async () => {
        const f = await makeFixture();
        const channel = await generateKeyPairSigner();
        await f.store.updateChannel(channel.address, () => channelState(f, channel.address, {}));
        f.channelData.value = channelAccountData(
            {
                authorizedSigner: f.payer.address,
                deposit: 5_000n,
                gracePeriod: 900,
                openSlot: SLOT,
                payee: f.merchant.address,
                payer: f.payer.address,
                salt: 7n,
            },
            new Uint8Array(32),
        );
        const instruction = await buildTopUpInstruction({
            amount: 4_000n,
            channelId: channel.address,
            mint: USDC_DEVNET_MINT,
            payer: f.payer,
            tokenProgram: TOKEN_PROGRAM,
        });
        const wire = await buildAndSignWireTransaction(
            {
                getLatestBlockhash: () => ({
                    send: async () => ({ value: { blockhash: BLOCKHASH, lastValidBlockHeight: 400n } }),
                }),
            } as never,
            f.payer,
            [instruction],
        );
        const topUp = credential(await f.challenge(), {
            action: 'topUp',
            additionalAmount: '4000',
            channelId: channel.address,
            transaction: wire,
        });

        const first = await f.serve(topUp);
        expect(await first.json()).toEqual({ content: 'paid' });
        for (let replay = 1; replay < REPLAYS; replay += 1) {
            await expectReceiptOnly(await f.serve(topUp));
        }

        expect(f.served()).toBe(1);
        expect(f.sent).toHaveLength(1);
        expect((await f.store.getChannel(channel.address))?.deposit).toBe(5_000n);
    });

    test('a replayed open is served once and leaves the channel as opened', async () => {
        const f = await makeFixture({ suggestedDeposit: 5_000n });
        const sessionSigner = await generateKeyPairSigner();
        const challenge = await f.challenge();
        const open = await buildOpenPaymentChannelTransaction({
            authorizedSigner: sessionSigner.address,
            request: challenge.request as unknown as SessionRequest,
            salt: 7n,
            signer: f.payer,
        });
        // An open with no distribution splits commits SHA-256(u32 LE 0).
        const emptyDistribution = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(4)));
        f.channelData.value = channelAccountData(
            {
                authorizedSigner: sessionSigner.address,
                deposit: BigInt(open.deposit),
                gracePeriod: open.gracePeriod,
                openSlot: BigInt(open.openSlot),
                payee: open.payee,
                payer: open.payer,
                salt: BigInt(open.salt),
            },
            emptyDistribution,
        );
        const openCredential = credential(challenge, {
            action: 'open',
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
        });

        const first = await f.serve(openCredential);
        expect(await first.json()).toEqual({ content: 'paid' });
        for (let replay = 1; replay < REPLAYS; replay += 1) {
            await expectReceiptOnly(await f.serve(openCredential));
        }

        expect(f.served()).toBe(1);
        expect(f.sent).toHaveLength(1);
        expect((await f.store.getChannel(open.channelId))?.deposit).toBe(BigInt(open.deposit));

        // Sealed with its payout outstanding: no replay may touch it any more.
        await f.store.updateChannel(open.channelId, current => ({ ...current!, closeRequestedAt: 1n, sealedAt: 1n }));
        expect((await f.serve(openCredential)).status).toBe(402);
    });
});
