/**
 * Regression: a payment that may still land is answered with a 409 and no
 * challenge, and the repeated credential is served once it landed. A 402 with a
 * fresh challenge made the client pay a second time.
 *
 * Uses the real challenge, client, signed transaction, verifier, and adapter.
 * Only Solana RPC is stubbed.
 */
import {
    generateKeyPairSigner,
    getBase58Decoder,
    getBase64Codec,
    getCompiledTransactionMessageDecoder,
    getTransactionDecoder,
} from '@solana/kit';
import { Mppx, solana } from '@solana/mpp/client';
import { Credential, Store } from 'mppx';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { configure } from '../config.js';
import { createPayKit } from '../paykit.js';
import { usd } from '../price.js';
import { Signer } from '../signer.js';

const RPC_URL = 'http://rpc.test';
const BLOCKHASH = 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N';
const TRANSFER_CHECKED = 12;

afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
});

/** The parsed `transferChecked` a node reports for the wire transaction it was sent. */
function parsedTransfers(wire: string): unknown[] {
    const transaction = getTransactionDecoder().decode(getBase64Codec().encode(wire));
    const message = getCompiledTransactionMessageDecoder().decode(transaction.messageBytes);
    if (!('instructions' in message)) throw new Error('unexpected transaction version');
    const keys = message.staticAccounts;
    return message.instructions
        .filter(ix => ix.data?.[0] === TRANSFER_CHECKED)
        .map(ix => {
            const [source, mint, destination, authority] = (ix.accountIndices ?? []).map(index => keys[index]);
            const amount = Buffer.from(ix.data!).readBigUInt64LE(1).toString();
            return {
                parsed: {
                    info: { authority, destination, mint, source, tokenAmount: { amount } },
                    type: 'transferChecked',
                },
                programId: keys[ix.programAddressIndex],
            };
        });
}

/** A node that takes every transaction and loses the answer to each send. */
function stubNode() {
    const node = { landed: false, sent: [] as string[] };
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
        expect(String(input)).toBe(RPC_URL);
        const { id, method, params } = JSON.parse(String(init?.body)) as {
            id: number;
            method: string;
            params: string[];
        };
        let result: unknown;
        switch (method) {
            case 'getLatestBlockhash':
                result = { context: { slot: 1 }, value: { blockhash: BLOCKHASH, lastValidBlockHeight: 100 } };
                break;
            case 'simulateTransaction':
                result = { value: { err: null, logs: [] } };
                break;
            case 'sendTransaction':
                node.sent.push(params[0]);
                throw new Error('send response lost');
            case 'getSignatureStatuses':
                result = { value: [node.landed ? { confirmationStatus: 'confirmed', err: null } : null] };
                break;
            case 'getTransaction':
                result = {
                    meta: { err: null },
                    transaction: { message: { instructions: parsedTransfers(node.sent.at(-1)!) } },
                    version: 0,
                };
                break;
            default:
                throw new Error(`Unexpected RPC method: ${method}`);
        }
        return Response.json({ id, jsonrpc: '2.0', result });
    });
    return node;
}

async function setup() {
    const node = stubNode();
    const store = Store.memory();
    const feePayer = { ...(await generateKeyPairSigner()) };
    const config = await configure({
        accept: ['x402', 'mpp'],
        mpp: { challengeBindingSecret: 'settling-credential-test-secret-32-bytes', html: true },
        network: 'devnet',
        operator: { signer: Signer.from(feePayer) },
        replayStore: store,
        rpcUrl: RPC_URL,
    });
    const pay = await createPayKit({
        config,
        pricing: { other: { amount: usd('0.20') }, report: { amount: usd('0.10') } },
    });
    const served = vi.fn(() => new Response('report'));
    const visit = (gate: 'other' | 'report') => {
        const handler = pay.fetch(gate, served);
        return (headers: Record<string, string> = {}) =>
            handler(new Request('http://merchant.test/report', { headers }));
    };
    const client = Mppx.create({
        methods: [solana.charge({ rpcUrl: RPC_URL, signer: await generateKeyPairSigner() })],
        polyfill: false,
    });
    const request = visit('report');
    const authorization = await client.createCredential(await request());
    return { authorization, feePayer, node, other: visit('other'), request, served, store };
}

/** Moves the clock past the lifetime of every challenge issued so far. */
function expireChallenges() {
    vi.useFakeTimers({ now: Date.now() + 10 * 60_000, toFake: ['Date'] });
}

describe.each(['application/json', 'text/html'])('an MPP payment that may still land, for %s', accept => {
    it.each([false, true])('is served once to the same credential (expired meanwhile: %s)', async expired => {
        const { authorization, node, request, served } = await setup();

        for (let attempt = 0; attempt < 2; attempt++) {
            const settling = await request({ accept, authorization });
            expect(settling.status).toBe(409);
            expect(settling.headers.get('www-authenticate')).toBeNull();
            expect(settling.headers.get('payment-required')).toBeNull();
            expect(settling.headers.get('cache-control')).toBe('no-store');
            expect(settling.headers.get('retry-after')).toBe('1');
            expect(await settling.json()).toMatchObject({ accepts: [], code: 'settlement_in_progress' });
            if (expired) expireChallenges();
        }
        expect(served).not.toHaveBeenCalled();

        node.landed = true;
        const paid = await request({ accept, authorization });
        expect(paid.status).toBe(200);
        expect(paid.headers.get('payment-receipt')).not.toBeNull();

        expect((await request({ accept, authorization })).status).toBe(402);
        expect(served).toHaveBeenCalledTimes(1);
        expect(node.sent).toHaveLength(1);
    });

    it('is not started by an expired credential', async () => {
        const { authorization, node, request, served } = await setup();
        expireChallenges();

        const refused = await request({ accept, authorization });

        expect(refused.status).toBe(402);
        expect(refused.headers.get('www-authenticate')).toContain('Payment');
        expect(node.sent).toEqual([]);
        expect(served).not.toHaveBeenCalled();
    });

    it('is not granted to an altered credential or at another price once expired', async () => {
        const { authorization, node, other, request, served } = await setup();
        expect((await request({ accept, authorization })).status).toBe(409);
        node.landed = true;
        expireChallenges();
        const altered = Credential.deserialize(authorization);
        altered.challenge.expires = new Date(Date.now() - 1).toISOString();

        expect((await request({ accept, authorization: Credential.serialize(altered) })).status).toBe(402);
        expect((await other({ accept, authorization })).status).toBe(402);
        expect(served).not.toHaveBeenCalled();

        expect((await request({ accept, authorization })).status).toBe(200);
    });

    it('stays in progress while the fee payer cannot sign', async () => {
        const { authorization, feePayer, node, request, served } = await setup();
        expect((await request({ accept, authorization })).status).toBe(409);
        node.landed = true;
        vi.spyOn(feePayer, 'signTransactions').mockRejectedValueOnce(new Error('KMS unavailable'));

        expect((await request({ accept, authorization })).status).toBe(409);
        expect(served).not.toHaveBeenCalled();
        expect((await request({ accept, authorization })).status).toBe(200);
    });

    it('stays in progress while the store cannot be read', async () => {
        const { authorization, node, request, served, store } = await setup();
        expect((await request({ accept, authorization })).status).toBe(409);
        node.landed = true;
        const read = vi.spyOn(store, 'get').mockRejectedValueOnce(new Error('store unavailable'));

        expect((await request({ accept, authorization })).status).toBe(409);
        expect(read).toHaveBeenCalledTimes(1);
        expect(served).not.toHaveBeenCalled();
        expect((await request({ accept, authorization })).status).toBe(200);
    });
});
