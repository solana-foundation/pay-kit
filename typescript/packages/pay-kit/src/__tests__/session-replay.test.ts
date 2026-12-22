/**
 * A session gate answers a replayed request with the session method's own
 * response (the receipt alone) and never runs the route handler for it.
 * draft-solana-session-00 §Concurrency and Idempotency: a replay "MUST NOT
 * change channel state or deliver additional service".
 *
 * The engine is faked with mppx's verified-result contract: `withReceipt()`
 * without an argument returns the method's management response for a
 * replayed request and throws `MissingReceiptResponseError` otherwise.
 */
import { Mppx } from '@solana/mpp/server';
import { describe, expect, it, vi } from 'vitest';

import type { SessionResult } from '../adapters/mpp-session.js';

const RECEIPT = { intent: 'session', method: 'solana', reference: 'chan-1', status: 'success' };
const REPLAYS = 10;

/** A verified result: replayed requests carry a management response, like mppx's. */
function verified(replayed: boolean): SessionResult {
    return {
        status: 200,
        withReceipt(response?: Response): Response {
            const sealed = replayed ? Response.json(RECEIPT) : response;
            if (!sealed) throw new Mppx.MissingReceiptResponseError();
            sealed.headers.set('payment-receipt', 'receipt');
            return sealed;
        },
    };
}

vi.mock('../adapters/mpp-session.js', async () => {
    const actual = await vi.importActual<typeof import('../adapters/mpp-session.js')>('../adapters/mpp-session.js');
    // A request is a replay when its credential was already verified once.
    const seen = new Set<string>();
    return {
        ...actual,
        createSessionEngine: () => ({
            commit: () => Promise.reject(new Error('unused')),
            deliveries: () => Promise.reject(new Error('unused')),
            handler: (request: Request): Promise<SessionResult> => {
                const credential = request.headers.get('authorization') ?? '';
                const replayed = seen.has(credential);
                seen.add(credential);
                return Promise.resolve(verified(replayed));
            },
            receipt: () => Promise.resolve(undefined),
        }),
    };
});

const { createPayKit } = await import('../paykit.js');
const { session } = await import('../pricing.js');
const { usd } = await import('../price.js');

async function gatedFetch() {
    const pay = await createPayKit({
        accept: ['mpp'],
        mpp: { challengeBindingSecret: 'session-replay-test-secret' },
        network: 'solana_localnet',
        pricing: { stream: session(usd('1.00'), { unitPrice: usd('0.0001') }) },
    });
    let served = 0;
    const handler = pay.fetch('stream', () => {
        served += 1;
        return Response.json({ content: 'paid' });
    });
    const request = (credential: string) =>
        handler(new Request('http://api.test/stream', { headers: { authorization: credential } }));
    return { request, served: () => served };
}

describe('session gate replay', () => {
    it('answers a replayed request with the receipt and runs the handler once', async () => {
        const gate = await gatedFetch();

        expect(await (await gate.request('Payment open')).json()).toEqual({ content: 'paid' });
        for (let replay = 1; replay < REPLAYS; replay += 1) {
            const response = await gate.request('Payment open');
            expect(response.status).toBe(200);
            expect(response.headers.get('payment-receipt')).toBe('receipt');
            expect(await response.json()).toEqual(RECEIPT);
        }

        expect(gate.served()).toBe(1);
    });

    it('serves every distinct request', async () => {
        const gate = await gatedFetch();
        const credentials = ['Payment one', 'Payment two', 'Payment three'];

        for (const credential of credentials) {
            expect(await (await gate.request(credential)).json()).toEqual({ content: 'paid' });
        }

        expect(gate.served()).toBe(credentials.length);
    });
});
