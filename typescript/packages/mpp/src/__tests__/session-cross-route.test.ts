/**
 * Cross-route binding for the session method: routes sharing one session
 * share its secret, realm, recipient and currency, so a challenge issued by
 * a cheap route must not pay for a dear one. mppx compares the route's
 * expected request with the credential's on amount/currency/recipient; this
 * holds only while `session().request()` returns the route's amount.
 */
import { generateKeyPairSigner } from '@solana/kit';
import { Challenge, Credential } from 'mppx';
import { Mppx } from 'mppx/server';
import { expect, test } from 'vitest';

import { session } from '../server/Session.js';
import { createMemorySessionStore } from '../server/session/store.js';

const RECIPIENT = '9xAXssX9j7vuK99c7cFwqbixzL3bFrzPy9PUhCtDPAYJ';
const SECRET_KEY = 'session-cross-route-test-secret-at-least-32-bytes';
const CHANNEL = '11111111111111111111111111111111';

const rpc = {
    getLatestBlockhash: () => ({
        send: async () => ({
            context: { slot: 314n },
            value: { blockhash: 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N', lastValidBlockHeight: 400n },
        }),
    }),
};

async function makeHandler() {
    const signer = await generateKeyPairSigner();
    return Mppx.create({
        methods: [
            session({
                amount: 100n,
                currency: 'USDC',
                network: 'devnet',
                recipient: RECIPIENT,
                rpc: rpc as never,
                signer,
                store: createMemorySessionStore(),
            } as never),
        ],
        realm: 'api.example.com',
        secretKey: SECRET_KEY,
    });
}

async function present(handler: Awaited<ReturnType<typeof makeHandler>>, amount: string, credential: string) {
    return await handler.session({ amount } as never)(
        new Request('https://example.com/paid', { headers: { Authorization: credential } }),
    );
}

async function challengeFor(handler: Awaited<ReturnType<typeof makeHandler>>, amount: string) {
    const result = await handler.session({ amount } as never)(new Request('https://example.com/paid'));
    if (result.status !== 402) throw new Error(`expected a 402 challenge, got ${result.status}`);
    return Challenge.fromResponse(result.challenge);
}

function voucherCredential(challenge: Challenge.Challenge) {
    return Credential.serialize(
        Credential.from({
            challenge,
            payload: {
                action: 'voucher',
                channelId: CHANNEL,
                voucher: {
                    signature: '1'.repeat(64),
                    voucher: { channelId: CHANNEL, cumulativeAmount: '100', expiresAt: 0 },
                },
            },
        }),
    );
}

async function detail(result: Awaited<ReturnType<typeof present>>): Promise<string> {
    expect(result.status).toBe(402);
    if (result.status !== 402) return '';
    return ((await result.challenge.json()) as { detail: string }).detail;
}

test('a session credential answering the 100 route is refused on the 900 route', async () => {
    const handler = await makeHandler();
    const cheap = await challengeFor(handler, '100');
    expect(await detail(await present(handler, '900', voucherCredential(cheap)))).toMatch(/amount/i);
});

test('a session credential answering its own route passes the route binding', async () => {
    const handler = await makeHandler();
    const dear = await challengeFor(handler, '900');
    // Positive control: the credential gets past the binding check and is
    // refused later, for the unknown channel, not for its amount.
    expect(await detail(await present(handler, '900', voucherCredential(dear)))).not.toMatch(/amount/i);
});
