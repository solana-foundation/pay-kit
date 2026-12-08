import { Challenge, Credential } from 'mppx';
import { describe, expect, it, onTestFinished, vi } from 'vitest';

import { createMppAdapter } from '../adapters/mpp.js';
import { configure } from '../config.js';
import { InvalidProofError } from '../errors.js';
import { Gate } from '../gate.js';
import { usd } from '../price.js';
import { Signer } from '../signer.js';

const SELLER = 'AyNAa2VPe2t5pgg8M61iE6kqMudkV98zsT4rkAZuU6tj';
const PLATFORM = 'CXG3Pq3DwZb1HVckhPQbVxiwoNGM3jNGYvC2BSdkj1pK';

async function setup() {
    const config = await configure({
        mpp: { challengeBindingSecret: 'adapter-test-secret-at-least-32-bytes', realm: 'Adapter test' },
        operator: { recipient: SELLER, signer: await Signer.generate() },
    });
    return { adapter: createMppAdapter(config), config };
}

function gate(params: Parameters<typeof Gate.create>[0]['feeWithin'] = undefined) {
    return Gate.create(
        { amount: usd('10.00'), feeWithin: params, name: 'marketplace', payTo: SELLER },
        { accept: ['mpp'], payTo: SELLER },
    );
}

describe('createMppAdapter', () => {
    it('detects MPP payment credentials', async () => {
        const { adapter } = await setup();
        expect(adapter.detect(new Request('http://t/', { headers: { authorization: 'Payment abc' } }))).toBe(true);
        expect(adapter.detect(new Request('http://t/', { headers: { authorization: 'Bearer abc' } }))).toBe(false);
        expect(adapter.detect(new Request('http://t/'))).toBe(false);
    });

    it('builds a spec-shaped accepts entry', async () => {
        const { adapter } = await setup();
        const entry = await adapter.acceptsEntry(gate(), new Request('http://t/marketplace'));
        expect(entry).toMatchObject({
            amount: '10000000',
            currency: 'USDC',
            network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
            payTo: SELLER,
            protocol: 'mpp',
            realm: 'Adapter test',
            scheme: 'charge',
        });
        expect(entry.splits).toBeUndefined();
    });

    it('lowers within fees to splits carved from the customer total', async () => {
        const { adapter } = await setup();
        const entry = await adapter.acceptsEntry(gate({ [PLATFORM]: usd('0.30') }), new Request('http://t/m'));
        // The wire amount is the customer total; the verifier derives the
        // primary transfer as amount − Σsplits (here 9_700_000 to the seller).
        expect(entry.amount).toBe('10000000');
        expect(entry.splits).toEqual([{ amount: '300000', recipient: PLATFORM }]);
    });

    it('adds on-top fees to the customer total', async () => {
        const { adapter } = await setup();
        const onTop = Gate.create(
            { amount: usd('10.00'), feeOnTop: { [PLATFORM]: usd('0.50') }, name: 'ticket', payTo: SELLER },
            { accept: ['mpp'], payTo: SELLER },
        );
        const entry = await adapter.acceptsEntry(onTop, new Request('http://t/m'));
        expect(entry.amount).toBe('10500000');
        expect(entry.splits).toEqual([{ amount: '500000', recipient: PLATFORM }]);
    });

    it.each([undefined, true])('looks up client-broadcast payments only with opt-in (%s)', async acceptPushMode => {
        const config = await configure({
            mpp: { acceptPushMode, challengeBindingSecret: 'adapter-test-secret-at-least-32-bytes' },
            operator: { feePayer: false, recipient: SELLER, signer: await Signer.generate() },
        });
        const adapter = createMppAdapter(config);
        const rpc = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ result: null }));
        onTestFinished(() => rpc.mockRestore());
        const url = 'http://t/marketplace';
        const headers = await adapter.challengeHeaders(gate(), new Request(url));
        const challenge = Challenge.fromResponse(new Response(null, { headers, status: 402 }));
        const credential = Credential.from({ challenge, payload: { type: 'signature', signature: 'unconfirmed' } });
        const request = new Request(url, { headers: { authorization: Credential.serialize(credential) } });

        await expect(adapter.verifyAndSettle(gate(), request)).rejects.toThrow(InvalidProofError);
        const lookups = rpc.mock.calls.filter(([, init]) => String(init?.body).includes('"getTransaction"'));
        expect(lookups).toHaveLength(acceptPushMode ? 1 : 0);
    });

    it('refuses the push opt-in while the operator sponsors fees', async () => {
        await expect(
            configure({
                mpp: { acceptPushMode: true, challengeBindingSecret: 'adapter-test-secret-at-least-32-bytes' },
                operator: { recipient: SELLER, signer: await Signer.generate() },
            }),
        ).rejects.toThrow(/operator\.feePayer/);
    });

    it('issues an MPP challenge for credential-less requests', async () => {
        const { adapter } = await setup();
        const headers = await adapter.challengeHeaders(gate(), new Request('http://t/marketplace'));
        expect(headers['www-authenticate']).toMatch(/^Payment /);
        expect(headers['www-authenticate']).toContain('intent="charge"');
        expect(headers['www-authenticate']).toContain('method="solana"');
        expect(headers['www-authenticate']).toContain('realm="Adapter test"');
    });
});
