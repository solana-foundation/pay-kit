/**
 * Regression: rendering a 402 never verifies or settles the credential on the
 * request.
 *
 * A refused payment is answered with a fresh challenge, and mppx builds that
 * challenge with the same handler that verifies a credential. When the refusal
 * was transient, a second pass over the credential settled it: the payer was
 * charged and still got the 402.
 *
 * Uses the real challenge, client, signed transaction, verifier, and adapters.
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
import { Challenge, Credential } from 'mppx';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { configure } from '../config.js';
import { createPayKit } from '../paykit.js';
import { usd } from '../price.js';
import { Signer } from '../signer.js';

const RPC_URL = 'http://rpc.test';
const RESOURCE = 'http://merchant.test/report';
const BLOCKHASH = 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N';
const TRANSFER_CHECKED = 12;

afterEach(() => vi.unstubAllGlobals());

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

/** Stubs a node whose first `failures` simulations miss the blockhash, as a replica one slot behind does. */
function stubRpc(failures: number) {
    const sent: string[] = [];
    let simulations = 0;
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
                simulations += 1;
                result = { value: { err: simulations <= failures ? 'BlockhashNotFound' : null, logs: [] } };
                break;
            case 'sendTransaction': {
                sent.push(params[0]);
                const [signature] = Object.values(
                    getTransactionDecoder().decode(getBase64Codec().encode(params[0])).signatures,
                );
                result = getBase58Decoder().decode(signature!);
                break;
            }
            case 'getSignatureStatuses':
                result = { value: [{ confirmationStatus: 'confirmed', err: null }] };
                break;
            case 'getTransaction':
                result = {
                    meta: { err: null },
                    transaction: { message: { instructions: parsedTransfers(sent.at(-1)!) } },
                    version: 0,
                };
                break;
            default:
                throw new Error(`Unexpected RPC method: ${method}`);
        }
        return Response.json({ id, jsonrpc: '2.0', result });
    });
    return { sent, simulations: () => simulations };
}

async function setup({ failures = 0, html = false }: { failures?: number; html?: boolean }) {
    const rpc = stubRpc(failures);
    const config = await configure({
        accept: ['x402', 'mpp'],
        mpp: { challengeBindingSecret: 'refused-credential-test-secret-32-bytes', html },
        network: 'devnet',
        operator: { signer: await Signer.generate() },
        rpcUrl: RPC_URL,
    });
    const pay = await createPayKit({ config, pricing: { report: { amount: usd('0.10') } } });
    const served = vi.fn(() => new Response('report'));
    const handler = pay.fetch('report', served);
    const request = (headers: Record<string, string> = {}) =>
        handler(new Request(RESOURCE, { body: 'q', headers, method: 'POST' }));

    const client = Mppx.create({
        methods: [solana.charge({ rpcUrl: RPC_URL, signer: await generateKeyPairSigner() })],
        polyfill: false,
    });
    const authorization = await client.createCredential(await request());
    return { authorization, request, rpc, served };
}

describe('a 402 for a request that carries an MPP credential', () => {
    it('control: a payment the node accepts settles once and is served', async () => {
        const { authorization, request, rpc, served } = await setup({});

        const response = await request({ authorization });

        expect(response.status).toBe(200);
        expect(rpc.sent).toHaveLength(1);
        expect(served).toHaveBeenCalledTimes(1);
    });

    it.each([
        { accept: 'application/json', prefix: '' },
        { accept: 'text/html', prefix: '' },
        // The adapter only claims a header that starts with `Payment`.
        { accept: 'application/json', prefix: 'Bearer app-session, ' },
    ])('does not settle a refused payment while answering %j', async ({ accept, prefix }) => {
        const { authorization, request, rpc, served } = await setup({ failures: prefix ? 0 : 1, html: true });

        const refused = await request({ accept, authorization: prefix + authorization });

        expect(rpc.sent).toEqual([]);
        expect(rpc.simulations()).toBe(prefix ? 0 : 1);
        expect(served).not.toHaveBeenCalled();
        expect(refused.status).toBe(402);
        expect(Challenge.fromResponse(refused).intent).toBe('charge');

        // Nothing was spent, so the same payment is still good once the node catches up.
        const retried = await request({ accept, authorization });
        expect(retried.status).toBe(200);
        expect(rpc.sent).toHaveLength(1);
        expect(served).toHaveBeenCalledTimes(1);
    });

    it.each([
        { detail: /verification failed/i, name: 'a failed payment', sameServer: true },
        { detail: /not issued by this server/, name: 'a foreign challenge', sameServer: false },
    ])('tells a browser why $name was refused instead of asking for another one', async ({ detail, sameServer }) => {
        const { authorization, request } = await setup({ failures: 1, html: true });
        const page = await request({ accept: 'text/html' });
        expect(page.headers.get('content-type')).toContain('text/html');
        const credential = Credential.deserialize(authorization);
        if (!sameServer) credential.challenge.id = 'foreign';

        const refused = await request({ accept: 'text/html', authorization: Credential.serialize(credential) });

        expect(refused.status).toBe(402);
        expect(refused.headers.get('content-type')).toContain('json');
        expect(((await refused.json()) as { detail?: string }).detail).toMatch(detail);
    });

    it('does not settle it while refusing the x402 credential next to it', async () => {
        const { authorization, request, rpc, served } = await setup({});

        const refused = await request({ authorization, 'x-payment': 'not-a-payment' });

        expect(rpc.sent).toEqual([]);
        expect(rpc.simulations()).toBe(0);
        expect(served).not.toHaveBeenCalled();
        expect(refused.status).toBe(402);
        expect(((await refused.json()) as { code: string }).code).toBe('invalid_x402_payment_header');
    });
});
