import { generateKeyPairSigner, type KeyPairSigner } from '@solana/kit';
import { Challenge, resolveStablecoinMint } from '@solana/mpp/client';
import type { BeforePaymentCreationHook } from '@x402/core/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// `createPayKitClient` binds `globalThis.fetch` into a module-level `nativeFetch`
// when its module first loads, so the stub must be installed before that import
// is evaluated — `vi.hoisted` runs ahead of the static imports below.
const { mockFetch } = vi.hoisted(() => {
    const mockFetch = vi.fn<typeof fetch>();
    globalThis.fetch = mockFetch;
    return { mockFetch };
});

import { ClientPermissions, createPayKitClient, PermissionDeniedError } from '../client/index.js';
import { ConfigurationError } from '../errors.js';

const RPC_URL = 'http://127.0.0.1:8899';
const SOLANA_DEVNET = 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
const USDC_DEVNET = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';

function response(status: number, headers: Record<string, string> = {}): Response {
    return new Response(null, { headers, status });
}

function x402PaymentRequiredHeader(payTo: string): string {
    return Buffer.from(
        JSON.stringify({
            x402Version: 2,
            resource: { url: 'http://api.test/joke' },
            accepts: [
                {
                    scheme: 'exact',
                    network: SOLANA_DEVNET,
                    amount: '1000',
                    asset: USDC_DEVNET,
                    payTo,
                    maxTimeoutSeconds: 300,
                    extra: { feePayer: payTo },
                },
            ],
        }),
        'utf8',
    ).toString('base64');
}

describe('createPayKitClient', () => {
    let signer: KeyPairSigner;

    beforeEach(async () => {
        signer = await generateKeyPairSigner();
        mockFetch.mockReset();
    });

    afterEach(() => {
        vi.restoreAllMocks();
    });

    it('passes a non-402 response through untouched without attempting payment', async () => {
        const ok = response(200);
        mockFetch.mockResolvedValue(ok);

        const client = await createPayKitClient({ accept: ['x402', 'mpp'], rpcUrl: RPC_URL, signer });
        const result = await client.fetch('http://api.test/joke');

        expect(result).toBe(ok);
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('exposes the x402 before-payment-creation hook before signing or retrying', async () => {
        // KeyPairSigner.signTransactions is non-configurable, so vi.spyOn cannot
        // wrap the generated signer. Count through a proxy instead.
        const signTransactions = vi.fn(signer.signTransactions.bind(signer));
        const countingSigner = new Proxy(signer, {
            get(target, property, receiver) {
                if (property === 'signTransactions') return signTransactions;
                return Reflect.get(target, property, receiver);
            },
        });
        const onBeforeX402PaymentCreation = vi.fn(async () => ({ abort: true as const, reason: 'policy denied' }));
        mockFetch.mockResolvedValue(
            response(402, { 'payment-required': x402PaymentRequiredHeader(countingSigner.address) }),
        );

        // A devnet challenge, so PayKit's default permissions (pinned to the
        // client's network) authorize it and the hook is what refuses.
        const client = await createPayKitClient({
            accept: ['x402'],
            network: 'devnet',
            onBeforeX402PaymentCreation,
            rpcUrl: RPC_URL,
            signer: countingSigner,
        });

        await expect(client.fetch('http://api.test/joke')).rejects.toThrow('Payment creation aborted: policy denied');
        expect(onBeforeX402PaymentCreation).toHaveBeenCalledTimes(1);
        expect(signTransactions).not.toHaveBeenCalled();
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('rejects a session intent with ConfigurationError before any signing', async () => {
        mockFetch.mockResolvedValue(response(402, { 'www-authenticate': 'Payment intent="session"' }));

        const client = await createPayKitClient({ accept: ['mpp'], rpcUrl: RPC_URL, signer });

        await expect(client.fetch('http://api.test/stream')).rejects.toBeInstanceOf(ConfigurationError);
        await expect(client.fetch('http://api.test/stream')).rejects.toThrow(/session client/i);
        expect(mockFetch).toHaveBeenCalledTimes(2);
    });

    it('returns the probe unchanged when no accepted protocol matches the challenge headers', async () => {
        const challenge = response(402);
        mockFetch.mockResolvedValue(challenge);

        const client = await createPayKitClient({ accept: ['x402'], rpcUrl: RPC_URL, signer });
        const result = await client.fetch('http://api.test/joke');

        expect(result).toBe(challenge);
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('fails closed when a 402 was reached through an internal redirect', async () => {
        const challenge = response(402);
        Object.defineProperty(challenge, 'redirected', { value: true });
        mockFetch.mockResolvedValue(challenge);
        const client = await createPayKitClient({ rpcUrl: RPC_URL, signer });

        await expect(client.fetch('https://api.test/redirect')).rejects.toBeInstanceOf(PermissionDeniedError);
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('denies an over-cap MPP challenge before signing or retrying', async () => {
        const mint = resolveStablecoinMint('USDC', 'mainnet');
        if (!mint) throw new Error('missing mainnet USDC mint');
        const challenge = Challenge.serialize({
            id: 'over-cap',
            intent: 'charge',
            method: 'solana',
            realm: 'test',
            request: {
                amount: '1000001',
                currency: mint,
                methodDetails: {
                    decimals: 6,
                    feePayer: false,
                    network: 'mainnet',
                },
                recipient: signer.address,
            },
        });
        mockFetch.mockResolvedValue(response(402, { 'www-authenticate': challenge }));
        const signTransactions = vi.fn(signer.signTransactions.bind(signer));
        const trackingSigner = new Proxy(signer, {
            get: (target, property, receiver) =>
                property === 'signTransactions' ? signTransactions : Reflect.get(target, property, receiver),
        });
        const client = await createPayKitClient({ accept: ['mpp'], rpcUrl: RPC_URL, signer: trackingSigner });

        await expect(client.fetch('https://api.test/paid')).rejects.toBeInstanceOf(PermissionDeniedError);

        expect(signTransactions).not.toHaveBeenCalled();
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('denies an unsupported x402 network before signing or retrying', async () => {
        const paymentRequired = btoa(
            JSON.stringify({
                accepts: [
                    {
                        amount: '500000',
                        asset: 'USDC',
                        extra: { feePayer: signer.address },
                        maxTimeoutSeconds: 60,
                        network: 'solana:unsupported',
                        payTo: signer.address,
                        scheme: 'exact',
                    },
                ],
                x402Version: 2,
            }),
        );
        mockFetch.mockResolvedValue(response(402, { 'payment-required': paymentRequired }));
        const signTransactions = vi.fn(signer.signTransactions.bind(signer));
        const trackingSigner = new Proxy(signer, {
            get: (target, property, receiver) =>
                property === 'signTransactions' ? signTransactions : Reflect.get(target, property, receiver),
        });
        const client = await createPayKitClient({ accept: ['x402'], rpcUrl: RPC_URL, signer: trackingSigner });

        await expect(client.fetch('https://api.test/paid')).rejects.toBeInstanceOf(PermissionDeniedError);
        expect(signTransactions).not.toHaveBeenCalled();
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    describe('x402 payment-identifier extension', () => {
        const DEVNET = 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
        const MINT = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';
        const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';

        /** 82-byte SPL mint: no authorities, 6 decimals, initialized. */
        function mintAccountBase64(): string {
            const data = new Uint8Array(82);
            data[44] = 6;
            data[45] = 1;
            return Buffer.from(data).toString('base64');
        }

        /**
         * Serve the 402 (with `extensions`), the mint and blockhash RPC calls,
         * and capture the payment envelope the client retries with.
         */
        async function payWithExtensions(
            extensions: Record<string, unknown>,
            options: {
                extra?: Record<string, unknown>;
                maxTransactionVersion?: 0 | 1;
                paymentIdentifier?: string;
                v1?: boolean;
            } = {},
        ): Promise<Record<string, unknown>> {
            const feePayer = await generateKeyPairSigner();
            // x402-specification-v1.md §5.1: the v1 challenge is the JSON body.
            const v1Body = JSON.stringify({
                accepts: [
                    {
                        asset: MINT,
                        description: '',
                        extra: { feePayer: feePayer.address, ...options.extra },
                        maxAmountRequired: '1000',
                        maxTimeoutSeconds: 300,
                        mimeType: 'application/json',
                        network: 'solana-devnet',
                        payTo: feePayer.address,
                        resource: 'https://api.test/paid',
                        scheme: 'exact',
                    },
                ],
                error: 'X-PAYMENT header is required',
                x402Version: 1,
            });
            const paymentRequired = btoa(
                JSON.stringify({
                    accepts: [
                        {
                            amount: '1000',
                            asset: MINT,
                            extra: { feePayer: feePayer.address, ...options.extra },
                            maxTimeoutSeconds: 300,
                            network: DEVNET,
                            payTo: feePayer.address,
                            scheme: 'exact',
                        },
                    ],
                    extensions,
                    resource: { url: 'https://api.test/paid' },
                    x402Version: 2,
                }),
            );
            let sent: string | undefined;
            mockFetch.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
                const url = input instanceof Request ? input.url : String(input);
                if (url.startsWith(RPC_URL)) {
                    const { id, method } = JSON.parse(String(init?.body)) as { id: number; method: string };
                    const result =
                        method === 'getAccountInfo'
                            ? {
                                  context: { slot: 1 },
                                  value: {
                                      data: [mintAccountBase64(), 'base64'],
                                      executable: false,
                                      lamports: 1_461_600,
                                      owner: TOKEN_PROGRAM,
                                      rentEpoch: 0,
                                      space: 82,
                                  },
                              }
                            : {
                                  context: { slot: 1 },
                                  value: { blockhash: '11111111111111111111111111111111', lastValidBlockHeight: 100 },
                              };
                    return Promise.resolve(Response.json({ id, jsonrpc: '2.0', result }));
                }
                const header =
                    input instanceof Request ? input.headers.get(options.v1 ? 'x-payment' : 'payment-signature') : null;
                if (header) {
                    sent = header;
                    return Promise.resolve(response(200));
                }
                if (options.v1) {
                    return Promise.resolve(
                        new Response(v1Body, { headers: { 'content-type': 'application/json' }, status: 402 }),
                    );
                }
                return Promise.resolve(response(402, { 'payment-required': paymentRequired }));
            });

            const client = await createPayKitClient({
                accept: ['x402'],
                maxTransactionVersion: options.maxTransactionVersion,
                permissions: false,
                rpcUrl: RPC_URL,
                signer,
            });
            const result = await client.fetch(
                'https://api.test/paid',
                undefined,
                options.paymentIdentifier === undefined ? undefined : { paymentIdentifier: options.paymentIdentifier },
            );

            expect(result.status).toBe(200);
            if (!sent) throw new Error('client did not send a payment');
            return JSON.parse(atob(sent)) as Record<string, unknown>;
        }

        it('fills a payment id when the server requires one, echoing every declared field', async () => {
            const envelope = await payWithExtensions({
                'future-extension': { info: { foo: 'bar' } },
                'payment-identifier': { info: { required: true }, schema: { required: ['id'], type: 'object' } },
            });

            const extensions = envelope.extensions as Record<string, { info: Record<string, unknown> }>;
            expect(extensions['future-extension']).toEqual({ info: { foo: 'bar' } });
            const identifier = extensions['payment-identifier'];
            expect(identifier).toMatchObject({
                info: { required: true },
                schema: { required: ['id'], type: 'object' },
            });
            expect(identifier.info.id).toMatch(/^pay_[0-9a-f]{32}$/);
        });

        /** First byte of the message: 0x81 for version 1, 0x80 for version 0. */
        function messageVersionByte(envelope: Record<string, unknown>): number {
            const transaction = (envelope.payload as { transaction: string }).transaction;
            const bytes = Buffer.from(transaction, 'base64');
            // Version 1 puts the message first; version 0 after the signatures.
            return bytes[0]! & 0x80 ? bytes[0]! : bytes[1 + 64 * bytes[0]!]!;
        }

        it('builds version 1 when the server advertises it', async () => {
            const envelope = await payWithExtensions({}, { extra: { transactionVersions: [0, 1] } });
            expect(messageVersionByte(envelope)).toBe(0x81);
        });

        it('builds version 0 for a signer limited to version 0', async () => {
            const envelope = await payWithExtensions(
                {},
                { extra: { transactionVersions: [0, 1] }, maxTransactionVersion: 0 },
            );
            expect(messageVersionByte(envelope)).toBe(0x80);
        });

        it('rejects a maxTransactionVersion other than 0 or 1', () => {
            expect(() =>
                createPayKitClient({ accept: ['x402'], maxTransactionVersion: 2 as never, rpcUrl: RPC_URL, signer }),
            ).toThrow(ConfigurationError);
        });

        it('adds no id when the server does not require one', async () => {
            const envelope = await payWithExtensions({ 'payment-identifier': { info: { required: false } } });

            expect(envelope.extensions).toEqual({ 'payment-identifier': { info: { required: false } } });
        });

        const PINNED = 'pay_abcdef1234567890abcdef1234567890';

        it('sends a caller-chosen payment id in place of a generated one, echoing every declared field', async () => {
            const envelope = await payWithExtensions(
                {
                    'future-extension': { info: { foo: 'bar' } },
                    'payment-identifier': { info: { required: true }, schema: { type: 'object' } },
                },
                { paymentIdentifier: PINNED },
            );

            expect(envelope.extensions).toEqual({
                'future-extension': { info: { foo: 'bar' } },
                'payment-identifier': { info: { id: PINNED, required: true }, schema: { type: 'object' } },
            });
        });

        it('sends a caller-chosen payment id when the server declares the extension optional', async () => {
            const envelope = await payWithExtensions(
                { 'payment-identifier': { info: { required: false } } },
                { paymentIdentifier: PINNED },
            );

            expect(envelope.extensions).toEqual({ 'payment-identifier': { info: { id: PINNED, required: false } } });
        });

        it('never overwrites an id the server declared, nor adds the extension unadvertised', async () => {
            const declared = await payWithExtensions(
                { 'payment-identifier': { info: { id: 'pay_server0000000000000', required: true } } },
                { paymentIdentifier: PINNED },
            );
            expect(declared.extensions).toEqual({
                'payment-identifier': { info: { id: 'pay_server0000000000000', required: true } },
            });

            const unadvertised = await payWithExtensions({}, { paymentIdentifier: PINNED });
            expect(unadvertised.extensions ?? {}).toEqual({});
        });

        it.each(['pay_short', 'pay_abcdef1234567890!', ''])(
            'refuses a malformed caller-chosen payment id %j before any request',
            async id => {
                const client = await createPayKitClient({ accept: ['x402'], rpcUrl: RPC_URL, signer });
                await expect(
                    client.fetch('https://api.test/paid', undefined, { paymentIdentifier: id }),
                ).rejects.toBeInstanceOf(ConfigurationError);
                expect(mockFetch).not.toHaveBeenCalled();
            },
        );

        it('still accepts a bare protocol as the third argument', async () => {
            mockFetch.mockResolvedValue(response(402, { 'www-authenticate': 'Payment intent="session"' }));
            const client = await createPayKitClient({ accept: ['x402', 'mpp'], rpcUrl: RPC_URL, signer });
            // Forcing x402 skips the MPP session refusal; no x402 offer, so the probe comes back.
            const result = await client.fetch('https://api.test/paid', undefined, 'x402');
            expect(result.status).toBe(402);
        });

        // x402-specification-v1.md §5.2: a v1 challenge (JSON body,
        // `x402Version: 1`) is answered with a v1 `X-PAYMENT` envelope.
        it('answers a legacy v1 challenge body with a v1 X-PAYMENT envelope', async () => {
            const envelope = await payWithExtensions({}, { v1: true });

            expect(envelope).toMatchObject({ network: 'solana-devnet', scheme: 'exact', x402Version: 1 });
            expect(envelope.accepted).toBeUndefined();
            expect(envelope.extensions).toBeUndefined();
            expect(typeof (envelope.payload as { transaction?: unknown }).transaction).toBe('string');
        });

        it('builds version 1 for a v1 challenge advertising it', async () => {
            const envelope = await payWithExtensions({}, { extra: { transactionVersions: [0, 1] }, v1: true });
            expect(messageVersionByte(envelope)).toBe(0x81);
        });

        it('ignores a 402 body that is not a v1 challenge', async () => {
            mockFetch.mockResolvedValue(
                new Response(JSON.stringify({ x402Version: 2, accepts: [] }), {
                    headers: { 'content-type': 'application/json' },
                    status: 402,
                }),
            );
            const client = await createPayKitClient({ accept: ['x402'], rpcUrl: RPC_URL, signer });
            const result = await client.fetch('https://api.test/paid');
            expect(result.status).toBe(402);
            expect(mockFetch).toHaveBeenCalledTimes(1);
        });

        it('applies permissions to a v1 offer by its maxAmountRequired and network name', async () => {
            const feePayer = await generateKeyPairSigner();
            mockFetch.mockResolvedValue(
                new Response(
                    JSON.stringify({
                        accepts: [
                            {
                                asset: MINT,
                                description: '',
                                extra: { feePayer: feePayer.address },
                                maxAmountRequired: '1000',
                                maxTimeoutSeconds: 300,
                                mimeType: 'application/json',
                                network: 'solana-devnet',
                                payTo: feePayer.address,
                                resource: 'https://api.test/paid',
                                scheme: 'exact',
                            },
                        ],
                        x402Version: 1,
                    }),
                    { headers: { 'content-type': 'application/json' }, status: 402 },
                ),
            );
            // Default permissions pin mainnet; the v1 offer names devnet.
            const client = await createPayKitClient({ accept: ['x402'], rpcUrl: RPC_URL, signer });
            const error: unknown = await client.fetch('https://api.test/paid').catch((caught: unknown) => caught);
            expect(error).toBeInstanceOf(PermissionDeniedError);
            expect(mockFetch).toHaveBeenCalledTimes(1);
        });
    });

    describe('MPP charge transaction versions', () => {
        /** Pays a USDC charge advertising `[0, 1]` and returns the message version byte of the credential. */
        async function payMppCharge(maxTransactionVersion?: 0 | 1): Promise<number> {
            const mint = resolveStablecoinMint('USDC', 'mainnet');
            if (!mint) throw new Error('missing mainnet USDC mint');
            const merchant = await generateKeyPairSigner();
            const challenge = Challenge.serialize({
                id: 'versions',
                intent: 'charge',
                method: 'solana',
                realm: 'test',
                request: {
                    amount: '1000',
                    currency: mint,
                    methodDetails: {
                        decimals: 6,
                        network: 'mainnet',
                        tokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
                        recentBlockhash: 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N',
                        transactionVersions: [0, 1],
                    },
                    recipient: merchant.address,
                },
            });
            let sent: string | undefined;
            mockFetch.mockImplementation((input: RequestInfo | URL) => {
                const header = input instanceof Request ? input.headers.get('authorization') : null;
                if (header) {
                    sent = header;
                    return Promise.resolve(response(200));
                }
                return Promise.resolve(response(402, { 'www-authenticate': challenge }));
            });
            const client = await createPayKitClient({
                accept: ['mpp'],
                maxTransactionVersion,
                permissions: false,
                rpcUrl: RPC_URL,
                signer,
            });

            expect((await client.fetch('https://api.test/paid')).status).toBe(200);
            if (!sent) throw new Error('client did not send a credential');
            const encoded = sent
                .replace(/^Payment\s+/, '')
                .replace(/-/g, '+')
                .replace(/_/g, '/');
            const credential = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')) as {
                payload: { transaction: string };
            };
            const bytes = Buffer.from(credential.payload.transaction, 'base64');
            // Version 1 puts the message first; version 0 after the signatures.
            return bytes[0]! & 0x80 ? bytes[0]! : bytes[1 + 64 * bytes[0]!]!;
        }

        it('builds version 1 when the challenge lists [0, 1]', async () => {
            expect(await payMppCharge()).toBe(0x81);
        });

        it('builds version 0 for a signer limited to version 0', async () => {
            expect(await payMppCharge(0)).toBe(0x80);
        });

        it('rejects a maxTransactionVersion other than 0 or 1 on an MPP-only client', () => {
            expect(() =>
                createPayKitClient({ accept: ['mpp'], maxTransactionVersion: 2 as never, rpcUrl: RPC_URL, signer }),
            ).toThrow(ConfigurationError);
        });
    });

    describe('rail selection and the paid retry', () => {
        const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';

        type Offer = {
            mpp?: boolean;
            mppBlockhash?: string;
            x402?: boolean;
            x402Asset?: string;
            x402Extra?: Record<string, unknown>;
            x402Network?: string;
        };

        /** A 402 offering a payable MPP charge and/or an x402 `exact` alternative. */
        async function dualOffer(offer: Offer = { mpp: true, x402: true }): Promise<Response> {
            const mint = resolveStablecoinMint('USDC', 'mainnet');
            if (!mint) throw new Error('missing mainnet USDC mint');
            const merchant = await generateKeyPairSigner();
            const challenge = Challenge.serialize({
                id: 'paid-retry',
                intent: 'charge',
                method: 'solana',
                realm: 'test',
                request: {
                    amount: '1000',
                    currency: mint,
                    methodDetails: {
                        decimals: 6,
                        network: 'mainnet',
                        recentBlockhash: offer.mppBlockhash ?? 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N',
                        tokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
                    },
                    recipient: merchant.address,
                },
            });
            const paymentRequired = btoa(
                JSON.stringify({
                    accepts: [
                        {
                            amount: '1000',
                            asset: offer.x402Asset ?? mint,
                            extra: offer.x402Extra ?? { feePayer: merchant.address },
                            maxTimeoutSeconds: 60,
                            network: offer.x402Network ?? 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
                            payTo: merchant.address,
                            scheme: 'exact',
                        },
                    ],
                    x402Version: 2,
                }),
            );
            const headers: Record<string, string> = {};
            if (offer.mpp === true) headers['www-authenticate'] = challenge;
            if (offer.x402 === true) headers['payment-required'] = paymentRequired;
            return response(402, headers);
        }

        /** The JSON-RPC answers the x402 builder needs: the mint account and a blockhash. */
        function rpcAnswer(init: RequestInit | undefined): Response {
            const { id, method } = JSON.parse(String(init?.body)) as { id: number; method: string };
            const mintData = new Uint8Array(82);
            mintData[44] = 6;
            mintData[45] = 1;
            const result =
                method === 'getAccountInfo'
                    ? {
                          context: { slot: 1 },
                          value: {
                              data: [Buffer.from(mintData).toString('base64'), 'base64'],
                              executable: false,
                              lamports: 1_461_600,
                              owner: TOKEN_PROGRAM,
                              rentEpoch: 0,
                              space: 82,
                          },
                      }
                    : {
                          context: { slot: 1 },
                          value: { blockhash: '11111111111111111111111111111111', lastValidBlockHeight: 100 },
                      };
            return Response.json({ id, jsonrpc: '2.0', result });
        }

        /**
         * Answers the probe with `offer`, then settles the paid retry with
         * `paid`. Returns the requests sent to the resource (RPC calls are
         * answered and left out).
         */
        function serve(offer: Response, paid: () => Promise<Response>): Request[] {
            const sent: Request[] = [];
            mockFetch.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
                const url = input instanceof Request ? input.url : String(input);
                if (url.startsWith(RPC_URL)) return Promise.resolve(rpcAnswer(init));
                if (!(input instanceof Request)) throw new Error('client sent a non-Request');
                sent.push(input);
                return sent.length === 1 ? Promise.resolve(offer) : paid();
            });
            return sent;
        }

        /** The rail the single paid retry used. */
        function paidRail(sent: Request[]): 'mpp' | 'x402' {
            expect(sent).toHaveLength(2);
            const authorization = sent[1]!.headers.get('authorization');
            const signature = sent[1]!.headers.get('payment-signature');
            if (authorization !== null && signature === null) {
                expect(authorization).toMatch(/^Payment /);
                return 'mpp';
            }
            if (signature !== null && authorization === null) return 'x402';
            throw new Error('the paid retry must carry exactly one credential');
        }

        it('pays over x402 by default when both are offered', async () => {
            const sent = serve(await dualOffer(), () => Promise.resolve(response(200)));
            const client = await createPayKitClient({ permissions: false, rpcUrl: RPC_URL, signer });

            expect((await client.fetch('https://api.test/paid')).status).toBe(200);
            expect(paidRail(sent)).toBe('x402');
        });

        it('falls back to MPP when permissions deny the x402 offer', async () => {
            // Default permissions pin mainnet; the x402 offer names devnet.
            const sent = serve(
                await dualOffer({ mpp: true, x402: true, x402Network: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1' }),
                () => Promise.resolve(response(200)),
            );
            const client = await createPayKitClient({ rpcUrl: RPC_URL, signer });

            expect((await client.fetch('https://api.test/paid')).status).toBe(200);
            expect(paidRail(sent)).toBe('mpp');
        });

        // RULINGS S1: a gate that names no sponsor cannot settle an x402
        // payment, so the client skips the offer before signing it.
        it('falls back to MPP when the x402 offer names no fee payer', async () => {
            const sent = serve(await dualOffer({ mpp: true, x402: true, x402Extra: {} }), () =>
                Promise.resolve(response(200)),
            );
            const client = await createPayKitClient({ permissions: false, rpcUrl: RPC_URL, signer });

            expect((await client.fetch('https://api.test/paid')).status).toBe(200);
            expect(paidRail(sent)).toBe('mpp');
        });

        it('refuses an x402-only offer that names no fee payer without signing', async () => {
            const sent = serve(await dualOffer({ x402: true, x402Extra: {} }), () => Promise.resolve(response(200)));
            const client = await createPayKitClient({ permissions: false, rpcUrl: RPC_URL, signer });

            const error: unknown = await client.fetch('https://api.test/paid').catch((e: unknown) => e);
            expect(error).toBeInstanceOf(PermissionDeniedError);
            expect((error as PermissionDeniedError).rejections).toEqual([
                expect.objectContaining({ code: 'invalid_challenge_terms' }),
            ]);
            expect(sent).toHaveLength(1);
        });

        // RULINGS PAY1: before anything is sent, an offer that cannot be built
        // hands the 402 to the next rail. A ticker in `asset` (the spec asks
        // for the mint) is one the x402 builder cannot resolve.
        it('falls back to MPP when the x402 offer cannot be built', async () => {
            const sent = serve(await dualOffer({ mpp: true, x402: true, x402Asset: 'USDC' }), () =>
                Promise.resolve(response(200)),
            );
            const client = await createPayKitClient({ permissions: false, rpcUrl: RPC_URL, signer });

            expect((await client.fetch('https://api.test/paid')).status).toBe(200);
            expect(paidRail(sent)).toBe('mpp');
        });

        it('falls back to x402 when the MPP charge cannot be built', async () => {
            const sent = serve(await dualOffer({ mpp: true, mppBlockhash: 'not-a-blockhash', x402: true }), () =>
                Promise.resolve(response(200)),
            );
            const client = await createPayKitClient({
                accept: ['mpp', 'x402'],
                permissions: false,
                rpcUrl: RPC_URL,
                signer,
            });

            expect((await client.fetch('https://api.test/paid')).status).toBe(200);
            expect(paidRail(sent)).toBe('x402');
        });

        it('throws the build error when no rail can pay', async () => {
            const sent = serve(await dualOffer({ x402: true, x402Asset: 'USDC' }), () =>
                Promise.resolve(response(200)),
            );
            const client = await createPayKitClient({ permissions: false, rpcUrl: RPC_URL, signer });

            const error: unknown = await client.fetch('https://api.test/paid').catch((e: unknown) => e);
            expect(error).toBeInstanceOf(Error);
            expect(error).not.toBeInstanceOf(PermissionDeniedError);
            expect(sent).toHaveLength(1);
        });

        it('reports the x402 denial when no rail can pay', async () => {
            const sent = serve(
                await dualOffer({ x402: true, x402Network: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1' }),
                () => Promise.resolve(response(200)),
            );
            const client = await createPayKitClient({ rpcUrl: RPC_URL, signer });

            await expect(client.fetch('https://api.test/paid')).rejects.toBeInstanceOf(PermissionDeniedError);
            expect(sent).toHaveLength(1);
        });

        it('pays over MPP when accept lists it first', async () => {
            const sent = serve(await dualOffer(), () => Promise.resolve(response(200)));
            const client = await createPayKitClient({
                accept: ['mpp', 'x402'],
                permissions: false,
                rpcUrl: RPC_URL,
                signer,
            });

            expect((await client.fetch('https://api.test/paid')).status).toBe(200);
            expect(paidRail(sent)).toBe('mpp');
        });

        it('pays over MPP when the request forces it', async () => {
            const sent = serve(await dualOffer(), () => Promise.resolve(response(200)));
            const client = await createPayKitClient({ permissions: false, rpcUrl: RPC_URL, signer });

            expect((await client.fetch('https://api.test/paid', undefined, { protocol: 'mpp' })).status).toBe(200);
            expect(paidRail(sent)).toBe('mpp');
        });

        it.each(['mpp', 'x402'] as const)('pays the only offered rail, %s', async rail => {
            const sent = serve(await dualOffer({ [rail]: true }), () => Promise.resolve(response(200)));
            const client = await createPayKitClient({ permissions: false, rpcUrl: RPC_URL, signer });

            expect((await client.fetch('https://api.test/paid')).status).toBe(200);
            expect(paidRail(sent)).toBe(rail);
        });

        it.each([[['mpp', 'mpp']], [['x402', 'sol']]])('refuses accept %j', accept => {
            expect(() => createPayKitClient({ accept: accept as never, rpcUrl: RPC_URL, signer })).toThrow(
                ConfigurationError,
            );
        });

        // The hook only sees x402, so its refusal has to end the request: handing
        // the 402 to MPP would pay the seller the caller just refused.
        it.each([
            ['aborts', () => Promise.resolve({ abort: true as const, reason: 'policy denied' }), 'policy denied'],
            ['throws', () => Promise.reject(new Error('lookup failed')), 'lookup failed'],
        ])('does not pay over MPP when the x402 hook %s', async (_name, onBeforeX402PaymentCreation, message) => {
            const sent = serve(await dualOffer(), () => Promise.resolve(response(200)));
            const client = await createPayKitClient({
                onBeforeX402PaymentCreation,
                permissions: false,
                rpcUrl: RPC_URL,
                signer,
            });

            await expect(client.fetch('https://api.test/paid')).rejects.toThrow(message);
            expect(sent).toHaveLength(1);
        });

        it('pays over x402 when the x402 hook does not abort', async () => {
            const sent = serve(await dualOffer(), () => Promise.resolve(response(200)));
            // Typed as the core hook: one written for `@x402/core` must fit the option.
            const onBeforeX402PaymentCreation = vi.fn<BeforePaymentCreationHook>(() => Promise.resolve());
            const client = await createPayKitClient({
                onBeforeX402PaymentCreation,
                permissions: false,
                rpcUrl: RPC_URL,
                signer,
            });

            expect((await client.fetch('https://api.test/paid')).status).toBe(200);
            expect(paidRail(sent)).toBe('x402');
            expect(onBeforeX402PaymentCreation).toHaveBeenCalledTimes(1);
        });

        // Once the x402 credential is sent the server may settle it even when
        // the response is lost, so no error on that send may fall back to MPP.
        it('propagates a network error on the paid x402 retry without paying over MPP', async () => {
            const error = new TypeError('fetch failed');
            const sent = serve(await dualOffer(), () => Promise.reject(error));
            const client = await createPayKitClient({ permissions: false, rpcUrl: RPC_URL, signer });

            await expect(client.fetch('https://api.test/paid')).rejects.toBe(error);
            expect(paidRail(sent)).toBe('x402');
        });

        it.each([402, 500])('returns a %i answer to the paid x402 retry without paying over MPP', async status => {
            const paid = response(status);
            const sent = serve(await dualOffer(), () => Promise.resolve(paid));
            const client = await createPayKitClient({ permissions: false, rpcUrl: RPC_URL, signer });

            expect(await client.fetch('https://api.test/paid')).toBe(paid);
            expect(paidRail(sent)).toBe('x402');
        });

        // Once the MPP credential is sent the server may settle it even when
        // the response is lost, so no error on that send may fall back to x402.
        it.each([
            ['a network error', new TypeError('fetch failed')],
            ['an abort', new DOMException('aborted', 'AbortError')],
            [
                'a nested payer denial',
                new PermissionDeniedError([{ code: 'amount_exceeds_limit', message: 'nested fetch denied' }]),
            ],
        ])('propagates %s on the paid MPP retry without paying over x402', async (_name, error) => {
            const sent = serve(await dualOffer(), () => Promise.reject(error));
            const client = await createPayKitClient({
                accept: ['mpp', 'x402'],
                permissions: false,
                rpcUrl: RPC_URL,
                signer,
            });

            await expect(client.fetch('https://api.test/paid')).rejects.toBe(error);

            expect(sent).toHaveLength(2);
            expect(sent[1]!.headers.get('authorization')).toMatch(/^Payment /);
            expect(sent[1]!.headers.get('payment-signature')).toBeNull();
        });

        it.each([402, 500])('returns a %i answer to the paid MPP retry without paying over x402', async status => {
            const paid = response(status);
            const sent = serve(await dualOffer(), () => Promise.resolve(paid));
            const client = await createPayKitClient({
                accept: ['mpp', 'x402'],
                permissions: false,
                rpcUrl: RPC_URL,
                signer,
            });

            expect(await client.fetch('https://api.test/paid')).toBe(paid);

            expect(sent).toHaveLength(2);
            expect(sent[1]!.headers.get('authorization')).toMatch(/^Payment /);
        });
    });

    it('denies an MPP split to a recipient outside the allowlist before signing', async () => {
        const mint = resolveStablecoinMint('USDC', 'mainnet');
        if (!mint) throw new Error('missing mainnet USDC mint');
        const merchant = await generateKeyPairSigner();
        const attacker = await generateKeyPairSigner();
        const challenge = Challenge.serialize({
            id: 'split',
            intent: 'charge',
            method: 'solana',
            realm: 'test',
            request: {
                amount: '1000',
                currency: mint,
                methodDetails: {
                    decimals: 6,
                    feePayer: false,
                    network: 'mainnet',
                    splits: [{ amount: '400', recipient: attacker.address }],
                },
                recipient: merchant.address,
            },
        });
        mockFetch.mockResolvedValue(response(402, { 'www-authenticate': challenge }));
        const signTransactions = vi.fn(signer.signTransactions.bind(signer));
        const trackingSigner = new Proxy(signer, {
            get: (target, property, receiver) =>
                property === 'signTransactions' ? signTransactions : Reflect.get(target, property, receiver),
        });
        const client = await createPayKitClient({
            accept: ['mpp'],
            permissions: ClientPermissions.builder().allowRecipient(merchant.address).build(),
            rpcUrl: RPC_URL,
            signer: trackingSigner,
        });

        const error: unknown = await client.fetch('https://api.test/paid').catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(PermissionDeniedError);
        expect((error as PermissionDeniedError).rejections).toEqual([
            expect.objectContaining({
                code: 'recipient_not_allowed',
                message: expect.stringContaining(attacker.address),
            }),
        ]);
        expect(signTransactions).not.toHaveBeenCalled();
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it.each([true, false])('declines wallet-funded ATA rent, primary=%s', async primary => {
        const merchant = await generateKeyPairSigner();
        const split = await generateKeyPairSigner();
        const header = btoa(
            JSON.stringify({
                x402Version: 2,
                accepts: [
                    {
                        scheme: 'exact',
                        network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
                        amount: '1000',
                        asset: resolveStablecoinMint('USDC', 'mainnet'),
                        payTo: merchant.address,
                        maxTimeoutSeconds: 60,
                        extra: {
                            feePayer: signer.address,
                            ataCreationRequired: primary,
                            splits: [{ payTo: split.address, amount: '250', ataCreationRequired: !primary }],
                        },
                    },
                ],
            }),
        );
        mockFetch.mockResolvedValue(response(402, { 'payment-required': header }));
        const signTransactions = vi.fn(signer.signTransactions.bind(signer));
        const trackingSigner = new Proxy(signer, {
            get: (target, property, receiver) =>
                property === 'signTransactions' ? signTransactions : Reflect.get(target, property, receiver),
        });
        const client = await createPayKitClient({
            accept: ['x402'],
            permissions: false,
            signer: trackingSigner,
            rpcUrl: RPC_URL,
        });
        const error: unknown = await client.fetch('https://api.test/paid').catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(PermissionDeniedError);
        expect((error as PermissionDeniedError).rejections).toEqual([
            expect.objectContaining({ message: expect.stringContaining('payer-funded ATA creation') }),
        ]);
        expect(signTransactions).not.toHaveBeenCalled();
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('denies an x402 split outside the recipient allowlist before signing', async () => {
        const merchant = await generateKeyPairSigner();
        const denied = await generateKeyPairSigner();
        const paymentRequired = btoa(
            JSON.stringify({
                x402Version: 2,
                accepts: [
                    {
                        scheme: 'exact',
                        network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
                        amount: '1000',
                        asset: resolveStablecoinMint('USDC', 'mainnet'),
                        payTo: merchant.address,
                        maxTimeoutSeconds: 60,
                        extra: { feePayer: merchant.address, splits: [{ payTo: denied.address, amount: '400' }] },
                    },
                ],
            }),
        );
        mockFetch.mockImplementation(input => {
            if (String(input) === RPC_URL) throw new Error('permission denial must precede RPC');
            return Promise.resolve(response(402, { 'payment-required': paymentRequired }));
        });
        const signTransactions = vi.fn(signer.signTransactions.bind(signer));
        const trackingSigner = new Proxy(signer, {
            get: (target, property, receiver) =>
                property === 'signTransactions' ? signTransactions : Reflect.get(target, property, receiver),
        });
        const client = await createPayKitClient({
            accept: ['x402'],
            signer: trackingSigner,
            rpcUrl: RPC_URL,
            permissions: ClientPermissions.builder().allowRecipient(merchant.address).build(),
        });
        const error: unknown = await client.fetch('https://api.test/paid').catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(PermissionDeniedError);
        expect((error as PermissionDeniedError).rejections).toEqual([
            expect.objectContaining({
                code: 'recipient_not_allowed',
                message: expect.stringContaining(denied.address),
            }),
        ]);
        expect(signTransactions).not.toHaveBeenCalled();
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('denies an x402 payTo outside the recipient allowlist before signing', async () => {
        const merchant = await generateKeyPairSigner();
        const paymentRequired = btoa(
            JSON.stringify({
                accepts: [
                    {
                        amount: '500000',
                        asset: resolveStablecoinMint('USDC', 'mainnet'),
                        extra: { feePayer: merchant.address },
                        maxTimeoutSeconds: 60,
                        network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
                        payTo: signer.address,
                        scheme: 'exact',
                    },
                ],
                x402Version: 2,
            }),
        );
        mockFetch.mockResolvedValue(response(402, { 'payment-required': paymentRequired }));
        const client = await createPayKitClient({
            accept: ['x402'],
            permissions: ClientPermissions.builder().allowRecipient(merchant.address).build(),
            rpcUrl: RPC_URL,
            signer,
        });

        const error: unknown = await client.fetch('https://api.test/paid').catch((caught: unknown) => caught);
        expect((error as PermissionDeniedError).rejections).toEqual([
            expect.objectContaining({ code: 'recipient_not_allowed' }),
        ]);
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });
});
