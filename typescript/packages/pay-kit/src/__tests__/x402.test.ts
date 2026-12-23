import type { ExactSvmSchemeOptions } from '@x402/svm';
import type { UptoSvmFacilitatorConfig } from '@x402/svm/upto/facilitator';
import { beforeEach, describe, expect, expectTypeOf, it, vi } from 'vitest';

import type { X402Options } from '../config.js';

// Compile-time drift guard: X402Options must equal the full vendored
// @x402/svm option surface modulo readonly (our config is frozen). Key drift
// in either direction — including upstream adding an option we don't expose —
// optionality drift, and per-key widening/narrowing all fail typecheck. The
// upto facilitator's treasury owner is the one upto-only option on top.
type ImmutableValue<V> = V extends readonly (infer E)[] ? readonly E[] : V;
type Immutable<T> = { readonly [K in keyof T]: ImmutableValue<T[K]> };
expectTypeOf<
    Immutable<ExactSvmSchemeOptions & Pick<UptoSvmFacilitatorConfig, 'paymentChannelsTreasuryOwner'>>
>().toEqualTypeOf<X402Options>();

// The upto challenge requires a server-fetched recentBlockhash + recentSlot
// (one getLatestBlockhash call); stub the RPC so the enriched requirement is
// deterministic offline, and let tests flip `fail` to exercise the
// no-bare-offer failure path.
const rpcState = vi.hoisted(() => ({ fail: false, slot: 314n }));
const ctorCalls = vi.hoisted(() => [] as unknown[][]);
const exactVerifyCalls = vi.hoisted(() => [] as unknown[][]);
const uptoCtorCalls = vi.hoisted(() => [] as unknown[][]);
const uptoSettleCalls = vi.hoisted(() => [] as unknown[][]);
vi.mock('@solana/kit', async importOriginal => {
    const actual = await importOriginal<typeof import('@solana/kit')>();
    return {
        ...actual,
        createSolanaRpc: () => ({
            getLatestBlockhash: () => ({
                send: async () => {
                    if (rpcState.fail) throw new Error('rpc down');
                    return {
                        context: { slot: rpcState.slot },
                        value: {
                            blockhash: 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N',
                            lastValidBlockHeight: 100n,
                        },
                    };
                },
            }),
        }),
    };
});

// Subclass spy: records constructor args while preserving real behavior.
vi.mock('@x402/svm/exact/facilitator', async importOriginal => {
    const actual = await importOriginal<typeof import('@x402/svm/exact/facilitator')>();
    return {
        ...actual,
        ExactSvmScheme: class extends actual.ExactSvmScheme {
            constructor(...args: ConstructorParameters<typeof actual.ExactSvmScheme>) {
                ctorCalls.push(args);
                super(...args);
            }
            verify(...args: Parameters<InstanceType<typeof actual.ExactSvmScheme>['verify']>) {
                exactVerifyCalls.push(args);
                return super.verify(...args);
            }
        },
    };
});

// Subclass spy: records the requirements each deposit settle runs against.
// `verifyOpen` calls `settle()` (not `verify()`) since @x402/svm >= 2.23 moved
// the open broadcast off the now-read-only `verify()` and onto `settle()`'s
// deposit path.
vi.mock('@x402/svm/upto/facilitator', async importOriginal => {
    const actual = await importOriginal<typeof import('@x402/svm/upto/facilitator')>();
    return {
        ...actual,
        UptoSvmScheme: class extends actual.UptoSvmScheme {
            constructor(...args: ConstructorParameters<typeof actual.UptoSvmScheme>) {
                uptoCtorCalls.push(args);
                // Every signature the facilitator awaits is confirmed: the
                // pending-deposit tests model an open that landed after a
                // confirmation timeout.
                const [signer, ...rest] = args;
                super({ ...signer, confirmTransaction: async () => undefined } as typeof signer, ...rest);
            }
            settle(...args: Parameters<InstanceType<typeof actual.UptoSvmScheme>['settle']>) {
                uptoSettleCalls.push(args);
                return super.settle(...args);
            }
        },
    };
});

import {
    address,
    appendTransactionMessageInstruction,
    compileTransaction,
    createTransactionMessage,
    getBase64EncodedWireTransaction,
    getU64Encoder,
    pipe,
    setTransactionMessageFeePayer,
    setTransactionMessageLifetimeUsingBlockhash,
    type Blockhash,
    type TransactionVersion,
} from '@solana/kit';
import { PAYMENT_CHANNELS_PROGRAM_ID } from '@solana/mpp/server';
import { decodePaymentRequiredHeader, encodePaymentSignatureHeader } from '@x402/core/http';

import { createX402ExactAdapter } from '../adapters/x402.js';
import { Charge, parseOpenSlot, X402Upto } from '../adapters/x402-upto.js';
import { configure, type PayKitConfig } from '../config.js';
import { InvalidProofError, PaymentIdentifierError, ProtocolIncompatibleError } from '../errors.js';
import { Gate } from '../gate.js';
import type { PaymentIdentifierPolicy } from '../payment-identifier.js';
import { createPayKit } from '../paykit.js';
import { usd } from '../price.js';
import { gateDefaults } from '../pricing.js';

async function testConfig(): Promise<PayKitConfig> {
    return await configure({ mpp: { challengeBindingSecret: 'x402-test-secret' }, network: 'solana_localnet' });
}

function gateFor(config: PayKitConfig, amount = usd('0.10')): Gate {
    return Gate.create({ amount, name: 'test' }, gateDefaults(config));
}

/** An unsigned, instruction-less wire transaction of the given message version. */
function wireTransaction(version: TransactionVersion): string {
    const message = pipe(
        createTransactionMessage({ version } as never),
        m => setTransactionMessageFeePayer(address('11111111111111111111111111111111'), m),
        m =>
            setTransactionMessageLifetimeUsingBlockhash(
                { blockhash: 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N' as Blockhash, lastValidBlockHeight: 1n },
                m,
            ),
    );
    return getBase64EncodedWireTransaction(compileTransaction(message));
}

describe('x402 exact adapter', () => {
    it('advertises a canonical x402 accepts entry', async () => {
        const config = await testConfig();
        const adapter = createX402ExactAdapter(config);
        const entry = await adapter.acceptsEntry(gateFor(config), new Request('http://localhost/r'));

        expect(entry.protocol).toBe('x402');
        expect(entry.scheme).toBe('exact');
        expect(entry.amount).toBe('100000'); // 0.10 USDC, 6 decimals
        expect(entry.payTo).toBe(config.operator.recipient);
        expect(typeof entry.network).toBe('string');
        expect(typeof entry.asset).toBe('string');
        expect((entry.extra as { feePayer?: string }).feePayer).toBe(config.operator.signer.pubkey);
        // Copied from the facilitator's /supported extra (scheme_exact_svm.md §1.5).
        expect((entry.extra as { transactionVersions?: unknown }).transactionVersions).toEqual([0, 1]);
    });

    it('detects the x402 payment header', async () => {
        const config = await testConfig();
        const adapter = createX402ExactAdapter(config);
        expect(adapter.detect(new Request('http://localhost/r'))).toBe(false);
        expect(adapter.detect(new Request('http://localhost/r', { headers: { 'x-payment': 'abc' } }))).toBe(true);
        expect(adapter.detect(new Request('http://localhost/r', { headers: { 'payment-signature': 'abc' } }))).toBe(
            true,
        );
    });

    it('emits the PAYMENT-REQUIRED challenge header', async () => {
        const config = await testConfig();
        const adapter = createX402ExactAdapter(config);
        const requestUrl = 'http://playground.test/api/v1/quote/SPCX';
        const headers = await adapter.challengeHeaders(gateFor(config), new Request(requestUrl));
        expect(typeof headers['payment-required']).toBe('string');
        expect(headers['payment-required'].length).toBeGreaterThan(0);
        expect(decodePaymentRequiredHeader(headers['payment-required']).resource.url).toBe(requestUrl);
    });

    async function exactRequestFor(transaction: string) {
        const config = await testConfig();
        const adapter = createX402ExactAdapter(config);
        const gate = gateFor(config);
        const accepted = await adapter.acceptsEntry(gate, new Request('http://localhost/r'));
        const header = encodePaymentSignatureHeader({ accepted, payload: { transaction }, x402Version: 2 } as never);
        return { adapter, gate, request: new Request('http://localhost/r', { headers: { 'x-payment': header } }) };
    }

    it.each<TransactionVersion>(['legacy', 0])(
        'lets a %s transaction through to the facilitator, which applies the version policy',
        async version => {
            const { adapter, gate, request } = await exactRequestFor(wireTransaction(version));
            const error = await adapter.verifyAndSettle(gate, request).catch((e: unknown) => e);
            // The minimal payload fails later in the facilitator, on its
            // content: the adapter itself never rejects on message version.
            expect(error).toBeInstanceOf(Error);
            expect((error as Error).message).not.toMatch(/legacy/);
        },
    );

    async function verifyHeader(envelope: Record<string, unknown>): Promise<unknown> {
        const config = await testConfig();
        const adapter = createX402ExactAdapter(config);
        const header = encodePaymentSignatureHeader(envelope as never);
        const request = new Request('http://localhost/r', { headers: { 'payment-signature': header } });
        return await adapter.verifyAndSettle(gateFor(config), request).catch((e: unknown) => e);
    }

    it.each([
        ['an unknown', 3],
        ['a v0', 0],
    ])('rejects %s x402 version as a 402, not a server error', async (_label, x402Version) => {
        const error = await verifyHeader({
            accepted: { network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', scheme: 'exact' },
            network: 'solana',
            payload: { transaction: wireTransaction(0) },
            scheme: 'exact',
            x402Version,
        });
        expect(error).toBeInstanceOf(InvalidProofError);
        expect((error as InvalidProofError).code).toBe('invalid_x402_version');
    });

    // x402-specification-v1.md §5.2: a v1 X-PAYMENT credential commits to a
    // scheme and a plain network name, with no `accepted`.
    describe('x402 v1 credentials', () => {
        async function verifyV1(
            envelope: Record<string, unknown>,
            policy?: PaymentIdentifierPolicy,
        ): Promise<{ error: unknown; requirements: Record<string, unknown> }> {
            const config = await testConfig();
            const adapter = createX402ExactAdapter(config);
            const gate = Gate.create(
                { accept: ['x402'], amount: usd('0.10'), name: 'test', paymentIdentifier: policy },
                gateDefaults(config),
            );
            const requirements = (await adapter.acceptsEntry(gate, new Request('http://localhost/r'))) as never;
            const header = encodePaymentSignatureHeader({
                payload: { transaction: wireTransaction(0) },
                x402Version: 1,
                ...envelope,
            } as never);
            const request = new Request('http://localhost/r', { headers: { 'x-payment': header } });
            const error = await adapter.verifyAndSettle(gate, request).catch((e: unknown) => e);
            return { error, requirements };
        }

        it('hands a route-bound v1 credential to the facilitator as a v2 payload accepting the route', async () => {
            exactVerifyCalls.length = 0;
            // The localnet test config advertises mainnet's CAIP-2 id
            // (surfpool clones mainnet's genesis), whose v1 name is `solana`.
            const { error, requirements } = await verifyV1({ network: 'solana', scheme: 'exact' });
            // The minimal transaction fails later, on its content.
            expect(error).toBeInstanceOf(InvalidProofError);
            expect((error as InvalidProofError).code).not.toMatch(/network_mismatch|invalid_x402_version/);
            expect(exactVerifyCalls).toHaveLength(1);
            const [payload, verified] = exactVerifyCalls[0] as [Record<string, unknown>, Record<string, unknown>];
            const { protocol: _protocol, ...route } = requirements as Record<string, unknown>;
            expect(payload).toMatchObject({ accepted: route, x402Version: 2 });
            expect(payload.payload).toEqual({ transaction: wireTransaction(0) });
            expect(verified).toMatchObject({ network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp' });
        });

        it.each([
            ['devnet', 'solana-devnet'],
            ['a CAIP-2 id instead of a v1 name', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'],
            ['an unknown name', 'solana-localnet'],
        ])('rejects a v1 network naming %s with network_mismatch', async (_label, network) => {
            exactVerifyCalls.length = 0;
            const { error } = await verifyV1({ network, scheme: 'exact' });
            expect(error).toBeInstanceOf(InvalidProofError);
            expect((error as InvalidProofError).code).toBe('network_mismatch');
            expect((error as Error).message).toMatch(/^Network mismatch/);
            expect(exactVerifyCalls).toHaveLength(0);
        });

        it('rejects a v1 scheme other than the route scheme', async () => {
            const { error } = await verifyV1({ network: 'solana', scheme: 'upto' });
            expect(error).toBeInstanceOf(InvalidProofError);
            expect((error as InvalidProofError).code).toBe('unsupported_scheme');
        });

        it('answers a v1 credential on a gate requiring a payment id with a 400 (v1 has no extensions)', async () => {
            const { error } = await verifyV1({ network: 'solana', scheme: 'exact' }, 'required');
            expect(error).toBeInstanceOf(PaymentIdentifierError);
            expect((error as PaymentIdentifierError).code).toBe('payment_identifier_required');
        });
    });

    describe('payment-identifier extension', () => {
        const VALID_ID = 'pay_abcdef1234567890abcdef1234567890';

        function identifierGate(config: PayKitConfig, policy?: PaymentIdentifierPolicy): Gate {
            return Gate.create(
                { accept: ['x402'], amount: usd('0.10'), name: 'test', paymentIdentifier: policy },
                gateDefaults(config),
            );
        }

        async function verifyWith(policy: PaymentIdentifierPolicy, info: Record<string, unknown> | undefined) {
            const config = await testConfig();
            const adapter = createX402ExactAdapter(config);
            const gate = identifierGate(config, policy);
            const accepted = await adapter.acceptsEntry(gate, new Request('http://localhost/r'));
            const header = encodePaymentSignatureHeader({
                accepted,
                ...(info && { extensions: { 'payment-identifier': { info } } }),
                payload: { transaction: wireTransaction(0) },
                x402Version: 2,
            } as never);
            const request = new Request('http://localhost/r', { headers: { 'payment-signature': header } });
            return await adapter.verifyAndSettle(gate, request).catch((e: unknown) => e);
        }

        it('advertises the extension with info.required only when the gate sets a policy', async () => {
            const config = await testConfig();
            const adapter = createX402ExactAdapter(config);
            const request = new Request('http://localhost/r');
            const advertised = (policy?: PaymentIdentifierPolicy) =>
                adapter
                    .challengeHeaders(identifierGate(config, policy), request)
                    .then(headers => decodePaymentRequiredHeader(headers['payment-required']).extensions);

            expect(await advertised('required')).toMatchObject({ 'payment-identifier': { info: { required: true } } });
            expect(await advertised('optional')).toMatchObject({
                'payment-identifier': { info: { required: false } },
            });
            expect(await advertised()).toBeUndefined();
        });

        it.each([
            ['no extensions', undefined, 'payment_identifier_required'],
            ['an echo without an id', { required: true }, 'payment_identifier_required'],
            ['a too-short id', { id: 'pay_short', required: true }, 'invalid_payment_identifier'],
            [
                'an id with a forbidden character',
                { id: 'pay_abcdef1234567890!', required: true },
                'invalid_payment_identifier',
            ],
        ])('rejects %s with a 400 when the id is required', async (_label, info, code) => {
            const error = await verifyWith('required', info);
            expect(error).toBeInstanceOf(PaymentIdentifierError);
            expect((error as PaymentIdentifierError).httpStatus).toBe(400);
            expect((error as PaymentIdentifierError).code).toBe(code);
        });

        it('lets a valid id through to the facilitator', async () => {
            const error = await verifyWith('required', { id: VALID_ID, required: true });
            // The minimal transaction fails later, in the facilitator.
            expect(error).toBeInstanceOf(Error);
            expect(error).not.toBeInstanceOf(PaymentIdentifierError);
        });

        it('lets a payment without an id through when the id is optional', async () => {
            const error = await verifyWith('optional', undefined);
            expect(error).not.toBeInstanceOf(PaymentIdentifierError);
        });

        it('answers a missing required id with HTTP 400 through the gate handler', async () => {
            const config = await configure({
                accept: ['x402'],
                mpp: { challengeBindingSecret: 'x402-test-secret' },
                network: 'solana_localnet',
            });
            const pay = await createPayKit({
                config,
                pricing: { api: { accept: ['x402'], amount: usd('0.10'), paymentIdentifier: 'required' } },
            });
            const unpaid = await pay.requirePayment(new Request('http://localhost/r'), 'api');
            if (!('challenge' in unpaid)) throw new Error('expected a challenge');
            const header = encodePaymentSignatureHeader({
                accepted: unpaid.challenge.accepts[0],
                payload: { transaction: wireTransaction(0) },
                x402Version: 2,
            } as never);
            const handler = pay.fetch('api', () => new Response('ok'));
            const response = await handler(
                new Request('http://localhost/r', { headers: { 'payment-signature': header } }),
            );

            expect(response.status).toBe(400);
            expect(await response.json()).toMatchObject({ code: 'payment_identifier_required' });
        });

        it('refuses the policy on a gate that does not accept x402', async () => {
            const config = await testConfig();
            expect(() =>
                Gate.create(
                    { accept: ['mpp'], amount: usd('0.10'), name: 'mpp-only', paymentIdentifier: 'required' },
                    gateDefaults(config),
                ),
            ).toThrow(ProtocolIncompatibleError);
        });
    });

    // x402-specification-v2.md §5.2.2: `accepted` is the chosen requirement.
    it('rejects an accepted that claims a cheaper amount before the facilitator', async () => {
        const config = await testConfig();
        const adapter = createX402ExactAdapter(config);
        const gate = gateFor(config);
        const accepted = await adapter.acceptsEntry(gate, new Request('http://localhost/r'));
        const send = async (claimed: Record<string, unknown>) => {
            const header = encodePaymentSignatureHeader({
                accepted: claimed,
                payload: { transaction: wireTransaction(0) },
                x402Version: 2,
            } as never);
            const request = new Request('http://localhost/r', { headers: { 'payment-signature': header } });
            return await adapter.verifyAndSettle(gate, request).catch((e: unknown) => e);
        };

        const lie = await send({ ...accepted, amount: '1' });
        expect(lie).toBeInstanceOf(InvalidProofError);
        expect((lie as InvalidProofError).code).toBe('accepted_mismatch');

        // Positive control: the honest echo reaches the facilitator.
        const honest = await send({ ...accepted });
        expect(honest).toBeInstanceOf(InvalidProofError);
        expect((honest as InvalidProofError).code).not.toBe('accepted_mismatch');
    });

    it('rejects a v2 payload without `accepted` as a 402', async () => {
        const error = await verifyHeader({ payload: { transaction: wireTransaction(0) }, x402Version: 2 });
        expect(error).toBeInstanceOf(InvalidProofError);
        expect((error as InvalidProofError).code).toBe('invalid_payload');
    });
});

describe('x402 smart-wallet options', () => {
    beforeEach(() => {
        ctorCalls.length = 0;
    });

    it('passes x402 options through configure() into the frozen config', async () => {
        const config = await configure({
            mpp: { challengeBindingSecret: 'x402-test-secret' },
            network: 'solana_localnet',
            x402: { enableSmartWalletVerification: true, smartWalletMaxComputeUnits: 300_000 },
        });
        expect(config.x402.enableSmartWalletVerification).toBe(true);
        expect(config.x402.smartWalletMaxComputeUnits).toBe(300_000);
        expect(Object.isFrozen(config.x402)).toBe(true);
    });

    it('constructs the adapter with smart-wallet verification enabled', async () => {
        const config = await configure({
            mpp: { challengeBindingSecret: 'x402-test-secret' },
            network: 'solana_localnet',
            x402: { enableSmartWalletVerification: true },
        });
        expect(() => createX402ExactAdapter(config)).not.toThrow();
    });

    it('forwards config.x402 to the facilitator constructor', async () => {
        const config = await configure({
            mpp: { challengeBindingSecret: 'x402-test-secret' },
            network: 'solana_localnet',
            x402: { enableSmartWalletVerification: true, smartWalletMaxPriorityFeeMicroLamports: 25_000 },
        });
        createX402ExactAdapter(config);
        expect(ctorCalls.length).toBeGreaterThan(0);
        expect(ctorCalls.at(-1)?.[2]).toEqual(config.x402);
    });

    it('shares a configured pending-settlement store with both facilitators', async () => {
        const store = {
            delete: async () => undefined,
            get: async () => undefined,
            set: async () => undefined,
        };
        const config = await configure({
            mpp: { challengeBindingSecret: 'x402-test-secret' },
            network: 'solana_localnet',
            x402: { pendingSettlementStore: store },
        });
        uptoCtorCalls.length = 0;
        createX402ExactAdapter(config);
        new X402Upto(config);
        // The same instance reaches both, so a settle retry landing on another
        // replica reconciles for `exact` and `upto` alike.
        expect((ctorCalls.at(-1)?.[2] as { pendingSettlementStore?: unknown }).pendingSettlementStore).toBe(store);
        expect((uptoCtorCalls.at(-1)?.[1] as { pendingSettlementStore?: unknown }).pendingSettlementStore).toBe(store);

        // Without one, neither facilitator is handed an explicit store and
        // each falls back to its own in-memory default.
        const bare = await configure({
            mpp: { challengeBindingSecret: 'x402-test-secret' },
            network: 'solana_localnet',
        });
        uptoCtorCalls.length = 0;
        new X402Upto(bare);
        expect(uptoCtorCalls.at(-1)?.[1]).toEqual({});
    });

    it('forwards a configured treasury owner to the upto facilitator only when set', async () => {
        const owner = 'Cs2zdfUNonRdRGsiZUQQLdTxzxVvJZmgiX2mpLYKuEqP';
        const config = await configure({
            mpp: { challengeBindingSecret: 'x402-test-secret' },
            network: 'solana_devnet',
            x402: { paymentChannelsTreasuryOwner: owner },
        });
        uptoCtorCalls.length = 0;
        new X402Upto(config);
        expect(uptoCtorCalls.at(-1)?.[1]).toEqual({ paymentChannelsTreasuryOwner: owner });
    });

    it('forwards the sponsored transaction versions to both facilitators and advertises them', async () => {
        const config = await configure({
            mpp: { challengeBindingSecret: 'x402-test-secret' },
            network: 'solana_localnet',
            x402: { transactionVersions: [0] },
        });
        uptoCtorCalls.length = 0;
        const adapter = createX402ExactAdapter(config);
        const upto = new X402Upto(config);
        expect((ctorCalls.at(-1)?.[2] as { transactionVersions?: unknown }).transactionVersions).toEqual([0]);
        expect(uptoCtorCalls.at(-1)?.[1]).toEqual({ transactionVersions: [0] });
        // scheme_exact_svm.md §1.5: the server copies the facilitator's set.
        const entry = await adapter.acceptsEntry(gateFor(config), new Request('http://localhost/r'));
        expect((entry.extra as { transactionVersions?: unknown }).transactionVersions).toEqual([0]);
        const [uptoEntry] = await upto.accepts(usd('1.00'));
        expect((uptoEntry.extra as { transactionVersions?: unknown }).transactionVersions).toEqual([0]);
    });

    it('copies the allowlist so callers cannot mutate verification policy', async () => {
        const allowed = ['SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf'];
        const config = await configure({
            mpp: { challengeBindingSecret: 'x402-test-secret' },
            network: 'solana_localnet',
            x402: { smartWalletAllowedPrograms: allowed },
        });
        allowed.push('mutated');
        expect(config.x402.smartWalletAllowedPrograms).toEqual(['SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf']);
        expect(Object.isFrozen(config.x402.smartWalletAllowedPrograms)).toBe(true);
    });
});

describe('x402 upto engine', () => {
    it('advertises an upto accepts entry with role bindings', async () => {
        const config = await testConfig();
        const upto = new X402Upto(config);
        const [entry] = await upto.accepts(usd('1.00'));

        expect(entry.scheme).toBe('upto');
        expect(entry.amount).toBe('1000000'); // 1.00 USDC ceiling
        expect(entry.payTo).toBe(config.operator.recipient);
        expect((entry.extra as { feePayer?: string }).feePayer).toBe(config.operator.signer.pubkey);
        expect((entry.extra as { receiverAuthorizer?: string }).receiverAuthorizer).toBe(config.operator.signer.pubkey);
        expect((entry.extra as { withdrawDelay?: number }).withdrawDelay).toBe(900);
        expect((entry.extra as { transactionVersions?: unknown }).transactionVersions).toEqual([0, 1]);
        expect((entry.extra as { tokenProgram?: string }).tokenProgram).toEqual(expect.any(String));
        expect((entry.extra as { assetTransferMethod?: string }).assetTransferMethod).toBeUndefined();
        expect((entry.extra as { facilitatorAddress?: string }).facilitatorAddress).toBeUndefined();
        expect((entry.extra as { facilitatorFee?: number }).facilitatorFee).toBeUndefined();
        expect((entry.extra as { channelProgram?: string }).channelProgram).toBeUndefined();
        // The offer is server-enriched: the client derives the channel openSlot
        // from extra.recentSlot and never fetches the slot itself.
        expect((entry.extra as { recentSlot?: string }).recentSlot).toBe('314');
        expect((entry.extra as { recentBlockhash?: string }).recentBlockhash).toBe(
            'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N',
        );
    });

    it('fails the challenge instead of advertising a bare upto offer', async () => {
        const config = await testConfig();
        const upto = new X402Upto(config);
        rpcState.fail = true;
        try {
            await expect(upto.accepts(usd('1.00'))).rejects.toThrow(/recentBlockhash\/recentSlot/);
        } finally {
            rpcState.fail = false;
        }
    });

    it('detects the payment header and emits a challenge', async () => {
        const config = await testConfig();
        const upto = new X402Upto(config);
        expect(upto.detect(new Request('http://localhost/u'))).toBe(false);
        expect(upto.detect(new Request('http://localhost/u', { headers: { 'x-payment': 'abc' } }))).toBe(true);
        const requestUrl = 'http://playground.test/api/v1/compute';
        const headers = await upto.challengeHeaders(usd('1.00'), new Request(requestUrl));
        expect(typeof headers['payment-required']).toBe('string');
        expect(decodePaymentRequiredHeader(headers['payment-required']).resource.url).toBe(requestUrl);
    });

    // verifyOpen binds the authorization's openSlot to the challenged
    // recentSlot BEFORE the facilitator broadcasts the open: the facilitator
    // pins the open transaction's openArgs.openSlot to payload.openSlot, so
    // rejecting the payload value here rejects the openArgs transitively.
    async function verifyOpenRequestFor(openSlot: number | string): Promise<{ request: Request; upto: X402Upto }> {
        const config = await testConfig();
        const upto = new X402Upto(config);
        const [accepted] = await upto.accepts(usd('1.00'));
        const header = encodePaymentSignatureHeader({
            accepted,
            payload: { openSlot },
            x402Version: 2,
        } as never);
        return { request: new Request('http://localhost/u', { headers: { 'x-payment': header } }), upto };
    }

    it('rejects an authorization whose openSlot is ahead of the challenged recentSlot', async () => {
        const { request, upto } = await verifyOpenRequestFor('315');
        await expect(upto.verifyOpen(request, usd('1.00'))).rejects.toThrow(
            /openSlot 315 is ahead of the challenged recentSlot 314/,
        );
    });

    it('rejects an authorization whose openSlot is stale beyond the 1500-slot window', async () => {
        const { request, upto } = await verifyOpenRequestFor('10');
        rpcState.slot = 5_000n;
        try {
            await expect(upto.verifyOpen(request, usd('1.00'))).rejects.toThrow(
                /openSlot 10 is outside the 1500-slot freshness window of the challenged recentSlot 5000/,
            );
        } finally {
            rpcState.slot = 314n;
        }
    });

    // Regression: the facilitator's deposit-settle path runs the same openSlot
    // window check inside `verifyOpenTransaction`, and without a `recentSlot`
    // hint it reads its own `finalized` slot — which lags this challenge's
    // `getLatestBlockhash` context slot by tens of slots and rejects a
    // perfectly fresh open. The requirements `verifyOpen` hands to
    // `facilitator.settle()` must therefore carry the re-observed slot.
    it('hands the facilitator the re-observed recentSlot it window-checks against', async () => {
        uptoSettleCalls.length = 0;
        const { request, upto } = await verifyOpenRequestFor('314');
        await expect(upto.verifyOpen(request, usd('1.00'))).rejects.toThrow();
        const requirements = uptoSettleCalls.at(-1)?.[1] as { extra?: { recentSlot?: unknown } } | undefined;
        expect(requirements?.extra?.recentSlot).toBe('314');
    });

    async function verifyOpenRequestWith(openTransaction: string): Promise<{ request: Request; upto: X402Upto }> {
        const config = await testConfig();
        const upto = new X402Upto(config);
        const [accepted] = await upto.accepts(usd('1.00'));
        const header = encodePaymentSignatureHeader({
            accepted,
            payload: { openSlot: '314', openTransaction },
            x402Version: 2,
        } as never);
        return { request: new Request('http://localhost/u', { headers: { 'x-payment': header } }), upto };
    }

    it.each<TransactionVersion>(['legacy', 0])(
        'lets a %s open transaction through to the facilitator, which applies the version policy',
        async version => {
            const { request, upto } = await verifyOpenRequestWith(wireTransaction(version));
            // The minimal payload fails later in the facilitator, on its
            // content: the engine itself never rejects on message version.
            await expect(upto.verifyOpen(request, usd('1.00'))).rejects.toThrow(/unsupported_payload_type/);
        },
    );

    /** A wire transaction whose one payment-channels `open` deposits `deposit` base units. */
    function openWireTransaction(deposit: bigint): string {
        // payment-channels `open` data: u8 discriminator, then OpenArgs
        // (u64 salt, u64 deposit, ...). Only the deposit prefix matters here.
        const data = new Uint8Array([1, ...getU64Encoder().encode(7n), ...getU64Encoder().encode(deposit)]);
        const message = pipe(
            createTransactionMessage({ version: 0 }),
            m => setTransactionMessageFeePayer(address('11111111111111111111111111111111'), m),
            m =>
                setTransactionMessageLifetimeUsingBlockhash(
                    {
                        blockhash: 'EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N' as Blockhash,
                        lastValidBlockHeight: 1n,
                    },
                    m,
                ),
            m => appendTransactionMessageInstruction({ data, programAddress: PAYMENT_CHANNELS_PROGRAM_ID }, m),
        );
        return getBase64EncodedWireTransaction(compileTransaction(message));
    }

    /**
     * A credential replaying `openTransaction` with JSON amounts that claim
     * `claimed` base units, against an engine whose pending-settlement store
     * holds a broadcast-but-unconfirmed deposit for every open.
     */
    async function pendingOpenReplay(openTransaction: string, claimed: string) {
        const pendingSignature = '5'.repeat(88);
        const config = await configure({
            mpp: { challengeBindingSecret: 'x402-test-secret' },
            network: 'solana_localnet',
            x402: {
                pendingSettlementStore: {
                    delete: async () => undefined,
                    get: async (key: string) => (key.startsWith('upto:deposit:') ? pendingSignature : undefined),
                    set: async () => undefined,
                },
            },
        });
        const upto = new X402Upto(config);
        const [accepted] = await upto.accepts(usd('1.00'));
        const header = encodePaymentSignatureHeader({
            accepted,
            payload: {
                authorizedSigner: config.operator.signer.pubkey,
                channelId: '11111111111111111111111111111111',
                deposit: claimed,
                expiresAt: 4_000_000_000,
                from: '11111111111111111111111111111111',
                maxAmount: claimed,
                nonce: '7',
                openSlot: '314',
                openTransaction,
                validAfter: 0,
            },
            x402Version: 2,
        } as never);
        return { request: new Request('http://localhost/u', { headers: { 'x-payment': header } }), upto };
    }

    // A deposit that broadcast but did not confirm leaves a pending entry the
    // facilitator reconciles before validating anything else. Its key binds
    // the open's bytes, but payload.deposit/maxAmount and the route ceiling
    // sit outside them: the same 0.01 open replayed against a 1.00 route must
    // not be credited a 1.00 ceiling.
    it('refuses a pending open whose signed deposit is below the route ceiling', async () => {
        uptoSettleCalls.length = 0;
        const { request, upto } = await pendingOpenReplay(openWireTransaction(10_000n), '1000000');
        await expect(upto.verifyOpen(request, usd('1.00'))).rejects.toMatchObject({
            code: 'invalid_upto_svm_payload_deposit_not_ceiling',
        });
        expect(uptoSettleCalls).toHaveLength(0);
    });

    it('reconciles a pending open whose signed deposit is the route ceiling', async () => {
        const { request, upto } = await pendingOpenReplay(openWireTransaction(1_000_000n), '1000000');
        uptoSettleCalls.length = 0;
        const verified = await upto.verifyOpen(request, usd('1.00'));
        expect(verified.maxBaseUnits).toBe(1_000_000n);
        expect(uptoSettleCalls).toHaveLength(1);
    });

    it('rejects a payload without a u64 openSlot before any broadcast', async () => {
        const { request, upto } = await verifyOpenRequestFor('not-a-slot');
        await expect(upto.verifyOpen(request, usd('1.00'))).rejects.toThrow(/payload.openSlot must be a u64/);
    });

    // scheme_upto_svm.md §4.2 types openSlot as a number: a numeric slot
    // passes the window check and reaches the facilitator's settle.
    it('accepts a numeric openSlot and hands it to the facilitator', async () => {
        uptoSettleCalls.length = 0;
        const { request, upto } = await verifyOpenRequestFor(314);
        await expect(upto.verifyOpen(request, usd('1.00'))).rejects.toThrow();
        expect(uptoSettleCalls).toHaveLength(1);
        const payload = uptoSettleCalls[0]?.[0] as { payload?: { openSlot?: unknown } } | undefined;
        expect(payload?.payload?.openSlot).toBe(314);
    });

    it('window-checks a numeric openSlot like a decimal one', async () => {
        const { request, upto } = await verifyOpenRequestFor(315);
        await expect(upto.verifyOpen(request, usd('1.00'))).rejects.toThrow(
            /openSlot 315 is ahead of the challenged recentSlot 314/,
        );
    });

    it.each<[unknown, bigint | undefined]>([
        [314, 314n],
        ['314', 314n],
        ['18446744073709551615', 18446744073709551615n],
        ['18446744073709551616', undefined],
        [-1, undefined],
        [1.5, undefined],
        [Number.MAX_SAFE_INTEGER + 1, undefined],
        ['0x10', undefined],
        [undefined, undefined],
    ])('parseOpenSlot(%s) is %s', (value, expected) => {
        expect(parseOpenSlot(value)).toBe(expected);
    });

    it('skips the window check when the recentSlot re-fetch fails (program still enforces it)', async () => {
        const { request, upto } = await verifyOpenRequestFor('315');
        rpcState.fail = true;
        try {
            // The slot bind is skipped; verification proceeds and fails later
            // in the facilitator on the (intentionally minimal) payload —
            // proving no ahead-of-recentSlot rejection fired.
            await expect(upto.verifyOpen(request, usd('1.00'))).rejects.toThrow(/unsupported_payload_type/);
        } finally {
            rpcState.fail = false;
        }
    });
});

describe('Charge meter', () => {
    it('defaults to a zero settlement', () => {
        expect(new Charge(1_000_000n).settledBaseUnits()).toBe(0n);
    });

    it('records the reported amount', () => {
        const charge = new Charge(1_000_000n);
        charge.charge(400_000n);
        expect(charge.settledBaseUnits()).toBe(400_000n);
    });

    it('clamps above the ceiling and floors negatives', () => {
        const overCharge = new Charge(1_000_000n);
        overCharge.charge(2_000_000n);
        expect(overCharge.settledBaseUnits()).toBe(1_000_000n);

        const negative = new Charge(1_000_000n);
        negative.charge(-5);
        expect(negative.settledBaseUnits()).toBe(0n);
    });

    it('accepts a plain number', () => {
        const charge = new Charge(1_000_000n);
        charge.charge(250_000);
        expect(charge.settledBaseUnits()).toBe(250_000n);
    });
});
