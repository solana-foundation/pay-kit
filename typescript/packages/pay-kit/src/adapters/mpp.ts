import { resolveStablecoinMint, SUBSCRIPTIONS_PROGRAM, TOKEN_PROGRAM } from '@solana/mpp';
import { Mppx, solana } from '@solana/mpp/server';
import { Receipt } from 'mppx';

import type { ProtocolAdapter } from '../adapter.js';
import type { AcceptsEntry } from '../challenge.js';
import { requireMint, resolveCoin } from '../coin.js';
import type { PayKitConfig } from '../config.js';
import { InvalidProofError, SettlementInProgressError } from '../errors.js';
import type { Gate } from '../gate.js';
import type { Payment } from '../payment.js';
import { caip2, toSolanaNetwork } from '../protocol.js';

/** Settlement header mirrored by every PayKit SDK. */
const SETTLEMENT_SIGNATURE_HEADER = 'x-payment-settlement-signature';

type ChargeResult =
    | { readonly challenge: Response; readonly status: 402 }
    | { readonly status: 200; readonly withReceipt: (response: Response) => Response };
type ChargeHandler = (request: Request) => Promise<ChargeResult>;

type Split = { readonly amount: string; readonly memo?: string; readonly recipient: string };

function splitsFor(gate: Gate): readonly Split[] {
    return gate.fees.map(fee => ({
        amount: fee.price.baseUnits().toString(),
        recipient: fee.recipient,
        ...(fee.memo ? { memo: fee.memo } : {}),
    }));
}

/**
 * The on-wire `amount` is the customer's total; the charge verifier carves
 * the splits out of it (`primary = amount − Σsplits`). With all fees lowered
 * to splits, `payTo` nets `gate.amount − Σwithin` — exactly `gate.payout()`.
 */
function totalAmount(gate: Gate): bigint {
    return gate.total().baseUnits();
}

/** The MPP scheme a gate settles through: `subscription` for recurring gates, else `charge`. */
function schemeFor(gate: Gate): 'charge' | 'subscription' {
    return gate.kind === 'subscription' ? 'subscription' : 'charge';
}

/**
 * The MPP protocol adapter: wraps `@solana/mpp`'s charge method behind the
 * PayKit {@link ProtocolAdapter} contract. One Mppx handler is created per
 * distinct (recipient, splits) shape and cached.
 */
export function createMppAdapter(config: PayKitConfig): ProtocolAdapter {
    const network = toSolanaNetwork(config.network);
    const handlers = new Map<string, ChargeHandler>();
    // Dynamic gates create distinct methods, but a payment is single-use across
    // all of them (and across protocols: x402 claims the same ledger).
    // Distributed deployments must supply a shared atomic store.
    const replayStore = config.replayStore;

    function handlerFor(gate: Gate): ChargeHandler {
        const coin = resolveCoin(gate.amount, config.stablecoins);
        const mint = requireMint(coin, resolveStablecoinMint(coin, network), config.network);
        const splits = splitsFor(gate);
        // Key on every field a built handler captures, so gates differing only
        // in amount, description, or externalId get distinct handlers.
        const key = JSON.stringify([
            gate.kind,
            gate.payTo,
            mint,
            splits,
            gate.subscription ?? null,
            totalAmount(gate).toString(),
            gate.description ?? null,
            gate.externalId ?? null,
        ]);
        let handler = handlers.get(key);
        if (!handler) {
            const signer = config.operator.feePayer ? { signer: config.operator.signer.signer } : {};
            if (gate.subscription) {
                const { periodCount, periodUnit, planId, puller } = gate.subscription;
                const mppx = Mppx.create({
                    methods: [
                        solana.subscription({
                            decimals: 6,
                            mint,
                            network,
                            periodCount,
                            periodUnit,
                            planId,
                            puller,
                            realm: config.mpp.realm,
                            recipient: gate.payTo,
                            rpcUrl: config.rpcUrl,
                            secretKey: config.mpp.challengeBindingSecret,
                            subscriptionProgram: SUBSCRIPTIONS_PROGRAM,
                            tokenProgram: TOKEN_PROGRAM,
                            ...signer,
                        }),
                    ],
                    realm: config.mpp.realm,
                    secretKey: config.mpp.challengeBindingSecret,
                });
                handler = request =>
                    mppx.subscription({
                        amount: totalAmount(gate).toString(),
                        currency: mint,
                        methodDetails: {
                            decimals: 6,
                            mint,
                            network,
                            planAddress: planId,
                            puller,
                            subscriptionProgram: SUBSCRIPTIONS_PROGRAM,
                            tokenProgram: TOKEN_PROGRAM,
                        },
                        periodCount: String(periodCount),
                        periodUnit,
                        recipient: gate.payTo,
                        ...(gate.description ? { description: gate.description } : {}),
                        ...(gate.externalId ? { externalId: gate.externalId } : {}),
                    })(request);
            } else {
                const mppx = Mppx.create({
                    methods: [
                        solana.charge({
                            acceptPushMode: config.mpp.acceptPushMode,
                            currency: mint,
                            decimals: 6,
                            ...(config.mpp.html ? { html: true } : {}),
                            network,
                            recipient: gate.payTo,
                            recoverExpired: true,
                            rpcUrl: config.rpcUrl,
                            ...signer,
                            ...(splits.length > 0 ? { splits: [...splits] } : {}),
                            store: replayStore,
                        }),
                    ],
                    realm: config.mpp.realm,
                    secretKey: config.mpp.challengeBindingSecret,
                });
                handler = request => mppx.charge(optionsFor(gate))(request);
            }
            handlers.set(key, handler);
        }
        return handler;
    }

    function optionsFor(gate: Gate) {
        return {
            amount: totalAmount(gate).toString(),
            ...(gate.description ? { description: gate.description } : {}),
            ...(gate.externalId ? { externalId: gate.externalId } : {}),
            ...(config.mpp.expiresIn > 0
                ? { expires: new Date(Date.now() + config.mpp.expiresIn * 1000).toISOString() }
                : {}),
        };
    }

    /**
     * The 402 for `gate`. The handler that builds it also verifies and settles
     * any credential on its input, so it only ever sees the request without one:
     * a refused payment must not be charged by the answer that refuses it.
     */
    async function challengeFor(gate: Gate, request: Request): Promise<Response | undefined> {
        const headers = new Headers(request.headers);
        headers.delete('authorization');
        const result = await handlerFor(gate)(new Request(request.url, { headers, method: request.method }));
        return result.status === 402 ? result.challenge : undefined;
    }

    return {
        acceptsEntry(gate: Gate): Promise<AcceptsEntry> {
            const coin = resolveCoin(gate.amount, config.stablecoins);
            const splits = splitsFor(gate);
            return Promise.resolve({
                amount: totalAmount(gate).toString(),
                currency: coin,
                network: caip2(config.network),
                payTo: gate.payTo,
                protocol: 'mpp',
                realm: config.mpp.realm,
                scheme: schemeFor(gate),
                ...(splits.length > 0 ? { splits } : {}),
                ...(gate.subscription ? { planId: gate.subscription.planId } : {}),
            });
        },

        async challengeHeaders(gate: Gate, request: Request): Promise<Readonly<Record<string, string>>> {
            const challenge = await challengeFor(gate, request);
            const wwwAuthenticate = challenge?.headers.get('www-authenticate');
            return wwwAuthenticate ? { 'www-authenticate': wwwAuthenticate } : {};
        },

        detect(request: Request): boolean {
            return request.headers.get('authorization')?.toLowerCase().startsWith('payment ') ?? false;
        },

        protocol: 'mpp',

        // The mppx charge method (with `html: true`) content-negotiates the 402:
        // `challengeFor` returns the interactive HTML payment page for browsers
        // (`Accept: text/html`) and the service-worker script for the
        // `?__mppx_worker` request — each with its own status (402 / 200). Hand
        // that Response back for pay-kit to send.
        async respond(gate: Gate, request: Request): Promise<Response | undefined> {
            if (!config.mpp.html) return undefined;
            const response = await challengeFor(gate, request);
            if (!response) return undefined;
            // The service worker is served from the resource's sub-path (e.g.
            // /api/v1/x?__mppx_worker) but the page registers it at scope "/".
            // Browsers reject that broader scope unless the worker response
            // carries `Service-Worker-Allowed: /` — mppx doesn't set it, so add
            // it here (otherwise registration throws and the payment flow stalls).
            const url = new URL(request.url);
            if (url.searchParams.has('__mppx_worker') || url.searchParams.has('__mpp_worker')) {
                const headers = new Headers(response.headers);
                headers.set('Service-Worker-Allowed', '/');
                return new Response(response.body, { headers, status: response.status });
            }
            return response;
        },

        scheme: 'charge',

        async verifyAndSettle(gate: Gate, request: Request): Promise<Payment> {
            // JSON, whatever the client accepts: `problemOf` reads the reason
            // from the refusal, and the HTML page does not carry it.
            const headers = new Headers(request.headers);
            headers.set('accept', 'application/json');
            const result = await handlerFor(gate)(new Request(request.url, { headers, method: request.method }));
            if (result.status === 402) {
                const problem = await problemOf(result.challenge);
                if (result.challenge.status === 409) throw new SettlementInProgressError(problem[1]);
                throw new InvalidProofError(...problem);
            }
            const sealed = result.withReceipt(new Response(null));
            const receiptHeader = sealed.headers.get('payment-receipt');
            const receipt = receiptHeader ? Receipt.deserialize(receiptHeader) : undefined;
            const transaction = receipt?.reference ?? '';
            return {
                gateName: gate.name,
                payer: undefined,
                protocol: 'mpp',
                raw: request.headers.get('authorization') ?? undefined,
                scheme: schemeFor(gate),
                settlementHeaders: {
                    ...(receiptHeader ? { 'payment-receipt': receiptHeader } : {}),
                    ...(transaction ? { [SETTLEMENT_SIGNATURE_HEADER]: transaction } : {}),
                },
                transaction,
            };
        },
    };
}

/** Extracts a canonical (code, detail) pair from an mppx problem-details 402. */
async function problemOf(challenge: Response): Promise<[string, string | undefined]> {
    try {
        const body: unknown = await challenge.clone().json();
        if (typeof body === 'object' && body !== null) {
            const problem = body as { code?: unknown; detail?: unknown; title?: unknown };
            const code = typeof problem.code === 'string' ? problem.code : 'invalid_proof';
            const detail =
                typeof problem.detail === 'string'
                    ? problem.detail
                    : typeof problem.title === 'string'
                      ? problem.title
                      : undefined;
            return [code, detail];
        }
    } catch {
        // Non-JSON challenge body; fall through to the generic code.
    }
    return ['invalid_proof', undefined];
}
