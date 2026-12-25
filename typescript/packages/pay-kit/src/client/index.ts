/**
 * `@solana/pay-kit/client` — the client counterpart to {@link import('../paykit.js').createPayKit}.
 *
 * A single config-object factory returns a payment-aware `fetch`: it issues the
 * request, and on a `402` it reads the challenge, pays with the right protocol,
 * and retries — dispatching by the challenge header (x402's `payment-required`
 * vs MPP's `www-authenticate`). The shape mirrors the Rust client's
 * parse-challenge → build-header → retry flow, packaged as one instance like
 * the server's `createPayKit`.
 *
 * Protocols stay invisible to callers: `accept` is the only knob, and one
 * `signer` drives both rails (an `@solana/kit` `KeyPairSigner` satisfies the
 * x402 `ClientSvmSigner` and the MPP client methods).
 */
import type { KeyPairSigner } from '@solana/kit';
import {
    Challenge,
    resolveStablecoinMint,
    selectSolanaChargeChallengeFromResponse,
    serializeSubscriptionAccessCredential,
    solana,
} from '@solana/mpp/client';
import { x402Client, x402HTTPClient } from '@x402/core/client';
import type {
    Network,
    PaymentRequired,
    PaymentRequiredV1,
    PaymentRequirements,
    PaymentRequirementsV1,
} from '@x402/core/types';
import { ExactSvmSchemeV1 } from '@x402/svm/exact/v1/client';
import { UptoSvmScheme } from '@x402/svm/upto/client';
import { NETWORKS as X402_V1_NETWORKS } from '@x402/svm/v1';

import { ConfigurationError } from '../errors.js';
import { PaymentIdentifier } from '../payment-identifier.js';
import type { Protocol } from '../protocol.js';
import { paymentIdentifierExtension, withPaymentIdentifier } from './payment-identifier.js';
import {
    ClientPermissions,
    type PaymentDestination,
    PermissionDeniedError,
    type PermissionRejection,
    type SolanaNetwork,
} from './permissions.js';
import { PayKitExactSvmScheme } from './x402-exact-svm.js';

export * from './permissions.js';

/**
 * The protocols a client answers when `accept` is omitted, in preference
 * order (docs/paykit-interface.md: "order is the advertised preference
 * order"). x402 comes first.
 */
const DEFAULT_ACCEPT: readonly Protocol[] = Object.freeze(['x402', 'mpp'] as const);

/** One 402 being answered: what each rail reads, and the rejections every rail adds to. */
type PaymentAttempt = {
    /** Errors from building a credential, in rail order; nothing was sent for any of them. */
    readonly buildErrors: unknown[];
    readonly origin: string;
    readonly paymentIdentifier: string | undefined;
    readonly probe: Response;
    readonly rejections: PermissionRejection[];
    readonly request: Request;
    readonly resource: string;
};

/** Capture the caller's fetch implementation once for challenge probes and retries. */
const nativeFetch: typeof fetch = globalThis.fetch.bind(globalThis);

/** One x402 offer; a legacy v1 offer carries `maxAmountRequired` in place of `amount`. */
export type X402PaymentOffer = {
    amount: string;
    asset: string;
    extra: Record<string, unknown>;
    maxTimeoutSeconds: number;
    network: `${string}:${string}`;
    payTo: string;
    scheme: string;
};

/**
 * Called with the x402 offer about to be paid. The shape is `@x402/core`'s
 * `BeforePaymentCreationHook`, declared here because the published types must
 * not import the bundled `@x402/core`.
 */
export type BeforeX402PaymentCreationHook = (context: {
    paymentRequired: {
        accepts: X402PaymentOffer[];
        error?: string;
        extensions?: Record<string, unknown>;
        resource: { description?: string; mimeType?: string; url: string };
        x402Version: number;
    };
    selectedRequirements: X402PaymentOffer;
}) => Promise<{ abort: true; reason: string } | void>;

/** Options for {@link createPayKitClient}. */
export type PayKitClientOptions = {
    /**
     * Protocols the client will pay with, in preference order. When a server
     * offers more than one, the first that can be paid is used; the next is
     * tried only when the earlier one's offer is absent, denied by
     * `permissions` or cannot be built, never after a credential was sent.
     * Defaults to `['x402', 'mpp']`; pass `['mpp', 'x402']` to prefer MPP.
     */
    readonly accept?: readonly Protocol[];
    /**
     * Highest Solana transaction message version the signer can sign.
     * Payments build the highest version the server advertises up to this
     * one; set `0` for a signer (such as a wallet) that cannot sign version 1.
     * Defaults to `1`. Applies to x402 `exact` and `upto` and to MPP `charge`.
     */
    readonly maxTransactionVersion?: 0 | 1;
    /** Solana cluster used to pin default permissions. Defaults to `mainnet`. */
    readonly network?: SolanaNetwork;
    /**
     * Called before x402 creates or signs a payment. Return
     * `{ abort: true, reason }` to refuse. A refusal, or an error thrown by the
     * hook, rejects the request: MPP is not tried instead. MPP payments do not
     * call this hook; pass `accept: ['x402']` when every payment must.
     */
    readonly onBeforeX402PaymentCreation?: BeforeX402PaymentCreationHook;
    /** Progress callback, forwarded to the MPP charge/subscription methods. */
    readonly onProgress?: (event: unknown) => void;
    /** Payment permissions. Pass `false` to allow every supported payment. */
    readonly permissions?: ClientPermissions | false;
    /** RPC endpoint used to build payments (sign transfers, open channels). */
    readonly rpcUrl: string;
    /** The payer signer — drives both x402 and MPP. */
    readonly signer: KeyPairSigner;
};

/** Per-request options for {@link PayKitClient.fetch}. */
export type PayKitFetchOptions = {
    /**
     * The x402 `payment-identifier` id to send (x402
     * specs/extensions/payment_identifier.md): 16-128 characters of
     * `[A-Za-z0-9_-]`. Reuse one id to retry the same logical payment
     * idempotently. Sent only when the server advertises the extension, and
     * never in place of an id the server declared itself. Without it the
     * client generates a fresh `pay_` id when the server requires one.
     */
    readonly paymentIdentifier?: string;
    /** Pay with this protocol only, even when the server offers more than one (e.g. `'mpp'`); otherwise the `accept` order applies, x402 first by default. */
    readonly protocol?: Protocol;
};

/** The PayKit client instance: a payment-aware `fetch`. */
export type PayKitClient = {
    /**
     * Like `fetch`, but transparently settles a `402`: reads the challenge,
     * pays with the matching protocol, and retries. Non-402 responses pass
     * through untouched. When the server offers more than one protocol, the
     * client's `accept` order decides (x402 first by default); pass a
     * `protocol` (or {@link PayKitFetchOptions}) to force one (e.g. `'mpp'`).
     * x402 is answered in the version
     * the server challenges with: a v2 `PAYMENT-REQUIRED` header gets a
     * `PAYMENT-SIGNATURE`, a legacy v1 JSON body (`x402Version: 1`) an
     * `X-PAYMENT` header.
     */
    readonly fetch: (
        input: RequestInfo | URL,
        init?: RequestInit,
        options?: PayKitFetchOptions | Protocol,
    ) => Promise<Response>;
};

/** Fluent builder for {@link PayKitClient}. */
export class PayKitClientBuilder {
    #accept: readonly Protocol[] | undefined;
    #network: SolanaNetwork = 'mainnet';
    #onProgress: ((event: unknown) => void) | undefined;
    #permissions: ClientPermissions | false | undefined;
    #rpcUrl: string | undefined;
    #signer: KeyPairSigner | undefined;
    #maxTransactionVersion: 0 | 1 | undefined;

    /** Set the payer signer. */
    signer(signer: KeyPairSigner): this {
        this.#signer = signer;
        return this;
    }

    /** Set the Solana RPC URL. */
    rpcUrl(rpcUrl: string): this {
        this.#rpcUrl = rpcUrl;
        return this;
    }

    /** Set the Solana cluster. Defaults to `mainnet`. */
    network(network: SolanaNetwork): this {
        this.#network = network;
        return this;
    }

    /** Restrict the protocols this client may answer, in preference order; see {@link PayKitClientOptions.accept}. */
    accept(protocols: readonly Protocol[]): this {
        this.#accept = protocols;
        return this;
    }

    /** Replace the default permission policy. */
    permissions(permissions: ClientPermissions | false): this {
        this.#permissions = permissions;
        return this;
    }

    /** Set the highest transaction version the signer can sign; see {@link PayKitClientOptions.maxTransactionVersion}. */
    maxTransactionVersion(version: 0 | 1): this {
        this.#maxTransactionVersion = version;
        return this;
    }

    /** Set a payment progress callback. */
    onProgress(callback: (event: unknown) => void): this {
        this.#onProgress = callback;
        return this;
    }

    /** Validate the configuration and build the payment client. */
    build(): Promise<PayKitClient> {
        if (!this.#signer) throw new ConfigurationError('PayKitClient requires a signer');
        if (!this.#rpcUrl) throw new ConfigurationError('PayKitClient requires an RPC URL');
        return createPayKitClient({
            accept: this.#accept,
            maxTransactionVersion: this.#maxTransactionVersion,
            network: this.#network,
            onProgress: this.#onProgress,
            permissions: this.#permissions,
            rpcUrl: this.#rpcUrl,
            signer: this.#signer,
        });
    }
}

/** Builder entry point matching the Rust `PayKitClient::builder()` API. */
export const PayKitClient = Object.freeze({
    builder: (): PayKitClientBuilder => new PayKitClientBuilder(),
});

/** Parse the `intent` from an MPP `www-authenticate` challenge value. */
function mppIntent(header: string | null): string | undefined {
    return header?.match(/intent="([^"]+)"/)?.[1];
}

function withHeader(request: Request, name: string, value: string): Request {
    const headers = new Headers(request.headers);
    headers.set(name, value);
    return new Request(request.clone(), { headers });
}

/**
 * Sends the single paid retry of an MPP credential. Callers invoke it outside
 * any `try`: once the credential leaves the client the server may settle it
 * even if the response is lost, so whatever this throws must reach the caller
 * and never fall back to paying over x402.
 */
async function sendPaid(request: Request, authorization: string): Promise<Response> {
    return await nativeFetch(withHeader(request, 'Authorization', authorization));
}

/**
 * Creates a PayKit client: a `fetch` that pays `402`s over x402 or MPP,
 * dispatched by the server's challenge. The client counterpart to
 * {@link import('../paykit.js').createPayKit}.
 *
 * @example
 * ```ts
 * const client = await createPayKitClient({ signer, rpcUrl, accept: ['x402', 'mpp'] });
 * const res = await client.fetch('/x402/joke');
 * ```
 *
 * @param options - Signer, RPC, accepted protocols, optional progress callback
 * @returns The client instance
 */
export function createPayKitClient(options: PayKitClientOptions): Promise<PayKitClient> {
    const accept = options.accept ?? DEFAULT_ACCEPT;
    if (accept.length === 0) throw new ConfigurationError('PayKitClient must accept at least one protocol');
    if (new Set(accept).size !== accept.length || accept.some(rail => rail !== 'x402' && rail !== 'mpp')) {
        throw new ConfigurationError(`accept must list x402 and/or mpp once each, got ${JSON.stringify(accept)}`);
    }
    const acceptsX402 = accept.includes('x402');
    const onProgress = options.onProgress;
    const network = options.network ?? 'mainnet';
    const permissions =
        options.permissions === false
            ? ClientPermissions.unrestricted()
            : (options.permissions ?? ClientPermissions.builder().onlyNetwork(network).build());

    // x402: one client with the SVM `exact` + `upto` schemes; the HTTP helper
    // turns a parsed 402 into the payment header(s) to retry with. The schemes
    // are pinned to `rpcUrl` — otherwise they derive their RPC from the
    // challenge's network (which for localnet is tagged as devnet's CAIP-2),
    // building a transfer with a blockhash the settlement RPC would reject.
    const maxTransactionVersion = options.maxTransactionVersion ?? 1;
    if (maxTransactionVersion !== 0 && maxTransactionVersion !== 1) {
        throw new ConfigurationError(`maxTransactionVersion must be 0 or 1, got ${String(maxTransactionVersion)}`);
    }
    let http: x402HTTPClient | undefined;
    if (acceptsX402) {
        const svm = {
            rpcUrl: options.rpcUrl,
            transactionVersions: maxTransactionVersion === 0 ? ([0] as const) : ([0, 1] as const),
        };
        const client = new x402Client();
        // PayKit's protocol-neutral permissions are the source of truth. Avoid
        // applying @x402/core's separate defaults after they have authorized a
        // challenge (including when callers explicitly choose unrestricted).
        client.setSpendControls(false);
        // pay-kit's own exact builder: it enforces the split asset (§5.1) and
        // confirms ATA token state before omitting a creation (§5.4).
        client.register('solana:*' as Network, new PayKitExactSvmScheme(options.signer, svm));
        client.register('solana:*' as Network, new UptoSvmScheme(options.signer, svm));
        // Legacy x402 v1 (x402-specification-v1.md): `exact` only, on the
        // plain network names (`solana`, `solana-devnet`, `solana-testnet`).
        const exactV1 = new ExactSvmSchemeV1(options.signer, svm);
        for (const v1Network of X402_V1_NETWORKS) client.registerV1(v1Network as Network, exactV1);
        client.registerExtension(paymentIdentifierExtension);
        const beforePayment = options.onBeforeX402PaymentCreation;
        if (beforePayment) {
            client.onBeforePaymentCreation(async context => {
                const result = await Promise.resolve(context)
                    .then(beforePayment)
                    .catch((error: unknown) => {
                        throw new X402HookRefusal(error);
                    });
                if (result && 'abort' in result && result.abort) {
                    throw new X402HookRefusal(new Error(`Payment creation aborted: ${result.reason}`));
                }
                return result;
            });
        }
        http = new x402HTTPClient(client);
    }

    // MPP charge + subscription credentials are built from the challenge we
    // already authorized, then the original request is retried directly.
    const subscriptionCredentials = new Map<string, string>();
    const forward = onProgress ? (event: unknown) => onProgress(event) : undefined;

    async function payFetch(
        input: RequestInfo | URL,
        init?: RequestInit,
        fetchOptions?: PayKitFetchOptions | Protocol,
    ): Promise<Response> {
        const { paymentIdentifier, protocol } =
            typeof fetchOptions === 'string'
                ? { paymentIdentifier: undefined, protocol: fetchOptions }
                : (fetchOptions ?? {});
        if (paymentIdentifier !== undefined && !PaymentIdentifier.parse(paymentIdentifier)) {
            throw new ConfigurationError('paymentIdentifier must be 16-128 characters of [A-Za-z0-9_-]');
        }
        // Keep one pristine request and send clones so a POST body can be
        // replayed exactly once after the 402 challenge.
        const request = new Request(input, init);
        const resource = request.url;
        const subscriptionCredential = subscriptionCredentials.get(resource);
        const probe = subscriptionCredential
            ? await nativeFetch(withHeader(request, 'Authorization', subscriptionCredential))
            : await nativeFetch(request.clone());
        if (probe.status !== 402) return probe;
        if (probe.redirected) {
            throw new PermissionDeniedError([
                {
                    code: 'invalid_challenge_terms',
                    message: 'Refusing to pay a 402 reached through an HTTP redirect',
                },
            ]);
        }

        const attempt: PaymentAttempt = {
            buildErrors: [],
            origin: new URL(probe.url || resource).origin,
            paymentIdentifier,
            probe,
            rejections: [],
            request,
            resource,
        };
        // `accept` is the preference order (x402 first by default); a
        // per-request `protocol` narrows it to that one rail. A rail whose
        // offer is absent, denied by permissions or cannot be built yields
        // `undefined` before anything is sent, so the next rail may answer.
        // Once a rail sends its credential, its response is final (RULINGS
        // PAY1): the loop returns it and never tries another rail.
        const order = protocol === undefined ? accept : accept.filter(rail => rail === protocol);
        for (const rail of order) {
            const paid = rail === 'x402' ? await payX402(attempt) : await payMpp(attempt);
            if (paid !== undefined) return paid;
        }

        if (attempt.rejections.length > 0) throw new PermissionDeniedError(attempt.rejections);
        if (attempt.buildErrors.length > 0) throw attempt.buildErrors[0];

        return probe;
    }

    /**
     * Answers the 402 over MPP `charge` or `subscription`, or returns
     * `undefined` without sending when the challenge is absent, denied or
     * not buildable. A `session` challenge throws: it needs the streaming
     * client.
     */
    async function payMpp(attempt: PaymentAttempt): Promise<Response | undefined> {
        const { origin, probe, request } = attempt;
        const header = probe.headers.get('www-authenticate');
        if (!header) return undefined;
        const intent = mppIntent(header);
        if (intent === 'session') {
            throw new ConfigurationError(
                'Session payments are streaming; use the dedicated session client (createSessionFetch), not client.fetch.',
            );
        }
        const challenge = selectSolanaChargeChallengeFromResponse(probe);
        if (challenge) {
            const challengeNetwork = normalizeNetwork(challenge.request.methodDetails.network ?? 'mainnet', network);
            const mint = resolveStablecoinMint(challenge.request.currency, challengeNetwork);
            if (!mint) return undefined;
            let authorizationHeader: string | undefined;
            try {
                const amount = challengeAmount(challenge.request.amount);
                const authorization = permissions.authorize({
                    amount,
                    destinations: chargeDestinations(
                        challenge.request.recipient,
                        amount,
                        challenge.request.methodDetails.splits,
                    ),
                    mint,
                    network: challengeNetwork,
                    origin,
                });
                const method = solana.charge({
                    expectedNetwork: challengeNetwork,
                    maxAmount: authorization.maxAmountAtomic,
                    maxTransactionVersion,
                    onProgress: forward,
                    rpcUrl: options.rpcUrl,
                    signer: options.signer,
                });
                authorizationHeader = await method.createCredential({ challenge });
            } catch (error) {
                recordUnpaid(attempt, error);
            }
            if (authorizationHeader === undefined) return undefined;
            return await sendPaid(request, authorizationHeader);
        }
        return intent === 'subscription' ? await payMppSubscription(attempt) : undefined;
    }

    /** The `subscription` half of {@link payMpp}: same contract. */
    async function payMppSubscription(attempt: PaymentAttempt): Promise<Response | undefined> {
        const { origin, probe, request, resource } = attempt;
        const subscriptionChallenge = Challenge.fromResponseList(probe).find(
            candidate => candidate.method === 'solana' && candidate.intent === 'subscription',
        );
        const subscriptionTerms = subscriptionRequest(subscriptionChallenge?.request);
        if (!subscriptionChallenge || !subscriptionTerms) return undefined;
        let authorizationHeader: string | undefined;
        try {
            const challengeNetwork = normalizeNetwork(subscriptionTerms.methodDetails.network ?? 'mainnet', network);
            const amount = challengeAmount(subscriptionTerms.amount);
            permissions.authorize({
                amount,
                destinations: [{ amount, recipient: subscriptionTerms.recipient }],
                mint: subscriptionTerms.currency,
                network: challengeNetwork,
                origin,
            });
            const method = solana.subscription({
                onAuthentication: access => {
                    subscriptionCredentials.set(resource, serializeSubscriptionAccessCredential(access));
                },
                onProgress: forward,
                rpcUrl: options.rpcUrl,
                signer: options.signer,
            });
            authorizationHeader = await method.createCredential({
                challenge: subscriptionChallenge as never,
            });
        } catch (error) {
            recordUnpaid(attempt, error);
        }
        if (authorizationHeader === undefined) return undefined;
        return await sendPaid(request, authorizationHeader);
    }

    /**
     * Answers the 402 over x402 (`exact`/`upto`, v2 or legacy v1), or returns
     * `undefined` without sending when there is no x402 challenge or every
     * requirement is denied by permissions.
     */
    async function payX402(attempt: PaymentAttempt): Promise<Response | undefined> {
        const { origin, paymentIdentifier, probe, rejections, request } = attempt;
        if (!http) return undefined;
        const required = await x402PaymentRequired(http, probe);
        if (!required) return undefined;
        // Parse the challenge → build + sign the payment → encode the
        // `PAYMENT-SIGNATURE` (v2) or `X-PAYMENT` (v1) header → retry.
        // (`handlePaymentRequired` is only a pre-payment hook dispatcher;
        // the payload is built explicitly.) Emit the same progress
        // vocabulary as the MPP path so callers get a uniform flow
        // (challenge → signing → paying → paid) on both rails.
        const permitted: (PaymentRequirements | PaymentRequirementsV1)[] = [];
        for (const requirement of required.accepts ?? []) {
            // An `exact` offer without the required `extra.feePayer` (RULINGS
            // S1) names no sponsor to co-sign and broadcast it, so a
            // self-paid transaction would reach a server that cannot settle
            // it. Refuse it before anything is signed; the next offer or rail
            // may answer.
            if (!namesExactSponsor(requirement)) {
                rejections.push({
                    code: 'invalid_challenge_terms',
                    message: 'x402 exact offer is missing the required extra.feePayer',
                });
                continue;
            }
            try {
                const amount = challengeAmount(requirementAmount(requirement));
                permissions.authorize({
                    amount,
                    destinations: x402Destinations(requirement, amount, options.signer.address),
                    mint: requirement.asset,
                    network: normalizeNetwork(requirement.network, network),
                    origin,
                });
                permitted.push(requirement);
            } catch (error) {
                recordUnpaid(attempt, error);
            }
        }
        if (permitted.length === 0) return undefined;
        const permittedRequired = { ...required, accepts: permitted } as PaymentRequired;
        const requirement = permitted[0];
        // Decimals are intentionally omitted: the x402 requirement carries
        // only the asset address, not its precision. Hardcoding 6 would
        // misreport non-6-decimal assets, so leave it to the consumer to
        // resolve from asset metadata.
        onProgress?.({
            amount: requirement && requirementAmount(requirement),
            currency: requirement?.asset,
            recipient: requirement?.payTo,
            type: 'challenge',
        });
        onProgress?.({ type: 'signing' });
        let payHeaders: Record<string, string>;
        try {
            const created = await http.createPaymentPayload(permittedRequired);
            // A caller-chosen id replaces the one the extension generated
            // (x402 v1 has no extensions, so this is a v2-only no-op there).
            const payload =
                paymentIdentifier === undefined
                    ? created
                    : withPaymentIdentifier(created, permittedRequired, paymentIdentifier);
            payHeaders = http.encodePaymentSignatureHeader(payload);
        } catch (error) {
            // The caller refused this payment, so no other rail may make it.
            if (error instanceof X402HookRefusal) throw error.cause;
            // Nothing was sent: the next rail may answer (RULINGS PAY1).
            recordUnpaid(attempt, error);
            return undefined;
        }
        const headers = new Headers(request.headers);
        for (const [name, value] of Object.entries(payHeaders)) headers.set(name, value);
        onProgress?.({ type: 'paying' });
        const response = await nativeFetch(new Request(request.clone(), { headers }));
        if (response.ok) {
            try {
                const settle = http.getPaymentSettleResponse(name => response.headers.get(name));
                onProgress?.({ signature: settle.transaction ?? '', type: 'paid' });
            } catch {
                // No settle response to surface; the flow rests at "broadcast".
            }
        }
        return response;
    }

    return Promise.resolve({ fetch: payFetch });
}

/** Carries a refusal by the caller's x402 hook past the rail fallback; `cause` is what the caller sees. */
class X402HookRefusal extends Error {
    constructor(cause: unknown) {
        super('x402 payment refused by onBeforeX402PaymentCreation', { cause });
    }
}

/**
 * The x402 challenge of a `402`: the v2 `PAYMENT-REQUIRED` header, else a
 * legacy v1 JSON body (`x402Version: 1`, x402-specification-v1.md §5.1).
 * `undefined` when the response carries neither.
 */
async function x402PaymentRequired(
    http: x402HTTPClient,
    probe: Response,
): Promise<PaymentRequired | PaymentRequiredV1 | undefined> {
    if (probe.headers.get('payment-required')) {
        return http.getPaymentRequiredResponse(name => probe.headers.get(name));
    }
    let body: unknown;
    try {
        body = await probe.clone().json();
    } catch {
        return undefined;
    }
    if (body === null || typeof body !== 'object' || (body as { x402Version?: unknown }).x402Version !== 1) {
        return undefined;
    }
    return http.getPaymentRequiredResponse(() => null, body) as unknown as PaymentRequiredV1;
}

/**
 * Records why a rail produced no credential. Called only around building and
 * signing, never around the paid send: a permission denial joins the
 * rejections, any other error is kept so the caller sees it when no later
 * rail pays.
 */
function recordUnpaid(attempt: PaymentAttempt, error: unknown): void {
    if (error instanceof PermissionDeniedError) {
        attempt.rejections.push(...error.rejections);
    } else {
        attempt.buildErrors.push(error);
    }
}

/**
 * False for an `exact` requirement without the `extra.feePayer` the SVM
 * scheme requires; other schemes carry their own required fields.
 */
function namesExactSponsor(requirement: PaymentRequirements | PaymentRequirementsV1): boolean {
    if (requirement.scheme !== 'exact') return true;
    const feePayer: unknown = requirement.extra?.feePayer;
    return typeof feePayer === 'string' && feePayer !== '';
}

/** The amount an x402 requirement asks for: v2 `amount`, v1 `maxAmountRequired`. */
function requirementAmount(requirement: PaymentRequirements | PaymentRequirementsV1): string {
    return 'maxAmountRequired' in requirement ? requirement.maxAmountRequired : requirement.amount;
}

function normalizeNetwork(value: string, configured: SolanaNetwork): SolanaNetwork {
    // x402 v1 names the cluster plainly: `solana` (mainnet), `solana-devnet`.
    if (
        value === 'mainnet' ||
        value === 'mainnet-beta' ||
        value === 'solana' ||
        value === 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'
    ) {
        return 'mainnet';
    }
    if (value === 'localnet') return 'localnet';
    if (value === 'devnet' || value === 'solana-devnet' || value === 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1') {
        return configured === 'localnet' ? 'localnet' : 'devnet';
    }
    throw new PermissionDeniedError([
        { code: 'invalid_challenge_terms', message: `Unsupported Solana network: ${value}` },
    ]);
}

function challengeAmount(value: string): bigint {
    if (!/^\d+$/.test(value)) {
        throw new PermissionDeniedError([
            { code: 'invalid_challenge_terms', message: `Invalid payment amount: ${JSON.stringify(value)}` },
        ]);
    }
    return BigInt(value);
}

function x402Destinations(
    requirement: PaymentRequirements | PaymentRequirementsV1,
    amount: bigint,
    wallet: string,
): PaymentDestination[] {
    const raw: unknown = requirement.extra?.splits ?? [];
    const invalid = () =>
        new PermissionDeniedError([{ code: 'invalid_challenge_terms', message: 'Invalid x402 split terms' }]);
    // Solana token instructions encode amounts as unsigned 64-bit integers.
    const amountMax = (1n << 64n) - 1n;
    if (amount > amountMax) throw invalid();
    // Exact SVM permits at most eight additional payment legs.
    if (!Array.isArray(raw) || raw.length > 8) throw invalid();
    if (
        requirement.extra?.feePayer === wallet &&
        (requirement.extra.ataCreationRequired === true ||
            raw.some(
                (entry: unknown) =>
                    typeof entry === 'object' &&
                    entry !== null &&
                    'ataCreationRequired' in entry &&
                    entry.ataCreationRequired === true,
            ))
    ) {
        throw new PermissionDeniedError([
            {
                code: 'invalid_challenge_terms',
                message: 'invalid_exact_svm_splits_invalid: payer-funded ATA creation is not authorized',
            },
        ]);
    }
    const splits = raw.map((value: unknown) => {
        if (typeof value !== 'object' || value === null) throw invalid();
        if (!('payTo' in value) || typeof value.payTo !== 'string') throw invalid();
        if (!('amount' in value) || typeof value.amount !== 'string') throw invalid();
        if (!/^[1-9][0-9]*$/.test(value.amount) || BigInt(value.amount) > amountMax) throw invalid();
        return { amount: value.amount, recipient: value.payTo };
    });
    return chargeDestinations(requirement.payTo, amount, splits);
}

/**
 * Every transfer leg of an MPP charge, as the charge builder pays it: the
 * primary `recipient` receives `amount` minus the splits, then each
 * `methodDetails.splits` entry in order.
 */
function chargeDestinations(
    recipient: string,
    amount: bigint,
    splits: readonly { amount: string; recipient: string }[] | undefined,
): PaymentDestination[] {
    const legs = (splits ?? []).map(split => ({ amount: challengeAmount(split.amount), recipient: split.recipient }));
    const primary = legs.reduce((rest, leg) => rest - leg.amount, amount);
    if (primary <= 0n) {
        throw new PermissionDeniedError([
            {
                code: 'invalid_challenge_terms',
                message: 'split_remainder_not_positive: payment splits consume the entire amount or exceed it',
            },
        ]);
    }
    return [{ amount: primary, recipient }, ...legs];
}

function subscriptionRequest(
    value: unknown,
): { amount: string; currency: string; methodDetails: { network?: string }; recipient: string } | undefined {
    if (!value || typeof value !== 'object') return undefined;
    const request = value as Record<string, unknown>;
    if (typeof request.amount !== 'string' || typeof request.currency !== 'string') return undefined;
    if (typeof request.recipient !== 'string') return undefined;
    if (!request.methodDetails || typeof request.methodDetails !== 'object') return undefined;
    const methodDetails = request.methodDetails as Record<string, unknown>;
    if (methodDetails.network !== undefined && typeof methodDetails.network !== 'string') return undefined;
    return {
        amount: request.amount,
        currency: request.currency,
        methodDetails: { network: methodDetails.network },
        recipient: request.recipient,
    };
}
