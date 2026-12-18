import type { z } from 'mppx';
import { Challenge } from 'mppx';

import { normalizeNetwork, resolveStablecoinMint } from '../constants.js';
import { charge as chargeMethod, session as sessionMethod } from '../Methods.js';

/** The MPP authentication scheme token, lowercased for comparison. */
const PAYMENT_SCHEME = 'payment';

/** A typed Solana charge challenge accepted by the MPP client. */
export type SolanaChargeChallenge = Challenge.Challenge<
    z.output<typeof chargeMethod.schema.request>,
    typeof chargeMethod.intent,
    typeof chargeMethod.name
>;

/** A typed Solana session challenge accepted by the MPP client. */
export type SolanaSessionChallenge = Challenge.Challenge<
    z.output<typeof sessionMethod.schema.request>,
    typeof sessionMethod.intent,
    typeof sessionMethod.name
>;

/** Options for selecting one Solana charge challenge from a challenge set. */
export type SelectSolanaChargeChallengeOptions = {
    /** Currency symbol or mint address the client wants to pay with. */
    currency?: string | readonly string[] | undefined;
    /** Solana network identifier, e.g. "mainnet-beta", "devnet", or "localnet". */
    network?: string | undefined;
};

/** Options for selecting one Solana session challenge from a challenge set. */
export type SelectSolanaSessionChallengeOptions = SelectSolanaChargeChallengeOptions;

/**
 * Returns true when a challenge is a schema-valid Solana charge challenge.
 */
export function isSolanaChargeChallenge(challenge: Challenge.Challenge): challenge is SolanaChargeChallenge {
    if (challenge.method !== chargeMethod.name || challenge.intent !== chargeMethod.intent) {
        return false;
    }
    return chargeMethod.schema.request.safeParse(challenge.request).success;
}

/**
 * Returns true when a challenge is a schema-valid Solana session challenge.
 */
export function isSolanaSessionChallenge(challenge: Challenge.Challenge): challenge is SolanaSessionChallenge {
    if (challenge.method !== sessionMethod.name || challenge.intent !== sessionMethod.intent) {
        return false;
    }
    return sessionMethod.schema.request.safeParse(challenge.request).success;
}

/**
 * Selects the Solana charge challenge the client should sign.
 *
 * Servers can return multiple charge challenges for the same resource, for
 * example one challenge per supported stablecoin. This helper filters by
 * network and currency preferences while preserving server order otherwise.
 */
export function selectSolanaChargeChallenge(
    challenges: readonly Challenge.Challenge[],
    options: SelectSolanaChargeChallengeOptions = {},
): SolanaChargeChallenge | undefined {
    const candidates: SolanaChargeChallenge[] = [];

    for (const challenge of challenges) {
        if (challenge.method !== chargeMethod.name || challenge.intent !== chargeMethod.intent) {
            continue;
        }

        const result = chargeMethod.schema.request.safeParse(challenge.request);
        if (!result.success) {
            throw new Error('Invalid Solana charge challenge request');
        }

        const typedChallenge = {
            ...challenge,
            request: result.data,
        } as SolanaChargeChallenge;

        if (!matchesNetwork(typedChallenge, options.network)) {
            continue;
        }

        candidates.push(typedChallenge);
    }

    if (!options.currency) {
        return candidates[0];
    }

    const acceptedCurrencies = normalizeCurrencyPreference(options.currency);
    for (const acceptedCurrency of acceptedCurrencies) {
        const candidate = candidates.find(challenge => matchesCurrency(challenge, acceptedCurrency));
        if (candidate) {
            return candidate;
        }
    }
}

/**
 * Selects the Solana session challenge the client should open.
 */
export function selectSolanaSessionChallenge(
    challenges: readonly Challenge.Challenge[],
    options: SelectSolanaSessionChallengeOptions = {},
): SolanaSessionChallenge | undefined {
    const candidates: SolanaSessionChallenge[] = [];

    for (const challenge of challenges) {
        if (challenge.method !== sessionMethod.name || challenge.intent !== sessionMethod.intent) {
            continue;
        }

        const result = sessionMethod.schema.request.safeParse(challenge.request);
        if (!result.success) {
            throw new Error('Invalid Solana session challenge request');
        }

        const typedChallenge = {
            ...challenge,
            request: result.data,
        } as SolanaSessionChallenge;

        if (!matchesSessionNetwork(typedChallenge, options.network)) {
            continue;
        }
        if (!matchesSessionCurrency(typedChallenge, options.currency)) {
            continue;
        }

        candidates.push(typedChallenge);
    }

    return candidates[0];
}

/**
 * Extracts all HTTP `WWW-Authenticate` challenges from a response and selects
 * the Solana charge challenge the client should sign.
 */
export function selectSolanaChargeChallengeFromResponse(
    response: Response,
    options: SelectSolanaChargeChallengeOptions = {},
): SolanaChargeChallenge | undefined {
    return selectSolanaChargeChallenge(Challenge.fromResponseList(response), options);
}

/**
 * Extracts all HTTP `WWW-Authenticate` challenges from a response and selects
 * the Solana session challenge the client should open.
 */
export function selectSolanaSessionChallengeFromResponse(
    response: Response,
    options: SelectSolanaSessionChallengeOptions = {},
): SolanaSessionChallenge | undefined {
    return selectSolanaSessionChallenge(Challenge.fromResponseList(response), options);
}

/**
 * Finds the Solana session challenge a fetch wrapper should open, or
 * `undefined` when the 402 does not offer one.
 *
 * Unlike {@link selectSolanaSessionChallengeFromResponse}, a 402 that carries
 * no `Payment` challenge at all (no `WWW-Authenticate` header, or only other
 * authentication schemes) is not an error: it belongs to another protocol and
 * the wrapper hands the response back untouched. A `Payment` challenge that is
 * present but malformed still throws, as do malformed Solana session terms.
 *
 * Not exported from the package: the strict helper is the public contract.
 */
export function findOfferedSolanaSessionChallenge(
    response: Response,
    options: SelectSolanaSessionChallengeOptions = {},
): SolanaSessionChallenge | undefined {
    const header = response.headers.get('WWW-Authenticate');
    if (header === null) {
        return undefined;
    }
    const challenges = splitPaymentChallenges(header).map(segment => Challenge.deserialize(segment));
    return selectSolanaSessionChallenge(challenges, options);
}

/**
 * Splits a `WWW-Authenticate` field value into one segment per `Payment`
 * challenge, each starting at its scheme token. Returns an empty list when the
 * field offers no `Payment` challenge.
 *
 * The scan tracks quoted strings, so the word "Payment" inside another
 * scheme's parameter (`Basic realm="a, Payment api"`) is never taken for a
 * challenge. A segment may end with challenges of other schemes; the mppx
 * parser stops at the first token that is not an auth-param.
 */
export function splitPaymentChallenges(header: string): string[] {
    const starts = paymentSchemeStarts(header);
    return starts.map((start, index) => {
        const end = starts[index + 1] ?? header.length;
        return header.slice(start, end).replace(/,\s*$/, '');
    });
}

/**
 * Offsets of every `Payment` scheme token that begins a challenge. One pass
 * over the field value, which the HTTP stack has already bounded.
 */
function paymentSchemeStarts(header: string): number[] {
    const starts: number[] = [];
    let isInQuotes = false;
    let isEscaped = false;
    // RFC 9110 section 11.6.1: challenges are comma-separated, so a scheme
    // token can only sit at the start of the field or right after a comma.
    let isAtElementStart = true;

    for (let index = 0; index < header.length; index++) {
        const char = header[index];
        if (isInQuotes) {
            if (isEscaped) {
                isEscaped = false;
            } else if (char === '\\') {
                isEscaped = true;
            } else if (char === '"') {
                isInQuotes = false;
            }
            continue;
        }
        if (char === ',') {
            isAtElementStart = true;
            continue;
        }
        if (char === ' ' || char === '\t') {
            continue;
        }
        if (char === '"') {
            isInQuotes = true;
        } else if (isAtElementStart && isPaymentSchemeAt(header, index)) {
            starts.push(index);
        }
        isAtElementStart = false;
    }

    return starts;
}

/**
 * Returns true when the token at `index` is the `Payment` scheme rather than a
 * longer token (`PaymentRequired`) or an auth-param named `payment`.
 */
function isPaymentSchemeAt(header: string, index: number): boolean {
    const end = index + PAYMENT_SCHEME.length;
    // Authentication scheme names are case-insensitive (RFC 9110 section 11.1).
    if (header.slice(index, end).toLowerCase() !== PAYMENT_SCHEME) {
        return false;
    }
    const rest = header.slice(end);
    if (!/^(?:[ \t,]|$)/.test(rest)) {
        return false;
    }
    return !rest.trimStart().startsWith('=');
}

function matchesNetwork(challenge: SolanaChargeChallenge, network: string | undefined): boolean {
    if (!network) {
        return true;
    }
    return normalizeNetwork(challenge.request.methodDetails.network ?? 'mainnet') === normalizeNetwork(network);
}

function matchesCurrency(challenge: SolanaChargeChallenge, currency: string | readonly string[] | undefined): boolean {
    if (!currency) {
        return true;
    }

    const acceptedCurrencies = normalizeCurrencyPreference(currency);
    const challengeNetwork = challenge.request.methodDetails.network;
    return acceptedCurrencies.some(acceptedCurrency =>
        currenciesMatch(challenge.request.currency, acceptedCurrency, challengeNetwork),
    );
}

function normalizeCurrencyPreference(currency: string | readonly string[] | undefined): readonly string[] {
    if (!currency) {
        return [];
    }
    return typeof currency === 'string' ? [currency] : currency;
}

function currenciesMatch(challengeCurrency: string, acceptedCurrency: string, network: string | undefined): boolean {
    const challengeMint = resolveStablecoinMint(challengeCurrency, network);
    const acceptedMint = resolveStablecoinMint(acceptedCurrency, network);
    return challengeMint === acceptedMint;
}

function matchesSessionNetwork(challenge: SolanaSessionChallenge, network: string | undefined): boolean {
    if (!network) {
        return true;
    }
    return normalizeNetwork(challenge.request.methodDetails.network) === normalizeNetwork(network);
}

function matchesSessionCurrency(
    challenge: SolanaSessionChallenge,
    currency: string | readonly string[] | undefined,
): boolean {
    if (!currency) {
        return true;
    }

    const acceptedCurrencies = normalizeCurrencyPreference(currency);
    return acceptedCurrencies.some(acceptedCurrency =>
        currenciesMatch(challenge.request.currency, acceptedCurrency, challenge.request.methodDetails.network),
    );
}
