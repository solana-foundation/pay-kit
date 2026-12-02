import { createSolanaRpc } from '@solana/kit';
import { claimConsumedSignature } from '@solana/mpp/server';
import { x402Facilitator } from '@x402/core/facilitator';
import {
    decodePaymentSignatureHeader,
    encodePaymentRequiredHeader,
    encodePaymentResponseHeader,
} from '@x402/core/http';
import type { Network, PaymentPayload, PaymentRequired, PaymentRequirements } from '@x402/core/types';
import { resolveStablecoinMint, toFacilitatorSvmSigner } from '@x402/svm';
import { ExactSvmScheme as ExactSvmFacilitator } from '@x402/svm/exact/facilitator';

import type { ProtocolAdapter } from '../adapter.js';
import type { AcceptsEntry } from '../challenge.js';
import { requireMint, resolveCoin } from '../coin.js';
import type { PayKitConfig } from '../config.js';
import { InvalidProofError } from '../errors.js';
import type { Gate } from '../gate.js';
import type { Payment } from '../payment.js';
import { paymentIdentifierDeclaration, readPaymentIdentifier } from '../payment-identifier.js';
import { caip2 } from '../protocol.js';
import { bindX402ExactCredential } from './x402-exact-verify.js';
import { errorMessage, x402PaymentHeader } from './x402-shared.js';

/** x402 v2 protocol version advertised in the challenge envelope. */
const X402_VERSION = 2;
/** Default completion window advertised in `maxTimeoutSeconds`. */
const MAX_TIMEOUT_SECONDS = 300;
/** Settlement-response header mirrored by the x402 SDK family. */
const PAYMENT_RESPONSE_HEADER = 'x-payment-response';
/** 402 challenge header read by x402 clients (alongside the JSON body). */
const PAYMENT_REQUIRED_HEADER = 'payment-required';

/**
 * The x402 `exact` protocol adapter: wraps `@x402/svm`'s exact scheme behind
 * the PayKit {@link ProtocolAdapter} contract, settling SPL transfers through
 * an in-process `@x402/core` facilitator that the configured operator signs
 * and fee-pays. The 402 challenge is delivered both as the `PAYMENT-REQUIRED`
 * header and in the JSON body's `accepts[]`, and the paid retry is read from
 * `X-PAYMENT` (or `PAYMENT-SIGNATURE`), matching the x402 HTTP convention.
 * Both a v2 credential and a legacy v1 one (`x402Version: 1`, top-level
 * `scheme` + plain network name) are verified; see
 * {@link bindX402ExactCredential}.
 */
export function createX402ExactAdapter(config: PayKitConfig): ProtocolAdapter {
    const network = caip2(config.network) as Network;
    const operator = config.operator.signer.pubkey;
    const {
        smartWalletAllowedPrograms,
        preflightInstructionAllowlist,
        postflightInstructionAllowlist,
        ...schemeOptionsWithoutAllowlist
    } = config.x402;
    const schemeOptions = {
        ...schemeOptionsWithoutAllowlist,
        ...(preflightInstructionAllowlist && { preflightInstructionAllowlist: [...preflightInstructionAllowlist] }),
        ...(postflightInstructionAllowlist && { postflightInstructionAllowlist: [...postflightInstructionAllowlist] }),
        ...(smartWalletAllowedPrograms && {
            smartWalletAllowedPrograms: [...smartWalletAllowedPrograms],
        }),
    };

    // In-process facilitator: the operator both fee-pays and signs settlement.
    const scheme = new ExactSvmFacilitator(
        toFacilitatorSvmSigner(config.operator.signer.signer, { defaultRpcUrl: config.rpcUrl }),
        undefined,
        schemeOptions,
    );
    const facilitator = new x402Facilitator().register(network, scheme);
    // scheme_exact_svm.md §1.5: the server MUST copy the facilitator's
    // `extra.transactionVersions` into the requirements, so clients build a
    // version the facilitator accepts (version 1 when it accepts it).
    const transactionVersions = scheme.getExtra(network)?.transactionVersions;

    function mintFor(gate: Gate): string {
        const coin = resolveCoin(gate.amount, config.stablecoins);
        return requireMint(coin, resolveStablecoinMint(coin, network), config.network);
    }

    /** The route's pinned requirements — the credential is bound to this exact amount. */
    function requirementsFor(gate: Gate): PaymentRequirements {
        return {
            amount: gate.total().baseUnits().toString(),
            asset: mintFor(gate),
            extra: {
                feePayer: operator,
                ...(transactionVersions !== undefined && { transactionVersions }),
            },
            maxTimeoutSeconds: MAX_TIMEOUT_SECONDS,
            network,
            payTo: gate.payTo,
            scheme: 'exact',
        };
    }

    /**
     * The challenge requirements with a server-fetched recent blockhash in
     * `extra` — so the client can build + sign the transfer without its own RPC
     * round-trip (mirroring MPP's `recentBlockhash`). Falls back to the bare
     * requirements if the fetch fails (the client then fetches its own).
     */
    async function challengeRequirements(gate: Gate): Promise<PaymentRequirements> {
        const base = requirementsFor(gate);
        try {
            const { value } = await createSolanaRpc(config.rpcUrl).getLatestBlockhash().send();
            return {
                ...base,
                extra: {
                    ...base.extra,
                    lastValidBlockHeight: value.lastValidBlockHeight.toString(),
                    recentBlockhash: value.blockhash,
                },
            };
        } catch {
            return base;
        }
    }

    return {
        acceptsEntry(gate: Gate): Promise<AcceptsEntry> {
            const requirements = requirementsFor(gate);
            return Promise.resolve({ ...requirements, protocol: 'x402' });
        },

        async challengeHeaders(gate: Gate, request: Request): Promise<Readonly<Record<string, string>>> {
            const paymentRequired: PaymentRequired = {
                accepts: [await challengeRequirements(gate)],
                // x402 v2 clients bind the challenge to Response.url exactly.
                // Keep the browser-facing origin supplied by the HTTP adapter;
                // a pathname-only value fails that validation behind a proxy.
                resource: { url: request.url },
                x402Version: X402_VERSION,
                ...(gate.paymentIdentifier && { extensions: paymentIdentifierDeclaration(gate.paymentIdentifier) }),
            };
            return { [PAYMENT_REQUIRED_HEADER]: encodePaymentRequiredHeader(paymentRequired) };
        },

        detect(request: Request): boolean {
            return x402PaymentHeader(request) !== undefined;
        },

        protocol: 'x402',
        scheme: 'exact',

        async verifyAndSettle(gate: Gate, request: Request): Promise<Payment> {
            const header = x402PaymentHeader(request);
            if (!header) throw new InvalidProofError('missing_x402_payment_header');

            let payload: PaymentPayload;
            try {
                payload = decodePaymentSignatureHeader(header);
            } catch (error) {
                throw new InvalidProofError('invalid_x402_payment_header', errorMessage(error));
            }
            // The header is client-controlled: reject what the facilitator
            // cannot take as a 402 (x402 v2 §9 error codes) instead of letting
            // it throw out of `verify` as a server error. A legacy v1
            // `X-PAYMENT` credential (x402-specification-v1.md) is accepted
            // and bound by its scheme and network below.
            if (payload?.x402Version !== X402_VERSION && payload?.x402Version !== 1) {
                throw new InvalidProofError(
                    'invalid_x402_version',
                    `Unsupported x402 version: ${String(payload?.x402Version)}`,
                );
            }
            if (
                payload.x402Version === X402_VERSION &&
                (payload.accepted === null || typeof payload.accepted !== 'object')
            ) {
                throw new InvalidProofError('invalid_payload', 'x402 v2 payment payload is missing `accepted`');
            }
            // Before any chain work: a missing or malformed id is a 400. A v1
            // credential carries no extensions, so a gate requiring an id
            // refuses it here.
            if (gate.paymentIdentifier) readPaymentIdentifier(payload.extensions, gate.paymentIdentifier);

            const requirements = requirementsFor(gate);
            // Bind the credential to this route (v2 `accepted`, v1 scheme and
            // network) and keep the fee payer out of every instruction
            // (§2.1.1) before the facilitator, which checks neither.
            const bound = bindX402ExactCredential(payload, requirements) as PaymentPayload;
            const verification = await facilitator.verify(bound, requirements);
            if (!verification.isValid) {
                throw new InvalidProofError(verification.invalidReason ?? 'invalid_proof', verification.invalidMessage);
            }

            const settlement = await facilitator.settle(bound, requirements);
            if (!settlement.success) {
                throw new InvalidProofError(settlement.errorReason ?? 'settlement_failed', settlement.errorMessage);
            }
            // One on-chain payment authorizes one request across protocols.
            // The facilitator re-sends without preflight, so a transaction
            // already settled through MPP "settles" again here under the same
            // signature; the shared ledger is what refuses it.
            if (!(await claimConsumedSignature(config.replayStore, settlement.transaction))) {
                throw new InvalidProofError('signature_consumed', 'Transaction signature already consumed');
            }

            return {
                gateName: gate.name,
                payer: settlement.payer ?? verification.payer,
                protocol: 'x402',
                raw: header,
                scheme: 'exact',
                settlementHeaders: { [PAYMENT_RESPONSE_HEADER]: encodePaymentResponseHeader(settlement) },
                transaction: settlement.transaction,
            };
        },
    };
}
