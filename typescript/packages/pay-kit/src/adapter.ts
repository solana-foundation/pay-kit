import type { AcceptsEntry } from './challenge.js';
import type { Gate } from './gate.js';
import type { Payment } from './payment.js';
import type { Protocol } from './protocol.js';

/**
 * The protocol seam. Both x402 and MPP are instances of one loop —
 * challenge (402) → client credential → verify → settle → receipt headers —
 * so a payment protocol is exactly one object implementing this contract.
 * Adding a protocol never changes {@link Gate}, the request verbs, or any
 * framework integration.
 */
export type ProtocolAdapter = {
    /** This adapter's entry in the 402 `accepts[]` array for `gate`. */
    readonly acceptsEntry: (gate: Gate, request: Request) => Promise<AcceptsEntry>;
    /**
     * Protocol-specific 402 headers for `gate`. Also called after a refused
     * payment, so `request` may carry a credential: it must not be verified or
     * settled here.
     */
    readonly challengeHeaders: (gate: Gate, request: Request) => Promise<Readonly<Record<string, string>>>;
    /** Whether `request` carries this protocol's payment credential. */
    readonly detect: (request: Request) => boolean;
    readonly protocol: Protocol;
    /**
     * Optional: a complete `402` response to send as-is for an unpaid request,
     * when the protocol wants to own the response body (e.g. MPP's interactive
     * HTML payment page for browsers, or its service worker). Returns
     * `undefined` to fall back to the framework's standard JSON `402`. Like
     * {@link challengeHeaders}, it must not verify or settle a credential.
     */
    readonly respond?: (gate: Gate, request: Request) => Promise<Response | undefined>;
    readonly scheme: string;
    /**
     * Verifies the credential and settles the payment.
     *
     * @throws {InvalidProofError} when the credential fails verification or settlement.
     */
    readonly verifyAndSettle: (gate: Gate, request: Request) => Promise<Payment>;
};
