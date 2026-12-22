/**
 * Tests for the root index.ts barrel exports.
 *
 * Validates that the public API surface is properly exposed.
 */
import * as rootExports from '../index.js';
import * as clientIndex from '../client/index.js';
import * as serverIndex from '../server/index.js';

describe('root index.ts exports', () => {
    test('exports charge method definition', () => {
        expect(rootExports.charge).toBeDefined();
    });
});

describe('client/index.ts re-exports', () => {
    test('exports charge', () => {
        expect(typeof clientIndex.charge).toBe('function');
    });

    test('exports solana', () => {
        expect(typeof clientIndex.solana).toBe('function');
    });
});

describe('server/index.ts re-exports', () => {
    test('exports charge', () => {
        expect(typeof serverIndex.charge).toBe('function');
    });

    test('exports solana', () => {
        expect(typeof serverIndex.solana).toBe('function');
    });

    test('exports Store', () => {
        expect(serverIndex.Store).toBeDefined();
    });
});

describe('root index.ts x402wtf ledger helpers', () => {
    test('exports the ledger setup, deposit, cancel, and nonce helpers', async () => {
        expect(typeof rootExports.x402wtfInitializeInstruction).toBe('function');
        expect(typeof rootExports.x402wtfDepositInstruction).toBe('function');
        expect(typeof rootExports.x402wtfCancelUnfundedInstruction).toBe('function');
        expect(typeof rootExports.x402wtfLedgerNextNonce).toBe('function');
        const initialize = await rootExports.x402wtfInitializeInstruction({
            issuer: 'QWmroo4YnnMqYW3cnxWkFdaTxGD3P7vMSzwMHGbUzwF',
            mint: '8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR',
            owner: '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi',
            programId: rootExports.X402WTF_DEVNET_PROGRAM_ID,
        });
        expect(initialize.accounts).toHaveLength(7);
        const ledger = new Uint8Array(331);
        new DataView(ledger.buffer).setBigUint64(251, 9n, true);
        expect(rootExports.x402wtfLedgerNextNonce(ledger)).toBe(10n);
    });
});
