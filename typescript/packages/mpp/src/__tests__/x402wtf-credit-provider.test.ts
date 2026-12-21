/**
 * Byte parity with `rust/crates/kit/src/core/credit_provider/x402wtf.rs`
 * `parity_vector_is_stable`: owner `[1;32]`, mint `[2;32]`, issuer `[6;32]`,
 * channel `[8;32]`, on the pinned devnet deployment.
 */
import { AccountRole } from '@solana/kit';
import { describe, expect, test } from 'vitest';

import { encodeOpenHookSuffix, hookConfigHash } from '../shared/channel-hooks.js';
import {
    CreditProviderError,
    encodeX402WtfAuthorization,
    validateCreditProviderForIntent,
    validateCreditProviders,
    x402wtfApproveInstruction,
    x402wtfAuthorizationInstructions,
    x402wtfAuthorizeInstruction,
    x402wtfDeployment,
    x402wtfHookAuthority,
    x402wtfHooks,
    x402wtfInitializeInstruction,
    x402wtfLedgerAddress,
    x402wtfLedgerNextNonce,
    X402WTF_CHANNEL_PROGRAM_ID,
    X402WTF_DEVNET_PROGRAM_ID,
    X402WTF_LEDGER_LEN,
} from '../shared/x402wtf.js';
import { USDC } from '../constants.js';

const OWNER = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
const MINT = '8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR';
const ISSUER = 'QWmroo4YnnMqYW3cnxWkFdaTxGD3P7vMSzwMHGbUzwF';
const CHANNEL = 'YMN9Qj5jPNp7j14VPcML1B6xGgcPWVZUGLFU3Mnyfaf';
const PAYEE = 'CktRuQ2mttgRGkXJtyksdKHjUdc2C4TgDzyB98oEzy8';
const SIGNER = 'GgBaCs3NCBuZN12kCJgAW63ydqohFkHEdfdEXBPzLHq';

const LEDGER = 'FLgHk3tjTg7rteJZKcUpUkQ3DcqWnDo7XqGwNXHoV92k';
const CONFIG_HASH = 'fcbccba7c7e2f024336febb702f7f295f8cccdba5a098c277e6be011011507cf';
const OPEN_SUFFIX =
    '01d70163934b1e9a1f47551bcc6caf64cf1bdc2cdd2ba0ad361695044e6448626163726564697421210400d50e137fe1543aee20b6ebb8a86e2941312f9f8eb2fbe406ad0c27196044dcc501eccdc00a066e99533e2aa091a46f2c9674ada5d69ccf2a0422cad938f67fdc9301b0637fe98337d49a714c7f159ae0a3abb5525a699707f7cb7444b952e0f6853c0106ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a900000001d70163934b1e9a1f47551bcc6caf64cf1bdc2cdd2ba0ad361695044e6448626163726564697421210400d50e137fe1543aee20b6ebb8a86e2941312f9f8eb2fbe406ad0c27196044dcc501eccdc00a066e99533e2aa091a46f2c9674ada5d69ccf2a0422cad938f67fdc9301b0637fe98337d49a714c7f159ae0a3abb5525a699707f7cb7444b952e0f6853c0106ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a900';
const PREFUND_AUTHORITY = 'BRbxfrqz4yJF3vyUmNQai38oPEswiL6GtEv3qqNWeJm1';

function hex(bytes: ArrayLike<number>): string {
    let out = '';
    for (let index = 0; index < bytes.length; index += 1) {
        out += (bytes[index] ?? 0).toString(16).padStart(2, '0');
    }
    return out;
}

const authorization = {
    authorizedSigner: SIGNER,
    cap: 5n,
    distributionHash: new Uint8Array(32).fill(5),
    expiresAtSlot: 11n,
    nonce: 1n,
    openSlot: 9n,
    payee: PAYEE,
    salt: 7n,
};

describe('x402wtf credit provider', () => {
    test('policy fails closed without a network and off devnet', () => {
        expect(() => validateCreditProviders([])).not.toThrow();
        expect(() => validateCreditProviders(['x402wtf'])).toThrow(CreditProviderError);
        expect(() => validateCreditProviders(['coinflow'])).toThrow(CreditProviderError);
        expect(() =>
            validateCreditProviderForIntent('x402wtf', {
                currency: 'USDC',
                intent: 'mpp-v2-session',
                mint: USDC.devnet!,
                network: 'devnet',
            }),
        ).not.toThrow();
        expect(() =>
            validateCreditProviderForIntent('x402wtf', {
                currency: 'USDC',
                intent: 'mpp-v2-session',
                mint: USDC.devnet!,
                network: 'solana:devnet',
            }),
        ).not.toThrow();
        for (const network of ['mainnet', 'mainnet-beta', 'solana:mainnet', 'solana:mainnet-beta', 'localnet']) {
            expect(() =>
                validateCreditProviderForIntent('x402wtf', {
                    currency: 'USDC',
                    intent: 'mpp-v2-session',
                    mint: USDC.devnet!,
                    network,
                }),
            ).toThrow(CreditProviderError);
        }
        expect(() =>
            validateCreditProviderForIntent('x402wtf', {
                currency: 'USDC',
                intent: 'unreviewed',
                mint: USDC.devnet!,
                network: 'devnet',
            }),
        ).toThrow(CreditProviderError);
        expect(x402wtfDeployment('devnet')?.programId).toBe(X402WTF_DEVNET_PROGRAM_ID);
        expect(x402wtfDeployment('devnet')?.channelProgramId).toBe(X402WTF_CHANNEL_PROGRAM_ID);
        expect(x402wtfDeployment('mainnet-beta')).toBeUndefined();
    });

    test('ledger, hook suffix, hash, and authority match Rust', async () => {
        expect(await x402wtfLedgerAddress(X402WTF_DEVNET_PROGRAM_ID, OWNER, MINT)).toBe(LEDGER);
        const hooks = await x402wtfHooks(X402WTF_DEVNET_PROGRAM_ID, OWNER, MINT);
        expect(hooks.postFund).toBeUndefined();
        expect(hooks.preDistribute).toBeUndefined();
        expect(hooks.preFund).toEqual(hooks.postDistribute);
        expect(hooks.preFund?.programId).toBe(X402WTF_DEVNET_PROGRAM_ID);
        expect(hooks.preFund?.entrypoint).toEqual([...'credit!!'].map(char => char.charCodeAt(0)));
        expect(hooks.preFund?.accounts?.map(account => account.writable)).toEqual([true, true, true, false]);
        expect(hex(encodeOpenHookSuffix(hooks))).toBe(OPEN_SUFFIX);
        expect(hex(await hookConfigHash(hooks))).toBe(CONFIG_HASH);
        expect(
            await x402wtfHookAuthority({
                channel: CHANNEL,
                channelProgramId: X402WTF_CHANNEL_PROGRAM_ID,
                configHash: await hookConfigHash(hooks),
                phase: 0,
                programId: X402WTF_DEVNET_PROGRAM_ID,
            }),
        ).toBe(PREFUND_AUTHORITY);
    });

    test('approve and authorize match Rust and stay off the channel program', async () => {
        const body = encodeX402WtfAuthorization(authorization);
        expect(body.length).toBe(136);
        expect(body.subarray(0, 32)).toEqual(new Uint8Array(32).fill(3));
        expect(body.subarray(32, 64)).toEqual(new Uint8Array(32).fill(4));
        expect(body.subarray(64, 96)).toEqual(new Uint8Array(32).fill(5));
        const view = new DataView(body.buffer);
        expect(view.getBigUint64(96, true)).toBe(7n);
        expect(view.getBigUint64(128, true)).toBe(11n);

        const approve = await x402wtfApproveInstruction({
            cap: 5n,
            mint: MINT,
            owner: OWNER,
            programId: X402WTF_DEVNET_PROGRAM_ID,
        });
        expect(hex(approve.data!)).toBe('040500000000000000');
        expect(approve.programAddress).not.toBe(X402WTF_DEVNET_PROGRAM_ID);

        const authorize = await x402wtfAuthorizeInstruction({
            authorization,
            channelProgramId: X402WTF_CHANNEL_PROGRAM_ID,
            issuer: ISSUER,
            mint: MINT,
            owner: OWNER,
            programId: X402WTF_DEVNET_PROGRAM_ID,
        });
        expect(authorize.data!.length).toBe(137);
        expect(authorize.data![0]).toBe(2);
        expect(authorize.programAddress).toBe(X402WTF_DEVNET_PROGRAM_ID);
        const authorizeAccounts = authorize.accounts ?? [];
        expect(authorizeAccounts.at(-1)?.address).toBe(X402WTF_CHANNEL_PROGRAM_ID);
        expect(authorizeAccounts.at(-1)?.role).toBe(AccountRole.READONLY);
        expect(authorizeAccounts[0]?.role).toBe(AccountRole.READONLY_SIGNER);
        expect(authorizeAccounts[1]?.role).toBe(AccountRole.READONLY_SIGNER);

        const pair = await x402wtfAuthorizationInstructions({
            authorization,
            channelProgramId: X402WTF_CHANNEL_PROGRAM_ID,
            issuer: ISSUER,
            mint: MINT,
            owner: OWNER,
            programId: X402WTF_DEVNET_PROGRAM_ID,
        });
        expect(pair).toHaveLength(2);
        expect(pair.every(instruction => instruction.programAddress !== X402WTF_CHANNEL_PROGRAM_ID)).toBe(true);

        const initialize = await x402wtfInitializeInstruction({
            issuer: ISSUER,
            mint: MINT,
            owner: OWNER,
            programId: X402WTF_DEVNET_PROGRAM_ID,
        });
        const initializeAccounts = initialize.accounts ?? [];
        expect(initializeAccounts).toHaveLength(7);
        expect(initialize.data).toEqual(new Uint8Array([0]));
        expect(initializeAccounts[0]?.role).toBe(AccountRole.WRITABLE_SIGNER);
        expect(initializeAccounts[5]?.role).toBe(AccountRole.READONLY_SIGNER);
    });

    test('ledger nonce advances only for a 331-byte account', () => {
        const data = new Uint8Array(X402WTF_LEDGER_LEN);
        new DataView(data.buffer).setBigUint64(251, 4n, true);
        expect(x402wtfLedgerNextNonce(data)).toBe(5n);
        expect(x402wtfLedgerNextNonce(data.subarray(0, 330))).toBeUndefined();
        new DataView(data.buffer).setBigUint64(251, 0xffff_ffff_ffff_ffffn, true);
        expect(x402wtfLedgerNextNonce(data)).toBeUndefined();
    });
});
