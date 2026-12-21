import { findAssociatedTokenPda } from '@solana-program/token-2022';
import {
    getCompiledTransactionMessageDecoder,
    getTransactionDecoder,
    generateKeyPairSigner,
    getAddressEncoder,
    type Address,
    type KeyPairSigner,
} from '@solana/kit';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// `createPayKitClient` binds `globalThis.fetch` when its module loads, so the
// stub must be installed before that import is evaluated.
const { mockFetch } = vi.hoisted(() => {
    const mockFetch = vi.fn<typeof fetch>();
    globalThis.fetch = mockFetch;
    return { mockFetch };
});

import { createPayKitClient } from '../client/index.js';

const RPC_URL = 'http://127.0.0.1:8899';
const DEVNET = 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
const MINT = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU' as Address;
const OTHER_MINT = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA' as Address;
const SYSTEM_PROGRAM = '11111111111111111111111111111111';
const ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';

type Account = { data: Uint8Array; owner: string };

/** 82-byte SPL mint: no authorities, 6 decimals, initialized. */
function mintAccount(): Account {
    const data = new Uint8Array(82);
    data[44] = 6;
    data[45] = 1;
    return { data, owner: TOKEN_PROGRAM };
}

/** 165-byte SPL token account of `owner` for MINT in AccountState `state`. */
function tokenAccount(owner: Address, state: number): Account {
    const data = new Uint8Array(165);
    data.set(getAddressEncoder().encode(MINT), 0);
    data.set(getAddressEncoder().encode(owner), 32);
    data[108] = state;
    return { data, owner: TOKEN_PROGRAM };
}

function encoded(account: Account | undefined): unknown {
    if (account === undefined) return null;
    return {
        data: [Buffer.from(account.data).toString('base64'), 'base64'],
        executable: false,
        lamports: 1_000_000,
        owner: account.owner,
        rentEpoch: 0,
        space: account.data.byteLength,
    };
}

/** A fixture RPC over `accounts`, answering both single and batch lookups. */
function rpcResult(method: string, params: unknown[], accounts: Map<string, Account>): unknown {
    const context = { slot: 1 };
    if (method === 'getAccountInfo') return { context, value: encoded(accounts.get(params[0] as string)) };
    if (method === 'getMultipleAccounts') {
        return { context, value: (params[0] as string[]).map(key => encoded(accounts.get(key))) };
    }
    if (method === 'getLatestBlockhash') {
        return { context, value: { blockhash: SYSTEM_PROGRAM, lastValidBlockHeight: 100 } };
    }
    throw new Error(`unexpected RPC method ${method}`);
}

describe('x402 exact SVM client scheme', () => {
    let signer: KeyPairSigner;
    let payTo: Address;
    let feePayer: Address;

    beforeEach(async () => {
        signer = await generateKeyPairSigner();
        payTo = (await generateKeyPairSigner()).address;
        feePayer = (await generateKeyPairSigner()).address;
        mockFetch.mockReset();
    });

    afterEach(() => {
        vi.restoreAllMocks();
    });

    /** Pays one v2 offer; returns the static account keys of the signed transaction. */
    async function pay(extra: Record<string, unknown>, accounts: Map<string, Account>): Promise<string[]> {
        accounts.set(MINT, mintAccount());
        const paymentRequired = btoa(
            JSON.stringify({
                accepts: [
                    {
                        amount: '1000',
                        asset: MINT,
                        extra: { feePayer, ...extra },
                        maxTimeoutSeconds: 300,
                        network: DEVNET,
                        payTo,
                        scheme: 'exact',
                    },
                ],
                resource: { url: 'https://api.test/paid' },
                x402Version: 2,
            }),
        );
        let sent: string | undefined;
        mockFetch.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
            const url = input instanceof Request ? input.url : String(input);
            if (url.startsWith(RPC_URL)) {
                const { id, method, params } = JSON.parse(String(init?.body)) as {
                    id: number;
                    method: string;
                    params: unknown[];
                };
                const result = rpcResult(method, params, accounts);
                return Promise.resolve(Response.json({ id, jsonrpc: '2.0', result }));
            }
            const header = input instanceof Request ? input.headers.get('payment-signature') : null;
            if (header) {
                sent = header;
                return Promise.resolve(new Response(null, { status: 200 }));
            }
            return Promise.resolve(
                new Response(null, { headers: { 'payment-required': paymentRequired }, status: 402 }),
            );
        });
        const client = await createPayKitClient({ accept: ['x402'], permissions: false, rpcUrl: RPC_URL, signer });
        await client.fetch('https://api.test/paid');
        if (sent === undefined) throw new Error('client did not send a payment');
        const envelope = JSON.parse(atob(sent)) as { payload: { transaction: string } };
        const transaction = getTransactionDecoder().decode(Buffer.from(envelope.payload.transaction, 'base64'));
        const message = getCompiledTransactionMessageDecoder().decode(transaction.messageBytes);
        return message.staticAccounts.map(String);
    }

    async function ataOf(owner: Address): Promise<Address> {
        const [ata] = await findAssociatedTokenPda({ mint: MINT, owner, tokenProgram: TOKEN_PROGRAM });
        return ata;
    }

    function primaryAta(): Promise<Address> {
        return ataOf(payTo);
    }

    it('creates a marked ATA when the derived address is a prefunded System Program account', async () => {
        const prefunded: Account = { data: new Uint8Array(0), owner: SYSTEM_PROGRAM };
        const keys = await pay({ ataCreationRequired: true }, new Map([[await primaryAta(), prefunded]]));
        expect(keys).toContain(ATA_PROGRAM);
    });

    it('creates a marked ATA when the token account is uninitialized', async () => {
        const keys = await pay({ ataCreationRequired: true }, new Map([[await primaryAta(), tokenAccount(payTo, 0)]]));
        expect(keys).toContain(ATA_PROGRAM);
    });

    it('creates a marked ATA holding another owner', async () => {
        const stranger = (await generateKeyPairSigner()).address;
        const keys = await pay(
            { ataCreationRequired: true },
            new Map([[await primaryAta(), tokenAccount(stranger, 1)]]),
        );
        expect(keys).toContain(ATA_PROGRAM);
    });

    it('omits creation for a marked ATA confirmed as an initialized token account', async () => {
        const keys = await pay({ ataCreationRequired: true }, new Map([[await primaryAta(), tokenAccount(payTo, 1)]]));
        expect(keys).not.toContain(ATA_PROGRAM);
    });

    it('refuses a split naming another mint before signing (scheme_exact_svm.md §5.1)', async () => {
        const split = (await generateKeyPairSigner()).address;
        await expect(pay({ splits: [{ amount: '250', asset: OTHER_MINT, payTo: split }] }, new Map())).rejects.toThrow(
            /invalid_exact_svm_splits_invalid/,
        );
    });

    it('pays a split restating the top-level asset', async () => {
        const split = (await generateKeyPairSigner()).address;
        const keys = await pay({ splits: [{ amount: '250', asset: MINT, payTo: split }] }, new Map());
        expect(keys).toContain(await ataOf(split));
    });
});
