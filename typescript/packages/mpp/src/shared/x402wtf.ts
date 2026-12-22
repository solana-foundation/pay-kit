/**
 * x402.wtf credit provider. The instruction ABI matches
 * `solana-foundation/payment-channels` `examples/credit-provider` at
 * `67759f1`. The reviewed deployment is devnet program
 * `FUHtErJXQgt9uX7txjkzy14PSaAy22cMy83HXaFuzXTW`, which trusts the V2
 * channel program `CHNLxBt…`. Mainnet fails closed until a reviewed
 * mainnet deploy exists.
 *
 * `[Approve, authorize]` is its own transaction, built here, and is never
 * folded into `OpenWithHooks`.
 */
import {
    AccountRole,
    type Address,
    address,
    getAddressDecoder,
    getAddressEncoder,
    getProgramDerivedAddress,
    getUtf8Encoder,
    type Instruction,
    isOffCurveAddress,
} from '@solana/kit';
import { findAssociatedTokenPda } from '@solana-program/token';

import { ASSOCIATED_TOKEN_PROGRAM, TOKEN_PROGRAM, USDC } from '../constants.js';
import {
    CANARY_PAYMENT_CHANNELS_PROGRAM,
    type ChannelHooks,
    findCallbackAuthorityPda,
    type HookDescriptor,
    type HookPhase,
} from './channel-hooks.js';

/** Recognized credit providers. Selecting a name is not availability. */
export type CreditProvider = 'coinflow' | 'x402wtf';

/** Payment intent a merchant is asking a credit provider to fund. */
export type CreditIntent = 'mpp-v2-session' | 'unreviewed';

export const X402WTF_ENTRYPOINT = 'credit!!';
export const X402WTF_LEDGER_SEED = 'credit';
export const X402WTF_DEVNET_PROGRAM_ID = 'FUHtErJXQgt9uX7txjkzy14PSaAy22cMy83HXaFuzXTW';
export const X402WTF_CHANNEL_PROGRAM_ID = CANARY_PAYMENT_CHANNELS_PROGRAM;
export const X402WTF_DISCOVERY_URL = 'https://x402.wtf/.well-known/x402';
export const X402WTF_FACILITATOR_DISCOVERY_URL = 'https://x402.wtf/.well-known/x402-facilitator';
export const X402WTF_LEDGER_LEN = 331;
export const X402WTF_AUTHORIZATION_LEN = 136;
/** Byte offset of `authorization.nonce` in the 331-byte ledger. */
export const X402WTF_LEDGER_NONCE_OFFSET = 251;
export const X402WTF_COMPUTE_UNIT_LIMIT = 400_000;

const INITIALIZE = 0;
const DEPOSIT = 1;
const AUTHORIZE = 2;
const CANCEL_UNFUNDED = 3;
const SPL_APPROVE = 4;
const LOADER = 'BPFLoaderUpgradeab1e11111111111111111111111';
const SYSTEM_PROGRAM = '11111111111111111111111111111111';
const TOKEN_2022_PROGRAM = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';

export class CreditProviderError extends Error {
    readonly provider: CreditProvider;
    constructor(provider: CreditProvider, message: string) {
        super(message);
        this.name = 'CreditProviderError';
        this.provider = provider;
    }
}

function unavailable(provider: CreditProvider): CreditProviderError {
    return new CreditProviderError(
        provider,
        `credit provider ${provider} is unavailable: no reviewed issuer integration is registered`,
    );
}

/** Cluster name with an optional `solana:` prefix removed. */
export function creditCluster(network: string): string {
    return network.startsWith('solana:') ? network.slice('solana:'.length) : network;
}

/** The pinned deployment, or `undefined` off devnet. */
export function x402wtfDeployment(
    network: string,
): { readonly channelProgramId: string; readonly programId: string } | undefined {
    return creditCluster(network) === 'devnet'
        ? { channelProgramId: X402WTF_CHANNEL_PROGRAM_ID, programId: X402WTF_DEVNET_PROGRAM_ID }
        : undefined;
}

/**
 * `"USDC"` must be the devnet USDC mint. Any other currency must be that
 * mint's address. Token-2022 is rejected. A missing token program is the
 * classic SPL Token program.
 */
export function acceptsSplMint(currency: string, mint: string, tokenProgram?: string): boolean {
    if (tokenProgram !== undefined && tokenProgram !== TOKEN_PROGRAM) return false;
    if (currency === 'USDC') return mint === USDC.devnet;
    if (mint === TOKEN_PROGRAM || mint === TOKEN_2022_PROGRAM) return false;
    return currency === mint;
}

/**
 * Network- and intent-aware policy. `x402wtf` passes only for an MPP v2
 * hooked session on Solana devnet in USDC or another SPL mint. Mainnet and
 * `mainnet-beta` fail closed. Coinflow never passes.
 */
export function validateCreditProviderForIntent(
    provider: CreditProvider,
    input: {
        readonly currency: string;
        readonly intent: CreditIntent;
        readonly mint: string;
        readonly network: string;
        readonly tokenProgram?: string;
    },
): void {
    if (provider === 'coinflow') throw unavailable(provider);
    if (input.intent !== 'mpp-v2-session') throw unavailable(provider);
    if (x402wtfDeployment(input.network) === undefined) throw unavailable(provider);
    if (!acceptsSplMint(input.currency, input.mint, input.tokenProgram)) throw unavailable(provider);
}

/**
 * Without a network and an intent every recognized provider is unavailable,
 * including `x402wtf`. Empty policy preserves stablecoin-only behavior.
 */
export function validateCreditProviders(providers: readonly CreditProvider[]): void {
    for (const provider of providers) throw unavailable(provider);
}

export interface X402WtfAuthorization {
    readonly authorizedSigner: string;
    readonly cap: bigint;
    readonly distributionHash: Uint8Array;
    readonly expiresAtSlot: bigint;
    readonly nonce: bigint;
    readonly openSlot: bigint;
    readonly payee: string;
    readonly salt: bigint;
}

const U64_MAX = (1n << 64n) - 1n;

/**
 * Writes a little-endian `u64`. `DataView.setBigUint64` wraps out-of-range
 * values (`-1n` becomes `2^64 - 1`), which would sign different terms, so
 * anything outside `0 ..= 2^64 - 1` is rejected instead.
 */
function writeU64(out: Uint8Array, offset: number, value: bigint): void {
    if (typeof value !== 'bigint' || value < 0n || value > U64_MAX) {
        throw new RangeError(`value outside u64 range: ${String(value)}`);
    }
    new DataView(out.buffer, out.byteOffset, out.byteLength).setBigUint64(offset, value, true);
}

/** Provider `Authorization` body, fixed 136 bytes, tag excluded. */
export function encodeX402WtfAuthorization(authorization: X402WtfAuthorization): Uint8Array {
    if (authorization.distributionHash.length !== 32) {
        throw new Error('distributionHash must be 32 bytes');
    }
    const out = new Uint8Array(X402WTF_AUTHORIZATION_LEN);
    const encoder = getAddressEncoder();
    out.set(encoder.encode(address(authorization.payee)), 0);
    out.set(encoder.encode(address(authorization.authorizedSigner)), 32);
    out.set(authorization.distributionHash, 64);
    const numbers = [
        authorization.salt,
        authorization.openSlot,
        authorization.cap,
        authorization.nonce,
        authorization.expiresAtSlot,
    ];
    numbers.forEach((value, index) => writeU64(out, 96 + index * 8, value));
    return out;
}

async function pda(programId: string, seeds: readonly Uint8Array[]): Promise<Address> {
    const [derived] = await getProgramDerivedAddress({
        programAddress: address(programId),
        seeds: seeds.map(seed => new Uint8Array(seed)),
    });
    return derived;
}

/** Ledger PDA `[b"credit", owner, mint]`. */
export async function x402wtfLedgerAddress(programId: string, owner: string, mint: string): Promise<Address> {
    const encoder = getAddressEncoder();
    return await pda(programId, [
        new Uint8Array(getUtf8Encoder().encode(X402WTF_LEDGER_SEED)),
        new Uint8Array(encoder.encode(address(owner))),
        new Uint8Array(encoder.encode(address(mint))),
    ]);
}

async function tokenAccount(owner: string, mint: string): Promise<Address> {
    const [derived] = await findAssociatedTokenPda({
        mint: address(mint),
        owner: address(owner),
        tokenProgram: address(TOKEN_PROGRAM),
    });
    return derived;
}

function descriptor(programId: string, accounts: HookDescriptor['accounts']): HookDescriptor {
    return {
        accounts,
        entrypoint: [...getUtf8Encoder().encode(X402WTF_ENTRYPOINT)],
        programId,
        staticData: [],
    };
}

/**
 * `preFund` and `postDistribute` descriptors:
 * `[ledger (w), ledger vault ATA (w), owner ATA (w), Token program]`.
 */
export async function x402wtfHooks(programId: string, owner: string, mint: string): Promise<ChannelHooks> {
    const ledger = await x402wtfLedgerAddress(programId, owner, mint);
    const hook = descriptor(programId, [
        { address: ledger, writable: true },
        { address: await tokenAccount(ledger, mint), writable: true },
        { address: await tokenAccount(owner, mint), writable: true },
        { address: TOKEN_PROGRAM, writable: false },
    ]);
    return { postDistribute: hook, preFund: hook };
}

// ─── Synchronous PDA derivation ─────────────────────────────────────────
// `session()` resolves its configuration synchronously, so the server's
// x402wtf hook check cannot await `getProgramDerivedAddress`. These helpers
// reproduce that derivation (SHA-256 over seeds, bump, program and the PDA
// marker, rejecting on-curve hashes) without WebCrypto.

const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
]);

function sha256Sync(message: Uint8Array): Uint8Array {
    const state = new Uint32Array([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const length = message.length;
    const total = Math.ceil((length + 9) / 64) * 64;
    const padded = new Uint8Array(total);
    padded.set(message);
    padded[length] = 0x80;
    const view = new DataView(padded.buffer);
    const bits = length * 8;
    view.setUint32(total - 8, Math.floor(bits / 2 ** 32));
    view.setUint32(total - 4, bits >>> 0);
    const schedule = new Uint32Array(64);
    const rotr = (value: number, shift: number) => (value >>> shift) | (value << (32 - shift));
    for (let offset = 0; offset < total; offset += 64) {
        for (let index = 0; index < 16; index += 1) schedule[index] = view.getUint32(offset + index * 4);
        for (let index = 16; index < 64; index += 1) {
            const previous15 = schedule[index - 15];
            const previous2 = schedule[index - 2];
            const sigma0 = rotr(previous15, 7) ^ rotr(previous15, 18) ^ (previous15 >>> 3);
            const sigma1 = rotr(previous2, 17) ^ rotr(previous2, 19) ^ (previous2 >>> 10);
            schedule[index] = (schedule[index - 16] + sigma0 + schedule[index - 7] + sigma1) >>> 0;
        }
        let [a, b, c, d, e, f, g, h] = Array.from(state) as [
            number,
            number,
            number,
            number,
            number,
            number,
            number,
            number,
        ];
        for (let index = 0; index < 64; index += 1) {
            const bigSigma1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const choose = (e & f) ^ (~e & g);
            const temp1 = (h + bigSigma1 + choose + SHA256_K[index] + schedule[index]) >>> 0;
            const bigSigma0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const majority = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (bigSigma0 + majority) >>> 0;
            h = g;
            g = f;
            f = e;
            e = (d + temp1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (temp1 + temp2) >>> 0;
        }
        const block = [a, b, c, d, e, f, g, h];
        for (let index = 0; index < 8; index += 1) state[index] = (state[index] + block[index]) >>> 0;
    }
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let index = 0; index < 8; index += 1) outView.setUint32(index * 4, state[index]);
    return out;
}

const PDA_MARKER = new Uint8Array(getUtf8Encoder().encode('ProgramDerivedAddress'));

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

/** Synchronous equivalent of `getProgramDerivedAddress(...)[0]`. */
function findProgramAddressSync(programId: string, seeds: readonly Uint8Array[]): Address {
    const encoder = getAddressEncoder();
    const programBytes = new Uint8Array(encoder.encode(address(programId)));
    for (let bump = 255; bump > 0; bump -= 1) {
        const hash = sha256Sync(concatBytes([...seeds, new Uint8Array([bump]), programBytes, PDA_MARKER]));
        const candidate = getAddressDecoder().decode(hash);
        if (isOffCurveAddress(candidate)) return candidate;
    }
    throw new Error('unable to find a viable program address bump seed');
}

function tokenAccountSync(owner: string, mint: string): Address {
    const encoder = getAddressEncoder();
    return findProgramAddressSync(ASSOCIATED_TOKEN_PROGRAM, [
        new Uint8Array(encoder.encode(address(owner))),
        new Uint8Array(encoder.encode(address(TOKEN_PROGRAM))),
        new Uint8Array(encoder.encode(address(mint))),
    ]);
}

function ledgerAddressSync(programId: string, owner: string, mint: string): Address {
    const encoder = getAddressEncoder();
    return findProgramAddressSync(programId, [
        new Uint8Array(getUtf8Encoder().encode(X402WTF_LEDGER_SEED)),
        new Uint8Array(encoder.encode(address(owner))),
        new Uint8Array(encoder.encode(address(mint))),
    ]);
}

function sameBytes(left: ArrayLike<number> | undefined, right: ArrayLike<number>): boolean {
    const actual = left ?? [];
    if (actual.length !== right.length) return false;
    for (let index = 0; index < right.length; index += 1) {
        if (actual[index] !== right[index]) return false;
    }
    return true;
}

function isExpectedDescriptor(descriptor: HookDescriptor | undefined, expected: HookDescriptor): boolean {
    if (!descriptor || descriptor.programId !== expected.programId) return false;
    if (!sameBytes(descriptor.entrypoint, expected.entrypoint)) return false;
    if (!sameBytes(descriptor.staticData, expected.staticData ?? [])) return false;
    const accounts = descriptor.accounts ?? [];
    const expectedAccounts = expected.accounts ?? [];
    if (accounts.length !== expectedAccounts.length) return false;
    return expectedAccounts.every((account, index) => {
        const actual = accounts[index];
        return actual !== undefined && actual.address === account.address && actual.writable === account.writable;
    });
}

/**
 * Exact match of the pinned x402wtf hook policy for `owner` / `mint`,
 * derived synchronously. Mirrors Rust `Deployment::is_credit_channel`:
 * only `preFund` and `postDistribute` are present, and each is exactly
 * `{ programId, entrypoint: "credit!!", accounts: [ledger (w), ledger
 * vault ATA (w), owner ATA (w), Token program], staticData: [] }`.
 */
export function isX402WtfCreditChannel(
    hooks: ChannelHooks | undefined,
    programId: string,
    owner: string,
    mint: string,
): boolean {
    if (!hooks || hooks.postFund !== undefined || hooks.preDistribute !== undefined) return false;
    let expected: HookDescriptor;
    try {
        const ledger = ledgerAddressSync(programId, owner, mint);
        expected = descriptor(programId, [
            { address: ledger, writable: true },
            { address: tokenAccountSync(ledger, mint), writable: true },
            { address: tokenAccountSync(owner, mint), writable: true },
            { address: TOKEN_PROGRAM, writable: false },
        ]);
    } catch {
        return false;
    }
    return isExpectedDescriptor(hooks.preFund, expected) && isExpectedDescriptor(hooks.postDistribute, expected);
}

/** Callback authority under the V2 channel program. Phase 0 is `preFund`, 3 is `postDistribute`. */
export async function x402wtfHookAuthority(input: {
    readonly channel: string;
    readonly channelProgramId: string;
    readonly configHash: Uint8Array;
    readonly phase: HookPhase;
    readonly programId: string;
}): Promise<Address> {
    return await findCallbackAuthorityPda({
        channel: input.channel,
        configHash: input.configHash,
        phase: input.phase,
        programAddress: input.channelProgramId,
        target: input.programId,
    });
}

function ix(programId: string, accounts: Instruction['accounts'], data: Uint8Array): Instruction {
    return {
        accounts,
        data,
        programAddress: address(programId),
    };
}

const signer = (pubkey: string) => ({ address: address(pubkey), role: AccountRole.READONLY_SIGNER });
const writable = (pubkey: string) => ({ address: address(pubkey), role: AccountRole.WRITABLE });
const readonly = (pubkey: string) => ({ address: address(pubkey), role: AccountRole.READONLY });

/** Create the owner's ledger. `issuer` must be the program upgrade authority. */
export async function x402wtfInitializeInstruction(input: {
    readonly issuer: string;
    readonly mint: string;
    readonly owner: string;
    readonly programId: string;
}): Promise<Instruction> {
    const ledger = await x402wtfLedgerAddress(input.programId, input.owner, input.mint);
    const [programData] = await getProgramDerivedAddress({
        programAddress: address(LOADER),
        seeds: [new Uint8Array(getAddressEncoder().encode(address(input.programId)))],
    });
    return ix(
        input.programId,
        [
            { address: address(input.owner), role: AccountRole.WRITABLE_SIGNER },
            writable(ledger),
            readonly(input.mint),
            readonly(input.programId),
            readonly(programData),
            signer(input.issuer),
            readonly(SYSTEM_PROGRAM),
        ],
        new Uint8Array([INITIALIZE]),
    );
}

/** Owner deposits backing tokens. Credits are issued 1:1 in base units. */
export async function x402wtfDepositInstruction(input: {
    readonly amount: bigint;
    readonly mint: string;
    readonly owner: string;
    readonly programId: string;
}): Promise<Instruction> {
    const ledger = await x402wtfLedgerAddress(input.programId, input.owner, input.mint);
    const data = new Uint8Array(9);
    data[0] = DEPOSIT;
    writeU64(data, 1, input.amount);
    return ix(
        input.programId,
        [
            signer(input.owner),
            writable(ledger),
            writable(await tokenAccount(ledger, input.mint)),
            writable(await tokenAccount(input.owner, input.mint)),
            readonly(TOKEN_PROGRAM),
        ],
        data,
    );
}

/**
 * Owner and issuer bind one channel. The channel program is the trailing
 * account so the provider derives the channel under that deployment.
 */
export async function x402wtfAuthorizeInstruction(input: {
    readonly authorization: X402WtfAuthorization;
    readonly channelProgramId: string;
    readonly issuer: string;
    readonly mint: string;
    readonly owner: string;
    readonly programId: string;
}): Promise<Instruction> {
    const body = encodeX402WtfAuthorization(input.authorization);
    const data = new Uint8Array(1 + body.length);
    data[0] = AUTHORIZE;
    data.set(body, 1);
    const ledger = await x402wtfLedgerAddress(input.programId, input.owner, input.mint);
    return ix(
        input.programId,
        [
            signer(input.owner),
            signer(input.issuer),
            writable(ledger),
            writable(await tokenAccount(ledger, input.mint)),
            writable(await tokenAccount(input.owner, input.mint)),
            readonly(TOKEN_PROGRAM),
            readonly(input.channelProgramId),
        ],
        data,
    );
}

/** SPL Token `Approve` of exactly `cap` to the ledger PDA. */
export async function x402wtfApproveInstruction(input: {
    readonly cap: bigint;
    readonly mint: string;
    readonly owner: string;
    readonly programId: string;
}): Promise<Instruction> {
    const data = new Uint8Array(9);
    data[0] = SPL_APPROVE;
    writeU64(data, 1, input.cap);
    const ledger = await x402wtfLedgerAddress(input.programId, input.owner, input.mint);
    return ix(
        TOKEN_PROGRAM,
        [writable(await tokenAccount(input.owner, input.mint)), readonly(ledger), signer(input.owner)],
        data,
    );
}

/**
 * The two instructions that must land in their own transaction, before
 * `OpenWithHooks`: `[Approve(cap), authorize]`.
 */
export async function x402wtfAuthorizationInstructions(input: {
    readonly authorization: X402WtfAuthorization;
    readonly channelProgramId: string;
    readonly issuer: string;
    readonly mint: string;
    readonly owner: string;
    readonly programId: string;
}): Promise<readonly Instruction[]> {
    return [
        await x402wtfApproveInstruction({ ...input, cap: input.authorization.cap }),
        await x402wtfAuthorizeInstruction(input),
    ];
}

export async function x402wtfCancelUnfundedInstruction(input: {
    readonly issuer: string;
    readonly mint: string;
    readonly owner: string;
    readonly programId: string;
}): Promise<Instruction> {
    const ledger = await x402wtfLedgerAddress(input.programId, input.owner, input.mint);
    return ix(
        input.programId,
        [signer(input.owner), signer(input.issuer), writable(ledger)],
        new Uint8Array([CANCEL_UNFUNDED]),
    );
}

/** Next authorization nonce, or `undefined` when `data` is not a provider ledger. */
export function x402wtfLedgerNextNonce(data: Uint8Array): bigint | undefined {
    if (data.length !== X402WTF_LEDGER_LEN) return undefined;
    const nonce = new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(
        X402WTF_LEDGER_NONCE_OFFSET,
        true,
    );
    if (nonce === 0xffff_ffff_ffff_ffffn) return undefined;
    return nonce + 1n;
}
