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
    getAddressEncoder,
    getProgramDerivedAddress,
    getUtf8Encoder,
    type Instruction,
} from '@solana/kit';
import { findAssociatedTokenPda } from '@solana-program/token';

import { TOKEN_PROGRAM, USDC } from '../constants.js';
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

function writeU64(out: Uint8Array, offset: number, value: bigint): void {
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
