// Whether the payer's token account can take the refund of a sealed channel.
//
// Mirrors `rust/crates/kit/src/core/payment_channel/payer_refund.rs` and
// `token_account.rs`: a sealed `distribute` never fails on an unusable refund
// account, it sends the refund to the protocol treasury instead. The server
// looks at the account first.

import { type Address, address, getAddressDecoder, getBase64Codec } from '@solana/kit';
import { findAssociatedTokenPda } from '@solana-program/token';

/** Base length of a token account; Token-2022 appends its extensions after it. */
const TOKEN_ACCOUNT_LENGTH = 165;
const STATE_OFFSET = 108;
const STATE_INITIALIZED = 1;
const STATE_FROZEN = 2;
/** `AccountType::Account`, which precedes the Token-2022 extensions. */
const ACCOUNT_TYPE_ACCOUNT = 2;
/** The only extension the program pays into; every Token-2022 ATA carries it. */
const EXTENSION_IMMUTABLE_OWNER = 7;

/** The read {@link payerRefundBlocker} needs. */
export interface RefundAccountRpc {
    getAccountInfo(
        address: Address,
        config: { readonly commitment: 'confirmed'; readonly encoding: 'base64' },
    ): { send(): Promise<{ value: { data: readonly [string, string]; owner: string } | null }> };
}

/** Why the payer's token account cannot take a refund; `undefined` when it can. Throws when the read fails. */
export async function payerRefundBlocker(
    rpc: RefundAccountRpc,
    args: { readonly mint: string; readonly payer: string; readonly tokenProgram: string },
): Promise<string | undefined> {
    const [account] = await findAssociatedTokenPda({
        mint: address(args.mint),
        owner: address(args.payer),
        tokenProgram: address(args.tokenProgram),
    });
    const { value } = await rpc.getAccountInfo(account, { commitment: 'confirmed', encoding: 'base64' }).send();
    if (!value) return 'does not exist';
    if (value.owner !== args.tokenProgram) return "is not owned by the channel's token program";
    const data = getBase64Codec().encode(value.data[0]) as Uint8Array;
    if (data.length < TOKEN_ACCOUNT_LENGTH) return 'is not an initialized token account';
    if (data[STATE_OFFSET] === STATE_FROZEN) return 'is frozen';
    if (data[STATE_OFFSET] !== STATE_INITIALIZED) return 'is not initialized';
    const pubkey = getAddressDecoder();
    if (pubkey.decode(data, 0) !== args.mint || pubkey.decode(data, 32) !== args.payer) {
        return "is not held by the payer for the channel's mint";
    }
    if (hasUnsupportedExtension(data)) return 'carries an extension the program does not pay into';
    return undefined;
}

/** Anything but `ImmutableOwner`, and any list that cannot be read, is unsupported. */
function hasUnsupportedExtension(data: Uint8Array): boolean {
    if (data.length === TOKEN_ACCOUNT_LENGTH) return false;
    if (data[TOKEN_ACCOUNT_LENGTH] !== ACCOUNT_TYPE_ACCOUNT) return true;
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    let cursor = TOKEN_ACCOUNT_LENGTH + 1;
    while (cursor < data.length) {
        // Zero padding ends the list.
        if (data.subarray(cursor).every(byte => byte === 0)) return false;
        if (cursor + 4 > data.length || view.getUint16(cursor, true) !== EXTENSION_IMMUTABLE_OWNER) return true;
        cursor += 4 + view.getUint16(cursor + 2, true);
    }
    return cursor > data.length;
}
