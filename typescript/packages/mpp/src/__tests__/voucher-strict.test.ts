import { ed25519 } from '@noble/curves/ed25519';
import { getBase58Decoder } from '@solana/kit';
import { expect, test } from 'vitest';

import { encodeVoucherMessage, verifyVoucherSignature } from '../shared/voucher.js';

const voucher = { channelId: '11111111111111111111111111111111', cumulativeAmount: '1' };
const base58 = getBase58Decoder();

test('rejects identity R with weak and ordinary signers', async () => {
    const signature = new Uint8Array(64);
    signature[0] = 1;
    const identity = signature.slice(0, 32);
    const ordinary = ed25519.getPublicKey(new Uint8Array(32).fill(7));
    for (const signer of [identity, ordinary]) {
        expect(
            await verifyVoucherSignature({
                signatureBase58: base58.decode(signature),
                signerBase58: base58.decode(signer),
                voucher,
            }),
        ).toBe(false);
    }
});

test('accepts ordinary voucher signatures', async () => {
    const secret = new Uint8Array(32).fill(7);
    const signature = ed25519.sign(encodeVoucherMessage(voucher), secret);
    expect(
        await verifyVoucherSignature({
            signatureBase58: base58.decode(signature),
            signerBase58: base58.decode(ed25519.getPublicKey(secret)),
            voucher,
        }),
    ).toBe(true);
});
