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

// Fixed-width Ed25519 scalar encoding, also used for the SHA-512 challenge.
function integerFromLittleEndian(bytes: Uint8Array): bigint {
    return BigInt(`0x${Buffer.from(bytes).reverse().toString('hex')}`);
}

function scalarBytes(value: bigint): Uint8Array {
    return Uint8Array.from(Buffer.from(value.toString(16).padStart(64, '0'), 'hex').reverse());
}

test.each(['signature', 'signer'] as const)('rejects mixed-order %s points accepted by Noble', async kind => {
    const key = ed25519.utils.getExtendedPublicKey(new Uint8Array(32).fill(7));
    const point = ed25519.ExtendedPoint;
    // (0, -1) is the order-two point; adding it preserves the prime-order component.
    const torsion = point.fromAffine({ x: 0n, y: (1n << 255n) - 20n });
    const signer = kind === 'signer' ? key.point.add(torsion) : key.point;
    const message = encodeVoucherMessage(voucher);
    // At most 32 deterministic nonces to find an odd challenge for the mixed key.
    for (let nonce = 1n; nonce <= 32n; nonce++) {
        const ordinary = point.BASE.multiply(nonce);
        const commitment = kind === 'signature' ? ordinary.add(torsion) : ordinary;
        const transcript = new Uint8Array(64 + message.length);
        transcript.set(commitment.toRawBytes());
        transcript.set(signer.toRawBytes(), 32);
        transcript.set(message, 64);
        const challenge =
            integerFromLittleEndian(new Uint8Array(await crypto.subtle.digest('SHA-512', transcript))) %
            ed25519.CURVE.n;
        if (kind === 'signer' && challenge % 2n === 0n) continue;
        const scalar = (nonce + challenge * key.scalar) % ed25519.CURVE.n;
        const signature = new Uint8Array(64);
        signature.set(commitment.toRawBytes());
        signature.set(scalarBytes(scalar), 32);
        expect(ed25519.verify(signature, message, signer.toRawBytes(), { zip215: false })).toBe(true);
        // The exact settlement equation retains a nonzero torsion component.
        expect(commitment.add(signer.multiply(challenge)).equals(point.BASE.multiply(scalar))).toBe(false);
        expect(
            await verifyVoucherSignature({
                signatureBase58: base58.decode(signature),
                signerBase58: base58.decode(signer.toRawBytes()),
                voucher,
            }),
        ).toBe(false);
        return;
    }
    throw new Error('No odd challenge found in the fixed nonce range');
});
