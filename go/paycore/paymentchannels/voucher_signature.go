package paymentchannels

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	"filippo.io/edwards25519"
	solana "github.com/gagliardetto/solana-go"
)

// ErrVoucherWeakPoint reports a voucher signer key or signature R that is a
// small-order point or a noncanonical encoding. Go's ed25519.Verify accepts
// both, but the Ed25519 precompile every claim runs through verifies strictly
// and refuses them, so a voucher carrying one can never be redeemed on chain.
var ErrVoucherWeakPoint = errors.New("voucher signature contains an invalid or small-order point")

// ErrVoucherSignatureMismatch reports a voucher signature that does not verify
// over the message under the signer key.
var ErrVoucherSignatureMismatch = errors.New("voucher signature verification failed")

// VerifyVoucherSignature verifies an Ed25519 voucher signature the way the
// on-chain precompile does: the signer key and the signature's R must be
// canonical points of more than small order, then the signature must verify
// over message. Every voucher verifier (MPP session, x402 batch-settlement)
// goes through here so none can accept a voucher the program refuses.
func VerifyVoucherSignature(signer solana.PublicKey, message []byte, signature solana.Signature) error {
	if !pointIsStrict(signer[:]) || !pointIsStrict(signature[:32]) {
		return ErrVoucherWeakPoint
	}
	if !ed25519.Verify(ed25519.PublicKey(signer[:]), message, signature[:]) {
		return ErrVoucherSignatureMismatch
	}
	return nil
}

// pointIsStrict rejects noncanonical encodings and small-order points,
// matching ed25519-dalek's verify_strict, which the precompile uses.
func pointIsStrict(encoded []byte) bool {
	point, err := new(edwards25519.Point).SetBytes(encoded)
	if err != nil {
		return false
	}
	if !bytes.Equal(point.Bytes(), encoded) {
		return false
	}
	return new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 0
}
