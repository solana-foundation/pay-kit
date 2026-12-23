package testutil

import (
	"crypto/ed25519"
	"crypto/sha512"
	"fmt"

	"filippo.io/edwards25519"
	solana "github.com/gagliardetto/solana-go"
)

// IdentityPoint returns the encoded Ed25519 identity, a small-order point.
func IdentityPoint() []byte {
	point := make([]byte, 32)
	point[0] = 1
	return point
}

// ForgeIdentityRSignature signs message under seed's key with R the identity
// point and S = k * a. A cofactorless verifier (Go's ed25519.Verify) accepts
// it; verify_strict and the Solana Ed25519 precompile refuse a small-order R.
func ForgeIdentityRSignature(seed, message []byte) (solana.PublicKey, solana.Signature) {
	if len(seed) != ed25519.SeedSize {
		panic(fmt.Sprintf("seed must be %d bytes, got %d", ed25519.SeedSize, len(seed)))
	}
	key := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	expanded := sha512.Sum512(seed)
	a, err := new(edwards25519.Scalar).SetBytesWithClamping(expanded[:32])
	if err != nil {
		panic(err)
	}
	digest := sha512.New()
	digest.Write(IdentityPoint())
	digest.Write(key)
	digest.Write(message)
	k, err := new(edwards25519.Scalar).SetUniformBytes(digest.Sum(nil))
	if err != nil {
		panic(err)
	}
	var signature solana.Signature
	copy(signature[:32], IdentityPoint())
	copy(signature[32:], new(edwards25519.Scalar).Multiply(k, a).Bytes())
	return solana.PublicKeyFromBytes(key), signature
}

// ForgeSmallOrderKeySignature returns the identity point as a key and a
// signature (R = [s]B, S = s) that verifies cofactorlessly under it for every
// message; verify_strict and the precompile refuse the small-order key.
func ForgeSmallOrderKeySignature() (solana.PublicKey, solana.Signature) {
	wide := sha512.Sum512([]byte("small-order-key"))
	s, err := new(edwards25519.Scalar).SetUniformBytes(wide[:])
	if err != nil {
		panic(err)
	}
	var signature solana.Signature
	copy(signature[:32], new(edwards25519.Point).ScalarBaseMult(s).Bytes())
	copy(signature[32:], s.Bytes())
	return solana.PublicKeyFromBytes(IdentityPoint()), signature
}
