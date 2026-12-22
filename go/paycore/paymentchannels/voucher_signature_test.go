package paymentchannels

import (
	"crypto/ed25519"
	"errors"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
)

func testSeed() []byte {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	return seed
}

func TestVerifyVoucherSignatureRefusesWeakPoints(t *testing.T) {
	message := []byte("voucher message")

	key, identityR := testutil.ForgeIdentityRSignature(testSeed(), message)
	if !ed25519.Verify(ed25519.PublicKey(key[:]), message, identityR[:]) {
		t.Fatal("fixture: the identity-R forgery must pass cofactorless verification")
	}
	if err := VerifyVoucherSignature(key, message, identityR); !errors.Is(err, ErrVoucherWeakPoint) {
		t.Fatalf("identity R: err = %v, want ErrVoucherWeakPoint", err)
	}

	weakKey, anyMessage := testutil.ForgeSmallOrderKeySignature()
	if !ed25519.Verify(ed25519.PublicKey(weakKey[:]), message, anyMessage[:]) {
		t.Fatal("fixture: the small-order-key forgery must pass cofactorless verification")
	}
	if err := VerifyVoucherSignature(weakKey, message, anyMessage); !errors.Is(err, ErrVoucherWeakPoint) {
		t.Fatalf("small-order key: err = %v, want ErrVoucherWeakPoint", err)
	}
}

func TestVerifyVoucherSignatureAcceptsHonestAndRefusesForeign(t *testing.T) {
	private := ed25519.NewKeyFromSeed(testSeed())
	key := solana.PublicKeyFromBytes(private.Public().(ed25519.PublicKey))
	message := []byte("voucher message")
	var signature solana.Signature
	copy(signature[:], ed25519.Sign(private, message))

	if err := VerifyVoucherSignature(key, message, signature); err != nil {
		t.Fatalf("honest signature: %v", err)
	}
	if err := VerifyVoucherSignature(key, []byte("other message"), signature); !errors.Is(err, ErrVoucherSignatureMismatch) {
		t.Fatalf("other message: err = %v, want ErrVoucherSignatureMismatch", err)
	}
}

func TestPointIsStrict(t *testing.T) {
	if pointIsStrict(testutil.IdentityPoint()) {
		t.Fatal("accepted the identity")
	}
	if pointIsStrict(make([]byte, 32)) {
		t.Fatal("accepted an order-four point")
	}
	if !pointIsStrict(ed25519.NewKeyFromSeed(testSeed()).Public().(ed25519.PublicKey)) {
		t.Fatal("rejected an ordinary public key")
	}
}
