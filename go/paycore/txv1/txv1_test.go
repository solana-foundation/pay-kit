package txv1

import (
	"bytes"
	"crypto/ed25519"
	"math"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
)

type testSigner struct{ key solana.PrivateKey }

func (s testSigner) PublicKey() solana.PublicKey { return s.key.PublicKey() }
func (s testSigner) Sign(payload []byte) (solana.Signature, error) {
	return s.key.Sign(payload)
}

func newSigner(seed byte) testSigner {
	return testSigner{key: solana.PrivateKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)))}
}

func memo(text string) solana.Instruction {
	return solana.NewInstruction(solana.MustPublicKeyFromBase58("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"), nil, []byte(text))
}

func payerMemo(payer solana.PublicKey) solana.Instruction {
	return solana.NewInstruction(
		solana.MustPublicKeyFromBase58("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"),
		solana.AccountMetaSlice{solana.Meta(payer).SIGNER()},
		[]byte("hello"),
	)
}

func TestV1BuildDecodeRoundTrip(t *testing.T) {
	signer := newSigner(7)
	feePayer := newSigner(9).PublicKey()
	config := V1ConfigFor(200_000, 5)
	tx, err := BuildPartiallySigned(V1, feePayer, []solana.Instruction{payerMemo(signer.PublicKey())}, solana.Hash{1}, config, signer)
	if err != nil {
		t.Fatal(err)
	}
	if tx.Bytes()[0] != 0x81 {
		t.Fatalf("prefix %#x", tx.Bytes()[0])
	}
	decoded, err := Decode(tx.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Message.PolicyVersion() != V1 || *decoded.Message.Config.ComputeUnitLimit != 200_000 {
		t.Fatalf("decoded %+v", decoded.Message.Config)
	}
	if *decoded.Message.Config.PriorityFeeLamports != 1 { // ceil(200000*5/1e6)
		t.Fatalf("priority fee %d", *decoded.Message.Config.PriorityFeeLamports)
	}
	if !decoded.Signatures[1].Verify(signer.PublicKey(), decoded.Message.SignedBytes()) {
		t.Fatal("payer signature does not verify over the version-1 message")
	}
	if !decoded.Signatures[0].IsZero() {
		t.Fatal("fee payer slot must stay empty")
	}
}

func TestDecodeRefusesTrailingBytesAndBadPrefix(t *testing.T) {
	signer := newSigner(7)
	for _, version := range []Version{V0, V1} {
		tx, err := BuildPartiallySigned(version, signer.PublicKey(), []solana.Instruction{memo("x")}, solana.Hash{2}, V1ConfigFor(1, 0), signer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(append(append([]byte{}, tx.Bytes()...), 0)); err == nil {
			t.Fatalf("version %d: trailing byte accepted", version)
		}
	}
	if _, err := Decode([]byte{0x82, 0, 0}); err == nil || !strings.Contains(err.Error(), "prefix") {
		t.Fatalf("unknown prefix: %v", err)
	}
}

func TestNegotiate(t *testing.T) {
	v0 := V0
	if got, err := Negotiate(AcceptedVersions(nil, false), nil); err != nil || got != V0 {
		t.Fatalf("absent: %v %v", got, err)
	}
	if got, err := Negotiate([]Version{V0, V1}, nil); err != nil || got != V1 {
		t.Fatalf("both: %v %v", got, err)
	}
	if got, err := Negotiate([]Version{V0, V1}, &v0); err != nil || got != V0 {
		t.Fatalf("capped: %v %v", got, err)
	}
	if _, err := Negotiate([]Version{V1}, &v0); err == nil {
		t.Fatal("empty intersection accepted")
	}
	if _, err := Negotiate(AcceptedVersions([]Version{}, true), nil); err == nil {
		t.Fatal("empty advertisement accepted")
	}
}

func TestV1BudgetCaps(t *testing.T) {
	signer := newSigner(7)
	limit := uint32(500_000)
	tx, err := BuildPartiallySigned(V1, signer.PublicKey(), []solana.Instruction{memo("x")}, solana.Hash{}, Config{ComputeUnitLimit: &limit}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckV1BudgetCaps(&tx.Message, 400_000, 5_000_000, LoadedPresent); err == nil {
		t.Fatal("over-cap unit limit accepted")
	}
	if err := CheckV1BudgetCaps(&tx.Message, 600_000, 5_000_000, LoadedPresent); err == nil ||
		!strings.Contains(err.Error(), "loaded accounts") {
		t.Fatalf("missing loaded limit: %v", err)
	}
}

func TestCeilDivSaturates(t *testing.T) {
	if got := ceilDiv(math.MaxUint64, 1_000_000, 1); got != math.MaxUint64 {
		t.Fatalf("got %d", got)
	}
	if got := PriorityFeeLamports(200_001, 1); got != 1 {
		t.Fatalf("got %d", got)
	}
}

func TestWithSignatureCoSignsEveryFormat(t *testing.T) {
	payer, sponsor := newSigner(7), newSigner(9)
	for _, version := range []Version{V0, V1} {
		tx, err := BuildPartiallySigned(version, sponsor.PublicKey(), []solana.Instruction{payerMemo(payer.PublicKey())}, solana.Hash{3}, V1ConfigFor(1000, 0), payer)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := sponsor.Sign(tx.Message.SignedBytes())
		if err != nil {
			t.Fatal(err)
		}
		signed, err := tx.WithSignature(0, signature)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := Decode(signed.Bytes())
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		for i, key := range decoded.Message.AccountKeys[:2] {
			if !decoded.Signatures[i].Verify(key, decoded.Message.SignedBytes()) {
				t.Fatalf("version %d: slot %d does not verify", version, i)
			}
		}
	}
}
