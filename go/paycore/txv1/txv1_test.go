package txv1

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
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

func kindOf(err error) ErrorKind {
	var policy *Error
	if errors.As(err, &policy) {
		return policy.Kind
	}
	return 0
}

func TestParseVersionsIsStrict(t *testing.T) {
	if versions, present, err := ParseVersions(nil, "f"); err != nil || present || versions != nil {
		t.Fatal("absent must stay absent")
	}
	if versions, present, err := ParseVersions(json.RawMessage(`null`), "f"); err != nil || present || versions != nil {
		t.Fatal("null must stay absent")
	}
	versions, present, err := ParseVersions(json.RawMessage(`[0, 1]`), "f")
	if err != nil || !present || len(versions) != 2 || versions[0] != V0 || versions[1] != V1 {
		t.Fatalf("[0, 1]: %v %v %v", versions, present, err)
	}
	versions, present, err = ParseVersions(json.RawMessage(`[]`), "f")
	if err != nil || !present || len(versions) != 0 || len(AcceptedVersions(versions, present)) != 0 {
		t.Fatal("present and empty accepts nothing (RULINGS T2)")
	}
	for _, bad := range []string{`["legacy"]`, `[2]`, `[true]`, `[1.0]`, `["1"]`, `0`} {
		if _, _, err := ParseVersions(json.RawMessage(bad), "f"); kindOf(err) != KindInvalid {
			t.Fatalf("%s: error = %v, want invalid", bad, err)
		}
	}
}

func TestNegotiateRefusalsAreUnsupportedVersion(t *testing.T) {
	v0 := V0
	if _, err := Negotiate([]Version{V1}, &v0); kindOf(err) != KindUnsupportedVersion {
		t.Fatalf("error = %v, want unsupported version", err)
	}
	if _, err := Negotiate([]Version{}, nil); kindOf(err) != KindUnsupportedVersion {
		t.Fatalf("error = %v, want unsupported version", err)
	}
}

func TestEnvelopeAndBudgetRefusalKinds(t *testing.T) {
	signer := newSigner(7)
	build := func(text string, config Config) *Transaction {
		t.Helper()
		tx, err := BuildPartiallySigned(V1, signer.PublicKey(), []solana.Instruction{memo(text)}, solana.Hash{7}, config, signer)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	tx := build("hello", V1ConfigFor(200_000, 0))
	if _, err := CheckEnvelope(tx, []Version{V0}); kindOf(err) != KindUnsupportedVersion {
		t.Fatalf("error = %v, want unsupported version", err)
	}
	if _, err := CheckEnvelope(tx, []Version{V0, V1}); err != nil {
		t.Fatalf("CheckEnvelope: %v", err)
	}
	big := &Transaction{Message: tx.Message, Signatures: tx.Signatures, wire: make([]byte, V1MaxTransactionBytes+1)}
	if _, err := CheckEnvelope(big, []Version{V1}); kindOf(err) != KindInvalid {
		t.Fatalf("error = %v, want over the 4096-byte limit", err)
	}

	limit := uint32(300)
	fee := uint64(1501) // ceil(1501 * 1e6 / 300) > 5e6 micro-lamports per unit
	loaded := uint32(1 << 20)
	overPrice := build("x", Config{PriorityFeeLamports: &fee, ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimit: &loaded})
	if err := CheckV1BudgetCaps(&overPrice.Message, 400_000, 5_000_000, LoadedPresent); kindOf(err) != KindComputePriceOverCap {
		t.Fatalf("error = %v, want price over cap", err)
	}
	fee = 1500
	atPrice := build("x", Config{PriorityFeeLamports: &fee, ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimit: &loaded})
	if err := CheckV1BudgetCaps(&atPrice.Message, 400_000, 5_000_000, LoadedPresent); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	if err := CheckV1BudgetCaps(&atPrice.Message, 299, 5_000_000, LoadedPresent); kindOf(err) != KindComputeLimitOverCap {
		t.Fatalf("error = %v, want limit over cap", err)
	}
	noLoaded := build("x", Config{ComputeUnitLimit: &limit})
	if err := CheckV1BudgetCaps(&noLoaded.Message, 400_000, 5_000_000, LoadedPresent); kindOf(err) != KindInvalid {
		t.Fatalf("error = %v, want missing loaded-accounts limit", err)
	}
	heap := uint32(64 * 1024)
	withHeap := build("x", Config{ComputeUnitLimit: &limit, HeapSize: &heap})
	if err := RejectV1HeapRequest(&withHeap.Message); kindOf(err) != KindInvalid {
		t.Fatalf("error = %v, want heap request refused", err)
	}
}

func TestPriorityFeeUsesTheImplicitLimit(t *testing.T) {
	signer := newSigner(7)
	price := solana.NewInstruction(ComputeBudgetProgram, solana.AccountMetaSlice{}, []byte{SetUnitPriceTag, 0x89, 0x13, 0, 0, 0, 0, 0, 0}) // 5001
	tx, err := BuildPartiallySigned(V0, signer.PublicKey(), []solana.Instruction{price, memo("a"), memo("b")}, solana.Hash{1}, Config{}, signer)
	if err != nil {
		t.Fatal(err)
	}
	// Two non-budget instructions budget 400,000 units: ceil(400000 * 5001 / 1e6) = 2001.
	if err := CheckPriorityFee(&tx.Message, MaxSponsoredPriorityFeeLamports); kindOf(err) != KindComputePriceOverCap {
		t.Fatalf("error = %v, want sponsored fee over cap", err)
	}
}

func TestLegacyAndV0DecodeKeepSignedBytes(t *testing.T) {
	payer := newSigner(7)
	legacy, err := solana.NewTransaction([]solana.Instruction{memo("x")}, solana.Hash{1}, solana.TransactionPayer(payer.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []Format{FormatLegacy, FormatV0} {
		if format == FormatV0 {
			legacy.Message.SetVersion(solana.MessageVersionV0)
		}
		if _, err := legacy.Sign(func(solana.PublicKey) *solana.PrivateKey { return &payer.key }); err != nil {
			t.Fatal(err)
		}
		wire, err := legacy.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := Decode(wire)
		if err != nil {
			t.Fatalf("format %d: %v", format, err)
		}
		if decoded.Message.Format != format || !bytes.Equal(decoded.Bytes(), wire) {
			t.Fatalf("format %d does not round-trip", format)
		}
		if err := decoded.VerifySignatures(); err != nil {
			t.Fatalf("format %d: %v", format, err)
		}
		if decoded.Message.PolicyVersion() != V0 {
			t.Fatal("legacy and version 0 are policed as version 0")
		}
	}
}

func TestVerifySignaturesRefusesAnEmptySlot(t *testing.T) {
	payer, sponsor := newSigner(7), newSigner(9)
	tx, err := BuildPartiallySigned(V1, sponsor.PublicKey(), []solana.Instruction{payerMemo(payer.PublicKey())}, solana.Hash{3}, V1ConfigFor(1000, 0), payer)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.VerifySignatures(); err == nil {
		t.Fatal("a zeroed fee-payer slot verified")
	}
	signature, err := sponsor.Sign(tx.Message.SignedBytes())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := tx.WithSignature(0, signature)
	if err != nil {
		t.Fatal(err)
	}
	if err := signed.VerifySignatures(); err != nil {
		t.Fatalf("fully signed: %v", err)
	}
}

func TestDecodeRefusesHalfFeeMaskAndBadHeader(t *testing.T) {
	signer := newSigner(7)
	tx, err := BuildPartiallySigned(V1, signer.PublicKey(), []solana.Instruction{memo("x")}, solana.Hash{2}, Config{}, signer)
	if err != nil {
		t.Fatal(err)
	}
	half := append([]byte(nil), tx.Bytes()...)
	half[4] = 0b01 // one of the two priority-fee bits
	if _, err := Decode(half); err == nil {
		t.Fatal("a half-set priority-fee mask must be refused")
	}
	badHeader := append([]byte(nil), tx.Bytes()...)
	badHeader[3] = 3 // readonly unsigned past the static keys
	if _, err := Decode(badHeader); err == nil || !strings.Contains(err.Error(), "header") {
		t.Fatalf("error = %v, want header refused", err)
	}
	if !tx.Message.IsSigner(0) || tx.Message.IsSigner(1) || tx.Message.IsSigner(-1) {
		t.Fatal("IsSigner must follow the header's required-signature count")
	}
}
