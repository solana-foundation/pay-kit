package txv1

import (
	"errors"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
)

type failingSigner struct{ testSigner }

func (failingSigner) Sign([]byte) (solana.Signature, error) {
	return solana.Signature{}, errors.New("hsm offline")
}

// cosignable is a version-1 transaction the payer signed, waiting for the
// sponsor in slot 0.
func cosignable(t *testing.T) (*Transaction, testSigner, testSigner) {
	t.Helper()
	payer, sponsor := newSigner(7), newSigner(9)
	loaded := uint32(MaxLoadedAccountsDataSizeBytes)
	limit := uint32(50_000)
	config := Config{ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimit: &loaded}
	tx, err := BuildPartiallySigned(V1, sponsor.PublicKey(),
		[]solana.Instruction{payerMemo(payer.PublicKey()), memo("second")}, solana.Hash{4}, config, payer)
	if err != nil {
		t.Fatal(err)
	}
	return tx, payer, sponsor
}

func TestAcceptedAndNegotiateAdvertised(t *testing.T) {
	if got := Accepted(nil); len(got) != 1 || got[0] != V0 {
		t.Fatalf("absent advertisement = %v, want [0]", got)
	}
	both := []paycore.TxVersion{0, 1}
	if got := Accepted(&both); len(got) != 2 {
		t.Fatalf("advertised [0,1] = %v", got)
	}
	if version, err := NegotiateAdvertised(&both, nil); err != nil || version != V1 {
		t.Fatalf("negotiate [0,1] = %d %v", version, err)
	}
	zero := paycore.TxVersion(0)
	if version, err := NegotiateAdvertised(&both, &zero); err != nil || version != V0 {
		t.Fatalf("negotiate [0,1] capped at 0 = %d %v", version, err)
	}
	onlyOne := []paycore.TxVersion{1}
	_, err := NegotiateAdvertised(&onlyOne, &zero)
	var coded *paycore.Error
	if !errors.As(err, &coded) || coded.Code != paycore.ErrCodeUnsupportedTxVersion {
		t.Fatalf("no common version: %v", err)
	}
}

func TestCosignFillsOnlyTheSignersSlot(t *testing.T) {
	tx, payer, sponsor := cosignable(t)
	if _, err := tx.VerifiedSignature(); err == nil {
		t.Fatal("a half-signed transaction reported a verified signature")
	}
	if err := tx.VerifyClientSignatures(ptrKey(sponsor.PublicKey())); err != nil {
		t.Fatalf("client signatures with the sponsor slot skipped: %v", err)
	}
	if err := tx.VerifyClientSignatures(ptrKey(payer.PublicKey())); !errors.Is(err, solanatx.ErrSignatureVerification) {
		t.Fatalf("account zero is not the named sponsor: %v", err)
	}
	signed, err := tx.Cosign(sponsor)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signed.VerifiedSignature()
	if err != nil || signature != signed.Signatures[0] {
		t.Fatalf("fully signed: %v", err)
	}
	if tx.Signatures[0] != (solana.Signature{}) {
		t.Fatal("Cosign mutated the original transaction")
	}
	if _, err := tx.Cosign(newSigner(3)); err == nil {
		t.Fatal("a stranger co-signed")
	}
	if _, err := tx.Cosign(failingSigner{sponsor}); err == nil {
		t.Fatal("a signer failure was swallowed")
	}
	if _, err := tx.WithSignature(2, solana.Signature{}); err == nil {
		t.Fatal("a signature outside the required slots was accepted")
	}
	if _, err := tx.WithSignature(-1, solana.Signature{}); err == nil {
		t.Fatal("a negative slot was accepted")
	}

	forged := *signed
	forged.Signatures = append([]solana.Signature(nil), signed.Signatures...)
	forged.Signatures[1][0] ^= 0xff
	if err := forged.VerifyClientSignatures(nil); !errors.Is(err, solanatx.ErrSignatureVerification) {
		t.Fatalf("forged payer signature: %v", err)
	}
	short := *signed
	short.Signatures = signed.Signatures[:1]
	if err := short.VerifyClientSignatures(nil); !errors.Is(err, solanatx.ErrSignatureVerification) {
		t.Fatalf("missing signature slot: %v", err)
	}
}

func ptrKey(key solana.PublicKey) *solana.PublicKey { return &key }

func TestSolanaViewMirrorsTheVersionOneMessage(t *testing.T) {
	tx, _, _ := cosignable(t)
	view := tx.SolanaView()
	if len(view.Message.AccountKeys) != len(tx.Message.AccountKeys) || len(view.Message.Instructions) != len(tx.Message.Instructions) {
		t.Fatalf("view %+v", view.Message)
	}
	for i, ix := range tx.Message.Instructions {
		got := view.Message.Instructions[i]
		if int(got.ProgramIDIndex) != int(ix.ProgramIDIndex) || string(got.Data) != string(ix.Data) || len(got.Accounts) != len(ix.Accounts) {
			t.Fatalf("instruction %d differs: %+v vs %+v", i, got, ix)
		}
	}
	view.Message.Instructions[0].Data[0] ^= 0xff
	if tx.Message.Instructions[0].Data[0] == view.Message.Instructions[0].Data[0] {
		t.Fatal("the view aliases the transaction's instruction data")
	}
	if _, err := tx.Sendable(); err == nil {
		t.Fatal("a version-1 transaction became a solana-go transaction")
	}
	v0, err := BuildPartiallySigned(V0, newSigner(7).PublicKey(), []solana.Instruction{memo("x")}, solana.Hash{1}, Config{}, newSigner(7))
	if err != nil {
		t.Fatal(err)
	}
	if sendable, err := v0.Sendable(); err != nil || sendable == nil {
		t.Fatalf("version-0 Sendable: %v", err)
	}
}

// Every proper prefix of a valid transaction is refused, never decoded
// into a shorter message and never a panic.
func TestDecodeRefusesEveryTruncation(t *testing.T) {
	v1, _, _ := cosignable(t)
	signer := newSigner(7)
	v0, err := BuildPartiallySigned(V0, signer.PublicKey(), []solana.Instruction{payerMemo(signer.PublicKey()), memo("y")}, solana.Hash{1}, Config{}, signer)
	if err != nil {
		t.Fatal(err)
	}
	for name, wire := range map[string][]byte{"version 1": v1.Bytes(), "version 0": v0.Bytes()} {
		if _, err := Decode(wire); err != nil {
			t.Fatalf("%s: positive control: %v", name, err)
		}
		for n := 0; n < len(wire); n++ {
			if _, err := Decode(wire[:n]); err == nil {
				t.Fatalf("%s: a %d-byte prefix of %d decoded", name, n, len(wire))
			}
		}
	}
	if _, err := DecodeBase64("not base64!"); err == nil {
		t.Fatal("invalid base64 decoded")
	}
}

func TestIsWritableFollowsTheHeader(t *testing.T) {
	tx, payer, sponsor := cosignable(t)
	message := &tx.Message
	keys := message.AccountKeys
	if !keys[0].Equals(sponsor.PublicKey()) || !keys[1].Equals(payer.PublicKey()) {
		t.Fatalf("signer order %v", keys)
	}
	if !message.IsWritable(0) || !message.IsSigner(0) || !message.IsSigner(1) {
		t.Fatal("the fee payer must be a writable signer")
	}
	if message.IsWritable(1) {
		t.Fatal("the read-only signer is writable")
	}
	program := len(keys) - 1
	if message.IsWritable(program) || message.IsSigner(program) {
		t.Fatal("the memo program is writable or a signer")
	}
	if _, ok := message.ProgramID(Instruction{ProgramIDIndex: uint8(len(keys))}); ok {
		t.Fatal("an out-of-range program index resolved")
	}
}

func budgetInstruction(data ...byte) solana.Instruction {
	return solana.NewInstruction(ComputeBudgetProgram, solana.AccountMetaSlice{}, data)
}

func TestDeclaredBudgetRefusesDuplicatesAndUnknownInstructions(t *testing.T) {
	signer := newSigner(7)
	limit := budgetInstruction(SetUnitLimitTag, 0x40, 0x0d, 0x03, 0) // 200,000
	price := budgetInstruction(SetUnitPriceTag, 1, 0, 0, 0, 0, 0, 0, 0)
	loaded := budgetInstruction(SetLoadedAccountsDataSizeLimitTag, 0, 0, 1, 0)
	build := func(instructions ...solana.Instruction) *Message {
		t.Helper()
		tx, err := BuildPartiallySigned(V0, signer.PublicKey(), append(instructions, memo("x")), solana.Hash{1}, Config{}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return &tx.Message
	}
	declared, err := Declared(build(limit, price, loaded))
	if err != nil || *declared.UnitLimit != 200_000 || *declared.UnitPriceMicroLamports != 1 ||
		*declared.LoadedAccountsDataSizeLimit != 1<<16 || len(declared.InstructionIndexes) != 3 {
		t.Fatalf("declared %+v, %v", declared, err)
	}
	for name, instructions := range map[string][]solana.Instruction{
		"duplicate limit":  {limit, limit},
		"duplicate price":  {price, price},
		"duplicate loaded": {loaded, loaded},
		"heap request":     {budgetInstruction(1, 0, 0, 1, 0)},
		"short price":      {budgetInstruction(SetUnitPriceTag, 1)},
	} {
		if _, err := Declared(build(instructions...)); !IsKind(err, KindUnexpectedInstruction) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if fee, err := PriorityFeeOf(build(limit, price)); err != nil || fee != 1 {
		t.Errorf("priority fee of an explicit limit = %d %v", fee, err)
	}
	if _, err := PriorityFeeOf(build(price, price)); err == nil {
		t.Error("a malformed budget priced")
	}
	if err := CheckV1BudgetCaps(build(limit), 1, 1, LoadedPresent); err != nil {
		t.Errorf("version-0 messages carry no version-1 header caps: %v", err)
	}
}

func TestCheckLimitsBoundsVersionOneShapes(t *testing.T) {
	tx, _, _ := cosignable(t)
	if err := CheckLimits(tx, V1); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	many := *tx
	many.Message.AccountKeys = make(solana.PublicKeySlice, V1MaxAddresses+1)
	if err := CheckLimits(&many, V1); !IsKind(err, KindInvalid) {
		t.Errorf("too many addresses: %v", err)
	}
	many = *tx
	many.Message.Instructions = make([]Instruction, V1MaxInstructions+1)
	if err := CheckLimits(&many, V1); !IsKind(err, KindInvalid) {
		t.Errorf("too many instructions: %v", err)
	}
	many = *tx
	many.Message.Header.NumRequiredSignatures = V1MaxSignatures + 1
	if err := CheckLimits(&many, V1); !IsKind(err, KindInvalid) {
		t.Errorf("too many signatures: %v", err)
	}
	tables := *tx
	tables.Message.LookupTableCount = 1
	if _, err := CheckEnvelope(&tables, []Version{V1}); !IsKind(err, KindInvalid) {
		t.Errorf("lookup tables: %v", err)
	}
	if _, err := ParseVersion(2); !IsKind(err, KindInvalid) {
		t.Errorf("version 2: %v", err)
	}
	if _, err := BuildPartiallySigned(Version(2), newSigner(1).PublicKey(), nil, solana.Hash{}, Config{}, newSigner(1)); err == nil {
		t.Error("an unknown version was built")
	}
	if _, err := BuildPartiallySigned(V1, newSigner(1).PublicKey(), []solana.Instruction{budgetInstruction(SetUnitPriceTag, 1, 0, 0, 0, 0, 0, 0, 0)},
		solana.Hash{}, V1ConfigFor(1000, 0), newSigner(1)); err == nil {
		t.Error("a version-1 transaction with a ComputeBudget instruction was built")
	}
	if _, err := BuildPartiallySigned(V1, newSigner(1).PublicKey(), []solana.Instruction{memo("x")},
		solana.Hash{}, V1ConfigFor(1000, 0), newSigner(2)); err == nil {
		t.Error("a version-1 transaction was signed by a non-signer")
	}
	if _, err := BuildPartiallySigned(V1, newSigner(1).PublicKey(), []solana.Instruction{memo("x")},
		solana.Hash{}, V1ConfigFor(1000, 0), failingSigner{newSigner(1)}); err == nil {
		t.Error("a version-1 signer failure was swallowed")
	}
}
