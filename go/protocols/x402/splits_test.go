package x402

import (
	"encoding/json"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

func splitTerms(splits string) SplitTerms {
	return SplitTerms{
		PayTo:  solana.NewWallet().PublicKey().String(),
		Amount: "1000",
		Asset:  "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
		Splits: json.RawMessage(splits),
	}
}

// scheme_exact_svm.md §5: terms are validated before anything is signed.
func TestPaymentLegsRefuseMalformedTerms(t *testing.T) {
	other := solana.NewWallet().PublicKey().String()
	leg := func(fields string) string { return `[{"payTo":"` + other + `",` + fields + `}]` }
	cases := map[string]struct {
		splits string
		reason string
	}{
		"zero":            {leg(`"amount":"0"`), ReasonSplitsInvalid},
		"leading zero":    {leg(`"amount":"0250"`), ReasonSplitsInvalid},
		"negative":        {leg(`"amount":"-1"`), ReasonSplitsInvalid},
		"fraction":        {leg(`"amount":"1.5"`), ReasonSplitsInvalid},
		"numeric":         {leg(`"amount":250`), ReasonSplitsInvalid},
		"overflow":        {leg(`"amount":"18446744073709551616"`), ReasonSplitsInvalid},
		"null label":      {leg(`"amount":"250","memo":null`), ReasonSplitsInvalid},
		"string flag":     {leg(`"amount":"250","ataCreationRequired":"true"`), ReasonSplitsInvalid},
		"other asset":     {leg(`"amount":"250","asset":"Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB"`), ReasonSplitsInvalid},
		"not an array":    {`{"amount":"250","payTo":"` + other + `"}`, ReasonSplitsInvalid},
		"duplicate":       {`[{"payTo":"` + other + `","amount":"1"},{"payTo":"` + other + `","amount":"1"}]`, ReasonSplitsInvalid},
		"no remainder":    {leg(`"amount":"1000"`), ReasonSplitRemainderNotPositive},
		"over the amount": {leg(`"amount":"1001"`), ReasonSplitRemainderNotPositive},
	}
	for name, tc := range cases {
		_, err := splitTerms(tc.splits).PaymentLegs()
		if !errIsVerify(err, tc.reason) {
			t.Errorf("%s: %v, want %s", name, err, tc.reason)
		}
	}
	legs, err := splitTerms(leg(`"amount":"250","memo":"fee"`)).PaymentLegs()
	if err != nil || len(legs) != 2 || legs[0].Amount != 750 || legs[1].Amount != 250 {
		t.Fatalf("valid terms: %+v %v", legs, err)
	}
}

func TestSplitPolicyHoldsTheSponsorsCommitments(t *testing.T) {
	other := solana.NewWallet().PublicKey().String()
	terms := splitTerms(`[{"payTo":"` + other + `","amount":"250","ataCreationRequired":true}]`)
	if _, err := terms.ValidatePolicy(SplitPolicy{MaxSplits: 0, AtaCreationSponsored: true}); !errIsVerify(err, ReasonSplitCountExceeded) {
		t.Errorf("unadvertised splits: %v", err)
	}
	if _, err := terms.ValidatePolicy(SplitPolicy{MaxSplits: 8}); !errIsVerify(err, ReasonSplitATACreationUnauthorized) {
		t.Errorf("unsponsored ATA creation: %v", err)
	}
	if _, err := terms.ValidatePolicy(SplitPolicy{MaxSplits: 8, AtaCreationSponsored: true}); err != nil {
		t.Errorf("honoured: %v", err)
	}
}

// splitFixture pays 750 to payTo and 250 to a split, all from one authority.
type splitFixture struct {
	s3Fixture
	split, splitDest solana.PublicKey
}

func newSplitFixture(t *testing.T) splitFixture {
	f := splitFixture{s3Fixture: newS3Fixture(t), split: solana.NewWallet().PublicKey()}
	f.splitDest = sourceATA(t, f.split, f.mint)
	return f
}

func (f splitFixture) req() TransferRequirements {
	req := f.s3Fixture.req(1000)
	req.Legs = []PaymentLeg{{Owner: f.payTo, Amount: 750}, {Owner: f.split, Amount: 250}}
	return req
}

func (f splitFixture) tx(t *testing.T, legs ...solana.Instruction) *solana.Transaction {
	ixs := []solana.Instruction{
		makeComputeBudgetIx(2, []byte{200, 0, 0, 0}),
		makeComputeBudgetIx(3, []byte{1, 0, 0, 0, 0, 0, 0, 0}),
	}
	return buildValidTx(t, append(append(ixs, legs...), memoIx("nonce")), f.feePayer)
}

func TestSplitPaymentNamesTheFundingAuthorityAsPayer(t *testing.T) {
	f := newSplitFixture(t)
	primary := makeTransferCheckedIx(f.src, f.mint, f.dest, f.authority, 750, solana.TokenProgramID)
	split := makeTransferCheckedIx(f.src, f.mint, f.splitDest, f.authority, 250, solana.TokenProgramID)
	wire, err := f.tx(t, primary, split).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := txv1.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	payer, err := verifyExactPayer(tx, f.req())
	if err != nil {
		t.Fatalf("honest split: %v", err)
	}
	if !payer.Equals(f.authority) {
		t.Errorf("payer = %s, want the funding authority %s", payer, f.authority)
	}
}

func TestSplitLayoutMatchesEachLegOnce(t *testing.T) {
	f := newSplitFixture(t)
	primary := makeTransferCheckedIx(f.src, f.mint, f.dest, f.authority, 750, solana.TokenProgramID)
	split := makeTransferCheckedIx(f.src, f.mint, f.splitDest, f.authority, 250, solana.TokenProgramID)
	if err := VerifyExactTransaction(f.tx(t, primary, split), f.req()); err != nil {
		t.Fatalf("honest split: %v", err)
	}
	overpaid := makeTransferCheckedIx(f.src, f.mint, f.splitDest, f.authority, 251, solana.TokenProgramID)
	wantCode(t, VerifyExactTransaction(f.tx(t, primary, overpaid), f.req()), reasonAmountMismatch)
	wantCode(t, VerifyExactTransaction(f.tx(t, primary), f.req()), ReasonSplitLegUnmatched)
	wantCode(t, VerifyExactTransaction(f.tx(t, primary, split, split), f.req()), ReasonSplitUnexpectedTransfer)
	otherAuthority := solana.NewWallet().PublicKey()
	mixed := makeTransferCheckedIx(sourceATA(t, otherAuthority, f.mint), f.mint, f.splitDest, otherAuthority, 250, solana.TokenProgramID)
	wantCode(t, VerifyExactTransaction(f.tx(t, primary, mixed), f.req()), ReasonSplitAuthorityMismatch)
}

// Wallets inject Lighthouse assertions (discriminators 2 through 17); any
// other Lighthouse instruction mutates state and is refused.
func TestLighthouseGuardsMustBeAssertions(t *testing.T) {
	f := newS3Fixture(t)
	guard := func(data ...byte) solana.Instruction {
		return solana.NewInstruction(solana.MustPublicKeyFromBase58(LighthouseProgram), nil, data)
	}
	if err := VerifyExactTransaction(f.tx(t, guard(2), memoIx("nonce")), f.req(1000)); err != nil {
		t.Fatalf("assertion guard: %v", err)
	}
	for name, ix := range map[string]solana.Instruction{"empty": guard(), "write": guard(0), "close": guard(1), "unknown": guard(18)} {
		if err := VerifyExactTransaction(f.tx(t, ix, memoIx("nonce")), f.req(1000)); !errIsVerify(err, reasonInvalidLighthouse) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// §2.1.4: every required signature beyond the fee payer and the transfer
// authority is a base fee the sponsor pays.
func TestVerifyRefusesAnExtraRequiredSigner(t *testing.T) {
	f := newS3Fixture(t)
	extra := solana.NewWallet().PublicKey()
	wantCode(t, VerifyExactTransaction(f.tx(t, memoIx("nonce", extra)), f.req(1000)), reasonUnexpectedSigner)
}

// ataCreation is a CreateIdempotent of ATA(owner, mint, program) funded by
// funder; data overrides the instruction tag.
func ataCreation(funder, owner, mint, program solana.PublicKey, data ...byte) solana.Instruction {
	if len(data) == 0 {
		data = []byte{1}
	}
	destination, _, _ := solana.FindProgramAddress([][]byte{owner[:], program[:], mint[:]}, solana.SPLAssociatedTokenAccountProgramID)
	return solana.NewInstruction(solana.SPLAssociatedTokenAccountProgramID, solana.AccountMetaSlice{
		solana.Meta(funder).WRITE().SIGNER(), solana.Meta(destination).WRITE(), solana.Meta(owner), solana.Meta(mint),
		solana.Meta(solana.SystemProgramID), solana.Meta(program),
	}, data)
}

// scheme_exact_svm.md §5.3: the sponsor funds only the ATA creations a leg
// asked for, once each, under the route's token program.
func TestSplitATACreationIsSponsoredOnlyWhenAsked(t *testing.T) {
	f := newSplitFixture(t)
	primary := makeTransferCheckedIx(f.src, f.mint, f.dest, f.authority, 750, solana.TokenProgramID)
	split := makeTransferCheckedIx(f.src, f.mint, f.splitDest, f.authority, 250, solana.TokenProgramID)
	asked := f.req()
	asked.Legs[1].AtaCreationRequired = true
	create := ataCreation(f.feePayer, f.split, f.mint, solana.TokenProgramID)
	if err := VerifyExactTransaction(f.tx(t, create, primary, split), asked); err != nil {
		t.Fatalf("requested creation: %v", err)
	}
	cases := map[string]struct {
		ixs []solana.Instruction
		req TransferRequirements
	}{
		"not asked":           {[]solana.Instruction{create, primary, split}, f.req()},
		"created twice":       {[]solana.Instruction{create, create, primary, split}, asked},
		"non-idempotent":      {[]solana.Instruction{ataCreation(f.feePayer, f.split, f.mint, solana.TokenProgramID, 0), primary, split}, asked},
		"other program":       {[]solana.Instruction{ataCreation(f.feePayer, f.split, f.mint, solana.Token2022ProgramID), primary, split}, asked},
		"funded by the payer": {[]solana.Instruction{ataCreation(f.authority, f.split, f.mint, solana.TokenProgramID), primary, split}, asked},
		"other mint":          {[]solana.Instruction{ataCreation(f.feePayer, f.split, f.payTo, solana.TokenProgramID), primary, split}, asked},
	}
	for name, tc := range cases {
		if err := VerifyExactTransaction(f.tx(t, tc.ixs...), tc.req); !errIsVerify(err, ReasonSplitATACreationUnauthorized) {
			t.Errorf("%s: %v", name, err)
		}
	}
	feePayerMemo := memoIx("nonce", f.feePayer)
	tx := buildValidTx(t, []solana.Instruction{
		makeComputeBudgetIx(2, []byte{200, 0, 0, 0}), makeComputeBudgetIx(3, []byte{1, 0, 0, 0, 0, 0, 0, 0}),
		primary, split, feePayerMemo,
	}, f.feePayer)
	if err := VerifyExactTransaction(tx, f.req()); err == nil {
		t.Error("a memo naming the fee payer after the legs was accepted")
	}
}
