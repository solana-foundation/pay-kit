package x402

// scheme_exact_svm.md §1.5 and §2.2.1: a version-1 payment carries its
// budget in the header, each rule refused with its own reason.

import (
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

type v1Fixture struct {
	feePayer, mint, payTo solana.PublicKey
	authority             solana.PrivateKey
}

func newV1Fixture() v1Fixture {
	return v1Fixture{
		feePayer: testutil.NewPrivateKey().PublicKey(), mint: testutil.NewPrivateKey().PublicKey(),
		payTo: testutil.NewPrivateKey().PublicKey(), authority: testutil.NewPrivateKey(),
	}
}

func (f v1Fixture) req() TransferRequirements {
	req := validTransferReq(f.feePayer, f.mint, f.payTo, 1000)
	req.Decimals = 6
	return req
}

func (f v1Fixture) tx(t *testing.T, config txv1.Config, decimals byte) *txv1.Transaction {
	t.Helper()
	src := sourceATA(t, f.authority.PublicKey(), f.mint)
	dest := sourceATA(t, f.payTo, f.mint)
	transfer := makeTransferCheckedIx(src, f.mint, dest, f.authority.PublicKey(), 1000, solana.TokenProgramID)
	data, _ := transfer.Data()
	data[9] = decimals
	tx, err := txv1.BuildPartiallySigned(txv1.V1, f.feePayer, []solana.Instruction{transfer, memoIx("nonce")}, solana.Hash{9}, config, payerSigner{f.authority})
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func TestVerifyExactVersionOneHeaderRules(t *testing.T) {
	f := newV1Fixture()
	limit, loaded := uint32(200_000), uint32(64*1024)
	valid := txv1.Config{ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimit: &loaded}
	if err := VerifyExactVersionedTransaction(f.tx(t, valid, 6), f.req()); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	overLimit := MaxComputeUnitLimit + 1
	heap := uint32(64 * 1024)
	fee := uint64(1 << 40)
	cases := map[string]struct {
		config   txv1.Config
		decimals byte
		reason   string
	}{
		"no unit limit":     {txv1.Config{LoadedAccountsDataSizeLimit: &loaded}, 6, reasonComputeLimit},
		"no loaded budget":  {txv1.Config{ComputeUnitLimit: &limit}, 6, reasonLoadedDataMissing},
		"heap request":      {txv1.Config{ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimit: &loaded, HeapSize: &heap}, 6, reasonV1HeapSize},
		"limit over cap":    {txv1.Config{ComputeUnitLimit: &overLimit, LoadedAccountsDataSizeLimit: &loaded}, 6, reasonComputeLimitTooHigh},
		"price over cap":    {txv1.Config{ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimit: &loaded, PriorityFeeLamports: &fee}, 6, reasonComputePriceTooHigh},
		"decimals mismatch": {valid, 9, reasonDecimalsMismatch},
	}
	for name, tc := range cases {
		if err := VerifyExactVersionedTransaction(f.tx(t, tc.config, tc.decimals), f.req()); !errIsVerify(err, tc.reason) {
			t.Errorf("%s: %v, want %s", name, err, tc.reason)
		}
	}
	// The runtime ignores ComputeBudget instructions in a version-1 message,
	// so bounding one would bound nothing: any such instruction is refused.
	tx := f.tx(t, valid, 6)
	budgetIndex := uint8(len(tx.Message.AccountKeys))
	tx.Message.AccountKeys = append(tx.Message.AccountKeys, txv1.ComputeBudgetProgram)
	tx.Message.Instructions = append(tx.Message.Instructions, txv1.Instruction{ProgramIDIndex: budgetIndex, Data: []byte{2, 1, 0, 0, 0}})
	if err := VerifyExactVersionedTransaction(tx, f.req()); !errIsVerify(err, reasonV1BudgetInstruction) {
		t.Errorf("budget instruction in a version-1 message: %v", err)
	}
}

func TestVerifyExactRefusesNonTransferCheckedPayments(t *testing.T) {
	f := newS3Fixture(t)
	transfer := makeTransferCheckedIx(f.src, f.mint, f.dest, f.authority, 1000, solana.TokenProgramID)
	data, _ := transfer.Data()
	data[0] = 3 // Transfer, which skips the mint and decimals check
	plain := solana.NewInstruction(solana.TokenProgramID, transfer.Accounts(), data)
	tx := buildValidTx(t, []solana.Instruction{
		makeComputeBudgetIx(2, []byte{200, 0, 0, 0}), makeComputeBudgetIx(3, []byte{1, 0, 0, 0, 0, 0, 0, 0}), plain, memoIx("nonce"),
	}, f.feePayer)
	if err := VerifyExactTransaction(tx, f.req(1000)); err == nil {
		t.Fatal("a plain Transfer was accepted as the payment")
	}
	over := buildValidTx(t, []solana.Instruction{
		makeComputeBudgetIx(2, []byte{0xff, 0xff, 0xff, 0x00}), makeComputeBudgetIx(3, []byte{1, 0, 0, 0, 0, 0, 0, 0}), transfer, memoIx("nonce"),
	}, f.feePayer)
	if err := VerifyExactTransaction(over, f.req(1000)); !errIsVerify(err, reasonComputeLimitTooHigh) {
		t.Fatalf("version-0 limit over cap: %v", err)
	}
}
