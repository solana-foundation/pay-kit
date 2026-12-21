package x402

import (
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

type testKey struct{ key solana.PrivateKey }

func (k testKey) PublicKey() solana.PublicKey { return k.key.PublicKey() }
func (k testKey) Sign(payload []byte) (solana.Signature, error) {
	return k.key.Sign(payload)
}

// v1Payment is a version-1 exact payment with the given header budget.
func v1Payment(t *testing.T, f s3Fixture, signer testKey, config txv1.Config) *txv1.Transaction {
	t.Helper()
	transfer := makeTransferCheckedIx(sourceATA(t, signer.PublicKey(), f.mint), f.mint, f.dest, signer.PublicKey(), 1000, solana.TokenProgramID)
	tx, err := txv1.BuildPartiallySigned(txv1.V1, f.feePayer, []solana.Instruction{transfer, memoIx("nonce")}, solana.Hash{}, config, signer)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func headerBudget(limit uint32, feeLamports uint64, loadedBytes *uint32) txv1.Config {
	return txv1.Config{ComputeUnitLimit: &limit, PriorityFeeLamports: &feeLamports, LoadedAccountsDataSizeLimit: loadedBytes}
}

// §1.5: a version outside the route's accepted set is refused before any
// instruction is inspected; absent means [0].
func TestAdmitRefusesVersionsTheRouteDoesNotAccept(t *testing.T) {
	f := newS3Fixture(t)
	signer := testKey{solana.NewWallet().PrivateKey}
	loaded := uint32(4 << 20)
	tx := v1Payment(t, f, signer, headerBudget(20_000, 1, &loaded))
	if _, err := admitTransaction(tx.Bytes(), ExactRoute{}); !errIsVerify(err, ReasonUnsupportedTransactionVersion) {
		t.Fatalf("version 1 under an absent advertisement: %v", err)
	}
	both := []paycore.TxVersion{paycore.TxVersionV0, paycore.TxVersionV1}
	admitted, err := admitTransaction(tx.Bytes(), ExactRoute{TransactionVersions: &both})
	if err != nil {
		t.Fatalf("version 1 under [0, 1]: %v", err)
	}
	req := f.req(1000)
	req.Decimals = 0
	if err := VerifyExactVersionedTransaction(admitted, req); err != nil {
		t.Fatalf("version-1 layout has no ComputeBudget prefix: %v", err)
	}
}

// §1.5 and §2.2.1: the version-1 header sets the unit limit and the
// loaded-data budget, within the caps, and the sponsor's priority fee is
// bounded as a product.
func TestVersionOneHeaderBudgetRules(t *testing.T) {
	f := newS3Fixture(t)
	signer := testKey{solana.NewWallet().PrivateKey}
	loaded := uint32(4 << 20)
	cases := map[string]struct {
		config txv1.Config
		reason string
	}{
		"no loaded budget":  {headerBudget(20_000, 1, nil), reasonLoadedDataMissing},
		"limit over cap":    {headerBudget(MaxComputeUnitLimit+1, 1, &loaded), reasonComputeLimitTooHigh},
		"priority over cap": {headerBudget(400_000, 2_001, &loaded), reasonComputePriceTooHigh},
	}
	for name, tc := range cases {
		err := VerifyExactVersionedTransaction(v1Payment(t, f, signer, tc.config), f.req(1000))
		if !errIsVerify(err, tc.reason) {
			t.Errorf("%s: %v, want %s", name, err, tc.reason)
		}
	}
}
