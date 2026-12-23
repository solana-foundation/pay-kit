package server

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// versionedSOLCharge builds and signs a SOL charge of the given version with
// the kit's default budget (limit 200000, price 1).
func versionedSOLCharge(t *testing.T, version txv1.Version, payer solana.PrivateKey, recipient solana.PublicKey, extra ...solana.Instruction) string {
	t.Helper()
	transfer, err := solanatx.BuildSOLTransfer(payer.PublicKey(), recipient, 1000)
	if err != nil {
		t.Fatal(err)
	}
	instructions := append([]solana.Instruction{transfer}, extra...)
	var config txv1.Config
	if version == txv1.V1 {
		config = txv1.V1ConfigFor(200_000, 1)
	} else {
		limit, _ := solanatx.BuildComputeUnitLimit(200_000)
		price, _ := solanatx.BuildComputeUnitPrice(1)
		instructions = append([]solana.Instruction{limit, price}, instructions...)
	}
	tx, err := txv1.BuildPartiallySigned(version, payer.PublicKey(), instructions, solana.Hash{}, config, payer)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(tx.Bytes())
}

func TestPreBroadcastAdmitsOnlyAdvertisedVersions(t *testing.T) {
	payer := testutil.NewPrivateKey()
	recipient := testutil.NewPrivateKey().PublicKey()
	request := intents.ChargeRequest{Amount: "1000", Currency: "sol", Recipient: recipient.String()}
	v1 := versionedSOLCharge(t, txv1.V1, payer, recipient)
	v0 := versionedSOLCharge(t, txv1.V0, payer, recipient)
	both := []paycore.TxVersion{paycore.TxVersionV0, paycore.TxVersionV1}
	only1 := []paycore.TxVersion{paycore.TxVersionV1}

	if err := VerifyChargeTransactionPreBroadcast(v1, request, paycore.MethodDetails{TransactionVersions: &both}, "localnet"); err != nil {
		t.Fatalf("version 1 under [0, 1]: %v", err)
	}
	for name, tc := range map[string]struct {
		encoded string
		details paycore.MethodDetails
	}{
		"version 1, nothing advertised": {v1, paycore.MethodDetails{}},
		"version 0 under [1]":           {v0, paycore.MethodDetails{TransactionVersions: &only1}},
	} {
		var sdkErr *paycore.Error
		err := VerifyChargeTransactionPreBroadcast(tc.encoded, request, tc.details, "localnet")
		if !errors.As(err, &sdkErr) || sdkErr.Code != paycore.ErrCodeUnsupportedTxVersion {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPreBroadcastHoldsVersionOneToTheBudgetCaps(t *testing.T) {
	payer := testutil.NewPrivateKey()
	recipient := testutil.NewPrivateKey().PublicKey()
	request := intents.ChargeRequest{Amount: "1000", Currency: "sol", Recipient: recipient.String()}
	only1 := []paycore.TxVersion{paycore.TxVersionV1}
	transfer, err := solanatx.BuildSOLTransfer(payer.PublicKey(), recipient, 1000)
	if err != nil {
		t.Fatal(err)
	}
	config := txv1.V1ConfigFor(200_000, 20_000) // 20000 micro-lamports per unit, over the sponsored 10000
	tx, err := txv1.BuildPartiallySigned(txv1.V1, payer.PublicKey(), []solana.Instruction{transfer}, solana.Hash{}, config, payer)
	if err != nil {
		t.Fatal(err)
	}
	sponsored := true
	details := paycore.MethodDetails{TransactionVersions: &only1, FeePayer: &sponsored, FeePayerKey: payer.PublicKey().String()}
	err = VerifyChargeTransactionPreBroadcast(base64.StdEncoding.EncodeToString(tx.Bytes()), request, details, "localnet")
	if err == nil || !strings.Contains(err.Error(), "compute unit price") {
		t.Fatalf("a header price over the sponsored cap: %v", err)
	}
}
