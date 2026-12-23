package client

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

func versions(list ...paycore.TxVersion) *[]paycore.TxVersion { return &list }

func buildSOL(t *testing.T, details paycore.MethodDetails, options BuildOptions) (*txv1.Transaction, error) {
	t.Helper()
	signer := testutil.NewPrivateKey()
	recipient := testutil.NewPrivateKey().PublicKey().String()
	payload, err := BuildChargeTransaction(context.Background(), signer, testutil.NewFakeRPC(), "1000", "sol", recipient, details, options)
	if err != nil {
		return nil, err
	}
	return txv1.DecodeBase64(payload.Transaction)
}

func TestChargeBuildsTheHighestAdvertisedVersion(t *testing.T) {
	tx, err := buildSOL(t, paycore.MethodDetails{TransactionVersions: versions(paycore.TxVersionV0, paycore.TxVersionV1)}, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if tx.Message.Format != txv1.FormatV1 {
		t.Fatalf("format = %d, want version 1", tx.Message.Format)
	}
	// Version 1 carries the budget in its header, never as instructions.
	if err := txv1.CheckV1BudgetCaps(&tx.Message, 200_000, 10_000, txv1.LoadedMaximum); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.VerifiedSignature(); err != nil {
		t.Fatal(err)
	}
}

func TestChargeBuildsVersionZeroWhenNothingIsAdvertised(t *testing.T) {
	tx, err := buildSOL(t, paycore.MethodDetails{}, BuildOptions{})
	if err != nil || tx.Message.Format != txv1.FormatV0 {
		t.Fatalf("absent advertisement: %v", err)
	}
	v0 := paycore.TxVersionV0
	tx, err = buildSOL(t, paycore.MethodDetails{TransactionVersions: versions(paycore.TxVersionV0, paycore.TxVersionV1)},
		BuildOptions{MaxTransactionVersion: &v0})
	if err != nil || tx.Message.Format != txv1.FormatV0 {
		t.Fatalf("signer limited to version 0: %v", err)
	}
}

func TestChargeRefusesAnUnbuildableAdvertisement(t *testing.T) {
	v0 := paycore.TxVersionV0
	cases := map[string]struct {
		details paycore.MethodDetails
		options BuildOptions
	}{
		"empty":        {paycore.MethodDetails{TransactionVersions: versions()}, BuildOptions{}},
		"above signer": {paycore.MethodDetails{TransactionVersions: versions(paycore.TxVersionV1)}, BuildOptions{MaxTransactionVersion: &v0}},
	}
	for name, tc := range cases {
		_, err := buildSOL(t, tc.details, tc.options)
		var sdkErr *paycore.Error
		if !errors.As(err, &sdkErr) || sdkErr.Code != paycore.ErrCodeUnsupportedTxVersion {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestChargeRefusesAVersionZeroBuildOverThePacketLimit(t *testing.T) {
	memo := strings.Repeat("m", 566)
	split := testutil.NewPrivateKey().PublicKey().String()
	details := paycore.MethodDetails{Splits: []paycore.Split{{Recipient: split, Amount: "1", Memo: memo}, {Recipient: testutil.NewPrivateKey().PublicKey().String(), Amount: "1", Memo: memo}}}
	if _, err := buildSOL(t, details, BuildOptions{ExternalID: memo}); err == nil {
		t.Fatal("built a version-0 transaction over 1232 bytes")
	}
	details.TransactionVersions = versions(paycore.TxVersionV1)
	if _, err := buildSOL(t, details, BuildOptions{ExternalID: memo}); err != nil {
		t.Fatalf("version 1 holds the same memos: %v", err)
	}
}

func TestChargeRefusesChallengesTheMethodRulesOut(t *testing.T) {
	enabled := true
	cases := map[string]paycore.MethodDetails{
		"unknown network":            {Network: "testnet"},
		"tokenProgram on SOL":        {TokenProgram: paycore.TokenProgram},
		"feePayer without key":       {FeePayer: &enabled},
		"ataCreationRequired on SOL": {Splits: []paycore.Split{{Recipient: testutil.NewPrivateKey().PublicKey().String(), Amount: "1", AtaCreationRequired: &enabled}}},
	}
	for name, details := range cases {
		_, err := buildSOL(t, details, BuildOptions{})
		var sdkErr *paycore.Error
		if !errors.As(err, &sdkErr) || sdkErr.Code != "invalid-challenge" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := buildSOL(t, paycore.MethodDetails{Network: "mainnet-beta"}, BuildOptions{}); err != nil {
		t.Fatalf("the legacy mainnet spelling is a known cluster: %v", err)
	}
}
