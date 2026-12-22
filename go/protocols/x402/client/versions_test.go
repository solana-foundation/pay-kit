package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	x402 "github.com/solana-foundation/pay-kit/go/protocols/x402"
)

// offerJSON is a sponsored exact offer whose mint hints let the build skip
// the mint lookup; extra is spliced into its extra object.
func offerJSON(t *testing.T, feePayer, extra string) *x402.AcceptsEntry {
	t.Helper()
	raw := fmt.Sprintf(`{"scheme":"exact","network":%q,"amount":"1000","asset":%q,"payTo":%q,
		"extra":{"feePayer":%q,"decimals":6,"tokenProgram":"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA","recentBlockhash":%q%s}}`,
		mainnetCAIP2, testutil.NewPrivateKey().PublicKey(), testutil.NewPrivateKey().PublicKey(), feePayer, blockhash(), extra)
	var entry x402.AcceptsEntry
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		t.Fatal(err)
	}
	return &entry
}

func builtTx(t *testing.T, header string) *txv1.Transaction {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(header)
	if err != nil {
		t.Fatal(err)
	}
	var cred x402.Credential
	if err := json.Unmarshal(raw, &cred); err != nil {
		t.Fatal(err)
	}
	tx, err := txv1.DecodeBase64(cred.Payload.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

// §1.5: the client builds the highest advertised version its signer signs,
// and fails closed on an advertisement it cannot meet or parse.
func TestBuildNegotiatesTheAdvertisedVersion(t *testing.T) {
	sponsor := testutil.NewPrivateKey().PublicKey().String()
	signer := testutil.NewPrivateKey()
	offer := offerJSON(t, sponsor, `,"transactionVersions":[0,1]`)
	header, err := BuildPaymentHeaderWithOptions(context.Background(), signer, testutil.NewFakeRPC(), offer, nil, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tx := builtTx(t, header)
	if tx.Message.Format != txv1.FormatV1 || *tx.Message.Config.LoadedAccountsDataSizeLimit != loadedAccountsDataSizeLimitBytes {
		t.Fatalf("format %d config %+v", tx.Message.Format, tx.Message.Config)
	}
	v0 := paycore.TxVersionV0
	header, err = BuildPaymentHeaderWithOptions(context.Background(), signer, testutil.NewFakeRPC(), offer, nil, BuildOptions{MaxTransactionVersion: &v0})
	if err != nil || builtTx(t, header).Message.Format != txv1.FormatV0 {
		t.Fatalf("signer limited to version 0: %v", err)
	}
	for name, extra := range map[string]string{
		"empty":        `,"transactionVersions":[]`,
		"legacy":       `,"transactionVersions":["legacy"]`,
		"string entry": `,"transactionVersions":["1",0]`,
		"unknown":      `,"transactionVersions":[2]`,
	} {
		_, err := BuildPaymentHeader(context.Background(), signer, testutil.NewFakeRPC(), offerJSON(t, sponsor, extra))
		var sdkErr *paycore.Error
		if !errors.As(err, &sdkErr) || sdkErr.Code != paycore.ErrCodeUnsupportedTxVersion {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// §5: one transfer per leg, the primary first, ATA creations only for
// flagged legs and funded by the sponsor; a signer named as feePayer may
// not fund recipient rent.
func TestBuildSplitPayment(t *testing.T) {
	sponsor := testutil.NewPrivateKey().PublicKey().String()
	split := testutil.NewPrivateKey().PublicKey().String()
	signer := testutil.NewPrivateKey()
	splits := `,"splits":[{"payTo":"` + split + `","amount":"250","ataCreationRequired":true}]`
	header, err := BuildPaymentHeader(context.Background(), signer, testutil.NewFakeRPC(), offerJSON(t, sponsor, splits))
	if err != nil {
		t.Fatal(err)
	}
	// limit, price, create ATA, primary, split, memo.
	if got := len(builtTx(t, header).Message.Instructions); got != 6 {
		t.Fatalf("instructions = %d, want 6", got)
	}
	_, err = BuildPaymentHeader(context.Background(), signer, testutil.NewFakeRPC(), offerJSON(t, signer.PublicKey().String(), splits))
	var verifyErr *x402.VerifyError
	if !errors.As(err, &verifyErr) || verifyErr.Code != x402.ReasonSplitsInvalid {
		t.Fatalf("payer-funded ATA creation: %v", err)
	}
}
