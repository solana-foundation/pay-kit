package client

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	x402 "github.com/solana-foundation/pay-kit/go/protocols/x402"
)

// tokenAccountData is an SPL token account of owner for mint in state.
func tokenAccountData(owner, mint solana.PublicKey, state byte) []byte {
	data := make([]byte, tokenAccountSizeBytes)
	copy(data[:32], mint[:])
	copy(data[32:64], owner[:])
	data[tokenAccountStateByte] = state
	return data
}

// §5.4: only initialized or frozen token state proves a split's ATA exists;
// anything else is created idempotently by the sponsor.
func TestSplitATACreationFollowsTheConfirmedTokenState(t *testing.T) {
	sponsor := testutil.NewPrivateKey().PublicKey().String()
	split := testutil.NewPrivateKey().PublicKey()
	signer := testutil.NewPrivateKey()
	splits := `,"splits":[{"payTo":"` + split.String() + `","amount":"250","ataCreationRequired":true}]`
	offer := offerJSON(t, sponsor, splits)
	mint := solana.MustPublicKeyFromBase58(offer.Asset)
	ata, err := solanatx.FindAssociatedTokenAddressWithProgram(split, mint, solana.TokenProgramID)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		account *rpc.Account
		want    int
	}{
		"initialized":      {&rpc.Account{Owner: solana.TokenProgramID, Data: rpc.DataBytesOrJSONFromBytes(tokenAccountData(split, mint, tokenStateInitialized))}, 5},
		"frozen":           {&rpc.Account{Owner: solana.TokenProgramID, Data: rpc.DataBytesOrJSONFromBytes(tokenAccountData(split, mint, tokenStateFrozen))}, 5},
		"uninitialized":    {&rpc.Account{Owner: solana.TokenProgramID, Data: rpc.DataBytesOrJSONFromBytes(tokenAccountData(split, mint, 0))}, 6},
		"prefunded system": {&rpc.Account{Owner: solana.SystemProgramID, Data: rpc.DataBytesOrJSONFromBytes(nil)}, 6},
		"other owner":      {&rpc.Account{Owner: solana.TokenProgramID, Data: rpc.DataBytesOrJSONFromBytes(tokenAccountData(mint, mint, tokenStateInitialized))}, 6},
		"short data":       {&rpc.Account{Owner: solana.TokenProgramID, Data: rpc.DataBytesOrJSONFromBytes([]byte{1})}, 6},
	}
	for name, tc := range cases {
		rpcClient := testutil.NewFakeRPC()
		rpcClient.Accounts[ata.String()] = tc.account
		header, err := BuildPaymentHeader(context.Background(), signer, rpcClient, offer)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := len(builtTx(t, header).Message.Instructions); got != tc.want {
			t.Errorf("%s: %d instructions, want %d", name, got, tc.want)
		}
	}
}

func TestSplitPaymentsNeedASponsorAndAnSPLAsset(t *testing.T) {
	signer := testutil.NewPrivateKey()
	split := testutil.NewPrivateKey().PublicKey().String()
	splits := `,"splits":[{"payTo":"` + split + `","amount":"250"}]`
	_, err := BuildPaymentHeader(context.Background(), signer, testutil.NewFakeRPC(), offerJSON(t, "", splits))
	if err == nil || !strings.Contains(err.Error(), "missing the required extra.feePayer") {
		t.Fatalf("unsponsored split: %v", err)
	}
	var verifyErr *x402.VerifyError
	native := offerJSON(t, testutil.NewPrivateKey().PublicKey().String(), splits)
	raw, err := json.Marshal(native)
	if err != nil {
		t.Fatal(err)
	}
	var entry x402.AcceptsEntry
	if err := json.Unmarshal([]byte(strings.Replace(string(raw), native.Asset, "SOL", 1)), &entry); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPaymentHeader(context.Background(), signer, testutil.NewFakeRPC(), &entry); !errors.As(err, &verifyErr) || verifyErr.Code != x402.ReasonSplitsInvalid {
		t.Fatalf("split of native SOL: %v", err)
	}
	if _, err := BuildPaymentHeader(context.Background(), signer, testutil.NewFakeRPC(),
		offerJSON(t, testutil.NewPrivateKey().PublicKey().String(), `,"memo":"`+strings.Repeat("m", maxMemoBytes+1)+`"`)); err == nil {
		t.Fatal("an oversized extra.memo was signed")
	}
	if _, err := BuildPaymentHeader(context.Background(), signer, testutil.NewFakeRPC(),
		offerJSON(t, testutil.NewPrivateKey().PublicKey().String(), `,"splits":[{"payTo":"`+split+`","amount":"0"}]`)); err == nil {
		t.Fatal("malformed split terms were signed")
	}
}
