package solanatx

import (
	"context"
	"errors"
	"fmt"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"
	"github.com/gagliardetto/solana-go/rpc/jsonrpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
)

// FetchMint reads the token program from the mint's owner, so a Token-2022
// mint is never verified as legacy Token, and refuses anything that is not
// an initialized mint under one of the two token programs.
func TestFetchMintReadsTheOwnerAndRefusesNonMints(t *testing.T) {
	ctx := context.Background()
	mint := testutil.NewPrivateKey().PublicKey()
	for owner, want := range map[string]solana.PublicKey{
		paycore.TokenProgram:     solana.TokenProgramID,
		paycore.Token2022Program: solana.MustPublicKeyFromBase58(paycore.Token2022Program),
	} {
		rpcClient := testutil.NewFakeRPC()
		rpcClient.MintOwners[mint.String()] = solana.MustPublicKeyFromBase58(owner)
		rpcClient.MintDecimals[mint.String()] = 9
		info, err := FetchMint(ctx, rpcClient, mint)
		if err != nil || !info.TokenProgram.Equals(want) || info.Decimals != 9 {
			t.Fatalf("owner %s: %+v %v", owner, info, err)
		}
	}
	cases := map[string]func(*testutil.FakeRPC){
		"missing":       func(*testutil.FakeRPC) {},
		"foreign owner": func(r *testutil.FakeRPC) { r.MintOwners[mint.String()] = solana.SystemProgramID },
		"no data":       func(r *testutil.FakeRPC) { r.MintOwners[mint.String()] = solana.TokenProgramID },
		"uninitialized": func(r *testutil.FakeRPC) {
			r.MintOwners[mint.String()] = solana.TokenProgramID
			r.AccountData[mint.String()] = make([]byte, mintAccountSize)
		},
		"short": func(r *testutil.FakeRPC) {
			r.MintOwners[mint.String()] = solana.TokenProgramID
			r.AccountData[mint.String()] = make([]byte, mintAccountSize-1)
		},
	}
	for name, setup := range cases {
		rpcClient := testutil.NewFakeRPC()
		setup(rpcClient)
		if _, err := FetchMint(ctx, rpcClient, mint); err == nil {
			t.Errorf("%s: a non-mint was accepted", name)
		}
	}
}

func TestIsPreflightRejectionMatchesOnlyThePreflightCode(t *testing.T) {
	preflight := &jsonrpc.RPCError{Code: sendPreflightFailureCode, Message: "simulation failed"}
	if !IsPreflightRejection(fmt.Errorf("send: %w", preflight)) {
		t.Fatal("a wrapped preflight rejection was not recognised")
	}
	if IsPreflightRejection(&jsonrpc.RPCError{Code: -32005}) || IsPreflightRejection(errors.New("timeout")) {
		t.Fatal("another failure was read as a preflight rejection")
	}
}

type noTransactionRPC struct{ RPCClient }

func (noTransactionRPC) GetTransaction(context.Context, solana.Signature, *rpc.GetTransactionOpts) (*rpc.GetTransactionResult, error) {
	return &rpc.GetTransactionResult{}, nil
}

func TestFetchTransactionRefusesAnEmptyResult(t *testing.T) {
	if _, _, err := FetchTransaction(context.Background(), noTransactionRPC{testutil.NewFakeRPC()}, solana.Signature{}); err == nil {
		t.Fatal("an empty getTransaction result was accepted")
	}
}
