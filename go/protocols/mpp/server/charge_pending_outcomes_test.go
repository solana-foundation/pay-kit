package server

import (
	"context"
	"testing"

	"github.com/gagliardetto/solana-go/rpc"
	"github.com/gagliardetto/solana-go/rpc/jsonrpc"

	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
)

// A pending charge resolves only on an explicit on-chain outcome: a
// processed status stays in progress and a landed failure fails the charge
// for good, without ever re-broadcasting.
func TestPendingChargeResolvesOnlyOnExplicitOutcomes(t *testing.T) {
	handler, rpcClient, cfg := newTestMpp(t)
	credential, tx := pullCredential(t, handler, rpcClient, cfg.Client)
	signature := tx.Signatures[0].String()
	rpcClient.SendErr = &jsonrpc.RPCError{Code: -32099, Message: "response lost"}
	if _, err := verifyCredentialEchoed(handler, context.Background(), credential); errCode(t, err) != core.ErrCodeSettlementInProgress {
		t.Fatalf("ambiguous send: %v", err)
	}
	rpcClient.SendErr = nil
	rpcClient.Statuses[signature] = &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusProcessed}
	if _, err := verifyCredentialEchoed(handler, context.Background(), credential); errCode(t, err) != core.ErrCodeSettlementInProgress {
		t.Fatalf("processed status: %v", err)
	}
	rpcClient.Statuses[signature] = &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusConfirmed, Err: "InstructionError"}
	if _, err := verifyCredentialEchoed(handler, context.Background(), credential); errCode(t, err) != core.ErrCodeTransactionFailed {
		t.Fatalf("landed failure: %v", err)
	}
	if _, err := verifyCredentialEchoed(handler, context.Background(), credential); errCode(t, err) != core.ErrCodeSignatureConsumed {
		t.Fatalf("after a landed failure the transaction is consumed: %v", err)
	}
	if len(rpcClient.Sent) != 0 {
		t.Fatalf("a pending charge was re-broadcast: %d sends", len(rpcClient.Sent))
	}
}
