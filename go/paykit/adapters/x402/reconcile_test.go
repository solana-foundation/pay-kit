package x402

import (
	"context"
	"testing"

	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paykit"
)

// A pending settlement resolves only on an explicit on-chain outcome: a
// processed status stays in progress, a landed failure releases the claim
// as settlement_failed, and nothing is ever re-broadcast.
func TestReconcilePendingResolvesOnlyOnExplicitOutcomes(t *testing.T) {
	fake := &fakeRPC{sendErr: context.DeadlineExceeded}
	a, gate, sig := settleFixture(t, fake)
	if _, err := a.VerifyAndSettle(&paykit.AdapterRequest{Gate: gate, PaymentSig: sig}); settleCode(err) != paykit.CodeSettlementInProgress {
		t.Fatalf("expected settlement_in_progress, got %v", err)
	}
	fake.sendErr = nil
	fake.confirm = rpc.ConfirmationStatusProcessed
	if _, err := a.VerifyAndSettle(&paykit.AdapterRequest{Gate: gate, PaymentSig: sig}); settleCode(err) != paykit.CodeSettlementInProgress {
		t.Fatalf("a processed status must stay in progress, got %v", err)
	}
	fake.confirm = rpc.ConfirmationStatusConfirmed
	fake.confirmErr = &struct{ msg string }{msg: "InstructionError"}
	if _, err := a.VerifyAndSettle(&paykit.AdapterRequest{Gate: gate, PaymentSig: sig}); settleCode(err) != "settlement_failed" {
		t.Fatalf("a landed failure, got %v", err)
	}
	// The failed transaction can never be granted: its pending record is
	// gone and the claim stays.
	if _, err := a.VerifyAndSettle(&paykit.AdapterRequest{Gate: gate, PaymentSig: sig}); settleCode(err) != "signature_consumed" {
		t.Fatalf("after a landed failure, got %v", err)
	}
	if fake.sends != 1 {
		t.Fatalf("a pending settlement is never re-broadcast: sends=%d", fake.sends)
	}
}
