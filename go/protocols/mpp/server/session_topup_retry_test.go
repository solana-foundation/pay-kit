package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// errAlreadyProcessed is the preflight refusal a node returns for a
// transaction that has already landed.
var errAlreadyProcessed = errors.New("transaction simulation failed: this transaction has already been processed")

// topUpSignature is the id of the transaction a top-up action carries.
func topUpSignature(t *testing.T, action intents.SessionAction) string {
	t.Helper()
	decoded, err := solanatx.DecodeTransactionBase64(action.TopUp.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	return decoded.Signatures[0].String()
}

// A request that ends while its top-up waits for finalization leaves the
// deposit landed on chain but uncredited. Its retry is refused at preflight
// ("already been processed"); a send error is not authoritative, so the
// verifier asks for this signature's status and credits it once it lands.
func TestTopUpRetryCreditsADepositThatLandedAfterTheRequestEnded(t *testing.T) {
	opened := newOpenedSession(t)
	topUp := opened.topUp(t, 500, 1500, nil)
	signature := topUpSignature(t, topUp)
	opened.fake.Statuses[signature] = &rpc.SignatureStatusesResult{
		ConfirmationStatus: rpc.ConfirmationStatusConfirmed, Slot: sessionTestSlot + 10,
	}
	credential := credentialFor(t, opened.challenge, topUp)
	ended, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := opened.session.VerifyCredential(ended, credential, SessionChallengeOptions{}, ""); err == nil {
		t.Fatal("a top-up whose request ended before finalization was credited")
	}
	if opened.deposit(t) != 1000 {
		t.Fatalf("deposit %d before the retry, want 1000", opened.deposit(t))
	}

	opened.fake.Statuses[signature] = &rpc.SignatureStatusesResult{
		ConfirmationStatus: rpc.ConfirmationStatusFinalized, Slot: sessionTestSlot + 10,
	}
	opened.fake.SendErr = errAlreadyProcessed
	verified, err := opened.session.VerifyCredential(context.Background(), credential, SessionChallengeOptions{}, "")
	if err != nil {
		t.Fatalf("retry of a landed top-up: %v", err)
	}
	if verified.Outcome != SessionOutcomeApplied || opened.deposit(t) != 1500 {
		t.Fatalf("retry: outcome %d, deposit %d, want the landed 1500 credited", verified.Outcome, opened.deposit(t))
	}
}

// Positive control: a send error for a transaction that never landed is
// still a refusal, and nothing is credited.
func TestTopUpSendErrorWithoutALandedTransactionIsRefused(t *testing.T) {
	opened := newOpenedSession(t)
	topUp := opened.topUp(t, 500, 1500, nil)
	// A nil status is the node's "signature not found".
	opened.fake.Statuses[topUpSignature(t, topUp)] = nil
	opened.fake.SendErr = errors.New("transaction simulation failed: blockhash not found")
	_, err := opened.session.VerifyCredential(context.Background(), credentialFor(t, opened.challenge, topUp), SessionChallengeOptions{}, "")
	if err == nil || !strings.Contains(err.Error(), "blockhash not found") {
		t.Fatalf("a top-up that never landed: %v", err)
	}
	if opened.deposit(t) != 1000 {
		t.Fatalf("deposit %d, want 1000", opened.deposit(t))
	}
}
