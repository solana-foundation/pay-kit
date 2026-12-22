package server

import (
	"context"
	"strings"
	"testing"

	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// topUp builds the payer-signed top-up of amount and finalizes its
// signature on the fake cluster at slot, with the channel account then
// holding deposit.
func (o openedSession) topUp(t *testing.T, amount, deposit uint64, onchainErr any) intents.SessionAction {
	t.Helper()
	transaction, err := o.open.BuildTopUpTransaction(keySigner{o.payer}, o.payer.PublicKey(),
		client.OpenBlockhashFromClientCluster(o.fake.Blockhash), amount)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := solanatx.DecodeTransactionBase64(transaction)
	if err != nil {
		t.Fatal(err)
	}
	o.fake.Statuses[decoded.Signatures[0].String()] = &rpc.SignatureStatusesResult{
		ConfirmationStatus: rpc.ConfirmationStatusFinalized, Slot: sessionTestSlot + 10, Err: onchainErr,
	}
	params := o.params
	params.Deposit = deposit
	o.fake.Accounts[o.channelID] = channelAccount(t, params)
	return o.client.TopUpAction(amount, transaction)
}

func (o openedSession) deposit(t *testing.T) uint64 {
	t.Helper()
	state, err := o.session.core.store.GetChannel(context.Background(), o.channelID)
	if err != nil || state == nil {
		t.Fatalf("channel: %v", err)
	}
	return state.Deposit
}

func TestTopUpCreditsAFinalizedDepositOnce(t *testing.T) {
	opened := newOpenedSession(t)
	ctx := context.Background()
	topUp := opened.topUp(t, 500, 1500, nil)
	credential := credentialFor(t, opened.challenge, topUp)
	verified, err := opened.session.VerifyCredential(ctx, credential, SessionChallengeOptions{}, "")
	if err != nil {
		t.Fatalf("top up: %v", err)
	}
	if verified.Receipt.Reference != opened.channelID || verified.Outcome != SessionOutcomeApplied || opened.deposit(t) != 1500 {
		t.Fatalf("verified %+v, deposit %d", verified, opened.deposit(t))
	}
	// The same top-up again is recognised by its signature, reported as a
	// replay and not credited twice.
	replayed, err := opened.session.VerifyCredential(ctx, credential, SessionChallengeOptions{}, "")
	if err != nil || replayed.Outcome != SessionOutcomeReplayed {
		t.Fatalf("replayed top up: %v %+v", err, replayed)
	}
	if opened.deposit(t) != 1500 {
		t.Fatalf("a replayed top up was credited again: %d", opened.deposit(t))
	}
}

func TestTopUpRefusesAnUnreflectedOrFailedDeposit(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		deposit uint64
		err     any
		want    string
	}{
		"account not updated": {deposit: 1000, want: "does not reflect"},
		"failed on chain":     {deposit: 1500, err: map[string]any{"InstructionError": []any{0, "Custom"}}, want: "failed on-chain"},
	}
	for name, tc := range cases {
		opened := newOpenedSession(t)
		topUp := opened.topUp(t, 500, tc.deposit, tc.err)
		_, err := opened.session.VerifyCredential(ctx, credentialFor(t, opened.challenge, topUp), SessionChallengeOptions{}, "")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
		if opened.deposit(t) != 1000 {
			t.Errorf("%s: a refused top up was credited", name)
		}
	}
}
