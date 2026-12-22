package server

import (
	"context"
	"testing"
)

// draft-solana-session-00 §Debit Processing: "Compute `cost` from the
// challenged `amount`". A use is charged the amount of the challenge its
// credential answers, not the session's configured price (100).
func TestOperatorUseIsChargedTheChallengedAmount(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		amount string
		spent  uint64
	}{
		"below the configured price": {amount: "10", spent: 10},
		"above the configured price": {amount: "250", spent: 250},
		"the configured price":       {amount: "100", spent: 100},
	}
	for name, tc := range cases {
		opened := newOpenedOperatorSession(t)
		route := SessionChallengeOptions{Amount: tc.amount}
		challenge, err := opened.session.Challenge(ctx, route)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := opened.session.VerifyCredential(ctx, credentialFor(t, challenge, opened.use()), route, "request-1"); err != nil {
			t.Fatalf("%s: use: %v", name, err)
		}
		state := storedChannel(t, opened.session, opened.channelID)
		if state.SpentAmount != tc.spent || state.Cumulative != tc.spent {
			t.Fatalf("%s: spent %d cumulative %d, want %d", name, state.SpentAmount, state.Cumulative, tc.spent)
		}
	}
}

// A challenged amount the channel cannot cover is refused without a charge,
// even when the configured price would fit.
func TestOperatorUseRefusesAChallengedAmountBeyondTheDeposit(t *testing.T) {
	ctx := context.Background()
	opened := newOpenedOperatorSession(t)
	route := SessionChallengeOptions{Amount: "5000"}
	challenge, err := opened.session.Challenge(ctx, route)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opened.session.VerifyCredential(ctx, credentialFor(t, challenge, opened.use()), route, "request-1"); err == nil {
		t.Fatal("a use priced at 5000 was accepted on a deposit of 1000")
	}
	if state := storedChannel(t, opened.session, opened.channelID); state.SpentAmount != 0 || state.Cumulative != 0 {
		t.Fatalf("a refused use charged: spent %d cumulative %d", state.SpentAmount, state.Cumulative)
	}
}
