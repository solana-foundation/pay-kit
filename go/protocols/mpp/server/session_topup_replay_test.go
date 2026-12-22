package server

import (
	"context"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// TestProcessTopUpCreditsEverySponsoredTopUp: a sponsored top-up arrives
// with the sponsor's slot 0 empty, so its transaction id exists only once
// the server co-signs. Keying the replay check on the client's empty slot
// made every later sponsored top-up look like a replay of the first one and
// return success without verification, broadcast or credit.
func TestProcessTopUpCreditsEverySponsoredTopUp(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.sponsored() })
	state := fx.seedChannel(t, nil)
	channel := solana.MustPublicKeyFromBase58(state.ChannelID)
	verified := 0
	fx.config.VerifyTopUpTx = func(context.Context, *intents.TopUpPayload) error { verified++; return nil }
	server := fx.server()

	first := &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: "500",
		Transaction: topUpTx(t, fx, channel, 500, fx.sponsor.PublicKey())}
	second := &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: "300",
		Transaction: topUpTx(t, fx, channel, 300, fx.sponsor.PublicKey())}
	steps := []struct {
		name         string
		payload      *intents.TopUpPayload
		wantDeposit  uint64
		wantVerified int
	}{
		{name: "first sponsored top-up", payload: first, wantDeposit: 1500, wantVerified: 1},
		{name: "replay of the first", payload: first, wantDeposit: 1500, wantVerified: 1},
		{name: "distinct second sponsored top-up", payload: second, wantDeposit: 1800, wantVerified: 2},
		{name: "replay of the second", payload: second, wantDeposit: 1800, wantVerified: 2},
	}
	for _, step := range steps {
		next, err := server.ProcessTopUp(ctx, step.payload)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if next.Deposit != step.wantDeposit || verified != step.wantVerified {
			t.Fatalf("%s: deposit %d verified %d, want %d and %d",
				step.name, next.Deposit, verified, step.wantDeposit, step.wantVerified)
		}
	}
	stored, err := fx.store.GetChannel(ctx, state.ChannelID)
	if err != nil || stored == nil {
		t.Fatalf("stored channel: %+v %v", stored, err)
	}
	if len(stored.ProcessedTopUpSignatures) != 2 {
		t.Fatalf("recorded %d top-up ids, want 2", len(stored.ProcessedTopUpSignatures))
	}
	for _, id := range stored.ProcessedTopUpSignatures {
		if id == (solana.Signature{}).String() {
			t.Fatalf("recorded the empty sponsor slot as a transaction id")
		}
	}
}

// TestProcessTopUpRefusesAnInvalidSponsoredTopUpBeforeCrediting: the
// server co-signs only a verified transaction, so a sponsored top-up that
// fails the offline checks is refused before any replay lookup or credit.
func TestProcessTopUpRefusesAnInvalidSponsoredTopUpBeforeCrediting(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.sponsored() })
	state := fx.seedChannel(t, nil)
	channel := solana.MustPublicKeyFromBase58(state.ChannelID)
	fx.config.VerifyTopUpTx = func(context.Context, *intents.TopUpPayload) error { return nil }
	server := fx.server()
	mismatched := &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: "400",
		Transaction: topUpTx(t, fx, channel, 500, fx.sponsor.PublicKey())}
	_, err := server.ProcessTopUp(ctx, mismatched)
	requireRejected(t, "amount mismatch", err, "does not match additionalAmount")
	stored, _ := fx.store.GetChannel(ctx, state.ChannelID)
	if stored.Deposit != 1000 || len(stored.ProcessedTopUpSignatures) != 0 {
		t.Fatalf("refused top-up changed state: %+v", stored)
	}
}
