package server

import (
	"context"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// The top-up's fee payer is the one the stored channel implies: the
// sponsor that paid its rent, else the payer. A server without that
// sponsor's signer, or whose sponsor is the payer, refuses it.
func TestTopUpFeePayerFollowsTheStoredRentPayer(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		setup  func(*sessionFixture)
		mutate func(*sessionFixture, *ChannelState)
		want   string
	}{
		"sponsored channel, no signer": {
			mutate: func(fx *sessionFixture, s *ChannelState) { s.RentPayer = fx.sponsor.PublicKey().String() },
			want:   "requires the channel fee-payer signer",
		},
		"other sponsor": {
			setup:  func(fx *sessionFixture) { fx.sponsored() },
			mutate: func(_ *sessionFixture, s *ChannelState) { s.RentPayer = solana.NewWallet().PublicKey().String() },
			want:   "does not match the channel rentPayer",
		},
		"sponsor is the payer": {
			setup:  func(fx *sessionFixture) { fx.config.FeePayer = keySigner{fx.payer} },
			mutate: func(fx *sessionFixture, s *ChannelState) { s.RentPayer = fx.payer.PublicKey().String() },
			want:   "must differ from the sponsored fee payer",
		},
		"malformed rent payer": {
			mutate: func(_ *sessionFixture, s *ChannelState) { s.RentPayer = "not-a-key" },
			want:   "rentPayer",
		},
		"malformed payer": {
			mutate: func(_ *sessionFixture, s *ChannelState) { s.Payer = "not-a-key" },
			want:   "payer",
		},
	}
	for name, tc := range cases {
		fx := newSessionFixture(t, tc.setup)
		state := fx.seedChannel(t, func(s *ChannelState) { tc.mutate(fx, s) })
		channel := solana.MustPublicKeyFromBase58(state.ChannelID)
		payload := &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: "500",
			Transaction: topUpTx(t, fx, channel, 500, fx.payer.PublicKey())}
		_, err := fx.server().VerifyTopUpPreBroadcast(ctx, payload)
		requireRejected(t, name, err, tc.want)
	}

	// A channel recorded before rent payers were stored falls back to the payer.
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, func(s *ChannelState) { s.RentPayer = "" })
	channel := solana.MustPublicKeyFromBase58(state.ChannelID)
	payload := &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: "500",
		Transaction: topUpTx(t, fx, channel, 500, fx.payer.PublicKey())}
	if _, err := fx.server().VerifyTopUpPreBroadcast(ctx, payload); err != nil {
		t.Fatalf("payer-funded fallback: %v", err)
	}
}

func TestVerifyOpenTransactionPreBroadcastChecksTheDeclaredOpen(t *testing.T) {
	fx := newSessionFixture(t, nil)
	payload, _ := fx.validOpen(t)
	if _, err := fx.server().VerifyOpenTransactionPreBroadcast(&payload, fx.blockhash.String()); err != nil {
		t.Fatalf("declared open: %v", err)
	}
	if _, err := fx.server().VerifyOpenTransactionPreBroadcast(&payload, solana.Hash{1}.String()); err == nil {
		t.Fatal("an open over another blockhash was accepted")
	}
	payload.Mint = "not-a-key"
	if _, err := fx.server().VerifyOpenTransactionPreBroadcast(&payload, fx.blockhash.String()); err == nil {
		t.Fatal("a malformed declared mint was accepted")
	}
}
