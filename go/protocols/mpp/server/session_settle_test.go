package server

import (
	"context"
	"strings"
	"testing"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
)

// Settlement carries the Ed25519 precompile only when a voucher was
// accepted, and refuses a stored state it cannot settle exactly.
func TestSettlementInstructionsFollowTheStoredWatermark(t *testing.T) {
	ctx := context.Background()
	merchant := newKey(t).PublicKey()

	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	unpaid, err := fx.server().SettlementInstructions(ctx, state.ChannelID, merchant)
	if err != nil {
		t.Fatalf("no voucher: %v", err)
	}
	voucher := fx.signVoucher(t, state.ChannelID, "300", fx.signer)
	expiry := int64(0)
	fx.seedChannel(t, func(s *ChannelState) {
		s.Cumulative, s.HighestVoucherSignature, s.HighestVoucherExpiresAt = 300, &voucher.Signature, &expiry
	})
	paid, err := fx.server().SettlementInstructions(ctx, state.ChannelID, merchant)
	if err != nil {
		t.Fatalf("with voucher: %v", err)
	}
	if len(paid) != len(unpaid)+1 {
		t.Fatalf("a settled voucher adds the precompile: %d vs %d instructions", len(paid), len(unpaid))
	}
	if paid[0].ProgramID().String() != paymentchannels.Ed25519ProgramID {
		t.Fatalf("first instruction %s, want the Ed25519 precompile", paid[0].ProgramID())
	}

	bad := "not-base58!"
	cases := map[string]func(*ChannelState){
		"bad signature":     func(s *ChannelState) { s.HighestVoucherSignature = &bad },
		"bad signer":        func(s *ChannelState) { s.HighestVoucherSignature, s.AuthorizedSigner = &voucher.Signature, bad },
		"no voucher expiry": func(s *ChannelState) { s.HighestVoucherSignature, s.HighestVoucherExpiresAt = &voucher.Signature, nil },
		"unknown payer":     func(s *ChannelState) { s.Payer = "" },
		"bad payer":         func(s *ChannelState) { s.Payer = bad },
		"bad rent payer":    func(s *ChannelState) { s.RentPayer = bad },
	}
	for name, mutate := range cases {
		fx := newSessionFixture(t, nil)
		state := fx.seedChannel(t, mutate)
		if _, err := fx.server().SettlementInstructions(ctx, state.ChannelID, merchant); err == nil {
			t.Errorf("%s: settled", name)
		}
	}
	if _, err := fx.server().SettlementInstructions(ctx, "missing", merchant); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("unknown channel: %v", err)
	}
	if hash, other := sessionDistributionHash(nil), sessionDistributionHash([]Split{{Recipient: merchant, BPS: 100}}); hash == other {
		t.Error("the distribution hash ignores the splits")
	}
}
