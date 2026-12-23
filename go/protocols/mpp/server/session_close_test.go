package server

import (
	"context"
	"testing"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// A cooperative close records the final voucher once; a re-driven close
// must present that same voucher, and nothing is accepted after the
// channel sealed.
func TestProcessCloseAcceptsTheFinalVoucherOnce(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	server := fx.server()
	final := fx.signVoucher(t, state.ChannelID, "400", fx.signer)
	closed, err := server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &final})
	if err != nil || closed.Cumulative != 400 || closed.CloseRequestedAt == nil {
		t.Fatalf("close: %+v %v", closed, err)
	}
	// The same close again (a retry) replays the recorded voucher.
	if _, err := server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &final}); err != nil {
		t.Fatalf("re-driven close: %v", err)
	}
	higher := fx.signVoucher(t, state.ChannelID, "500", fx.signer)
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &higher})
	requireRejected(t, "another voucher on a pending close", err, "recorded final voucher")

	settled := "sig"
	fx.seedChannel(t, func(s *ChannelState) {
		s.Cumulative, s.CloseRequestedAt, s.SettledSignature = 400, closed.CloseRequestedAt, &settled
		s.HighestVoucherSignature = &final.Signature
	})
	if _, err := server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &final}); err != nil {
		t.Fatalf("re-driven close after an unsealed settlement: %v", err)
	}
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &higher})
	requireRejected(t, "another voucher after settlement", err, "recorded final voucher")
	fx.seedChannel(t, func(s *ChannelState) { s.Sealed = true })
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &final})
	requireRejected(t, "sealed", err, "already sealed")
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: newKey(t).PublicKey().String(), Voucher: &final})
	requireRejected(t, "voucher for another channel", err, "does not match the close channelId")
}

func TestProcessCloseRefusesFinalVouchersBelowOrPastTheChannel(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		cumulative string
		want       string
	}{
		"at the watermark": {cumulative: "100", want: "must exceed watermark"},
		"past the deposit": {cumulative: "1001", want: "exceeds deposit"},
		"bad cumulative":   {cumulative: "", want: "invalid cumulative"},
	}
	for name, tc := range cases {
		fx := newSessionFixture(t, nil)
		state := fx.seedChannel(t, func(s *ChannelState) { s.Cumulative = 100 })
		voucher := fx.signVoucher(t, state.ChannelID, "1", fx.signer)
		voucher.Data.CumulativeAmount = tc.cumulative
		if tc.cumulative != "" {
			voucher = fx.signVoucher(t, state.ChannelID, tc.cumulative, fx.signer)
		}
		_, err := fx.server().ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &voucher})
		requireRejected(t, name, err, tc.want)
	}
	// Replaying the highest accepted voucher closes at the watermark.
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	highest := fx.signVoucher(t, state.ChannelID, "100", fx.signer)
	fx.seedChannel(t, func(s *ChannelState) { s.Cumulative, s.HighestVoucherSignature = 100, &highest.Signature })
	closed, err := fx.server().ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &highest})
	if err != nil || closed.Cumulative != 100 || closed.HighestVoucherExpiresAt == nil {
		t.Fatalf("close on the highest voucher: %+v %v", closed, err)
	}
	_, err = fx.server().ProcessClose(ctx, &intents.ClosePayload{ChannelID: "missing"})
	requireRejected(t, "unknown channel", err, "not found")
}

func TestOperatorCloseRefusesAForgedProof(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.operatorMode() })
	forged := intents.SessionAuthentication{Type: intents.SessionAuthenticationProof, ChallengeID: fixtureChallengeID, Signature: "1111"}
	state := fx.seedChannel(t, func(s *ChannelState) {
		forged.Payer = s.Payer
		s.Authentication = &forged
	})
	_, err := fx.server().ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Authentication: &forged})
	requireRejected(t, "forged proof bound at open", err, "invalid session authentication signature")
}
