package server

import (
	"context"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// A client with nothing new to spend closes with the voucher the server
// already holds: the recorded one, or the same amount signed again after a
// resume.
func TestClientCloseWithoutANewIncrement(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(*testing.T, *sessionFixture, *client.ActiveSession) *client.ActiveSession{
		"after spending": func(_ *testing.T, _ *sessionFixture, s *client.ActiveSession) *client.ActiveSession { return s },
		"after the expiry changed": func(_ *testing.T, _ *sessionFixture, s *client.ActiveSession) *client.ActiveSession {
			s.SetExpiresAt(s.ExpiresAt() - 1)
			return s
		},
		"resumed at the watermark": func(_ *testing.T, fx *sessionFixture, s *client.ActiveSession) *client.ActiveSession {
			return client.NewActiveSessionWithWatermark(s.ChannelID(), keySigner{fx.signer}, s.Cumulative(), s.ExpiresAt())
		},
		"retrying a final increment": func(t *testing.T, fx *sessionFixture, s *client.ActiveSession) *client.ActiveSession {
			action, err := s.CloseAction(50)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fx.server().ProcessClose(ctx, action.Close); err != nil {
				t.Fatal(err)
			}
			return s
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			fx := newSessionFixture(t, nil)
			state := fx.seedChannel(t, nil)
			session := client.NewActiveSession(solana.MustPublicKeyFromBase58(state.ChannelID), keySigner{fx.signer})
			spend, err := session.PrepareVoucherAction(100)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fx.server().VerifyVoucher(ctx, spend.Voucher, 100); err != nil {
				t.Fatal(err)
			}
			if err := session.RecordVoucher(spend.Voucher.Voucher); err != nil {
				t.Fatal(err)
			}
			session = prepare(t, fx, session)

			action, err := session.CloseAction(0)
			if err != nil {
				t.Fatal(err)
			}
			closed, err := fx.server().ProcessClose(ctx, action.Close)
			if err != nil || closed.Cumulative != session.Cumulative() || closed.CloseRequestedAt == nil {
				t.Fatalf("close: %+v %v", closed, err)
			}
		})
	}
}

// A channel that never spent has no voucher the server would take, so the
// client says so instead of sending a close that is refused.
func TestClientCloseBeforeTheFirstVoucher(t *testing.T) {
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	session := client.NewActiveSession(solana.MustPublicKeyFromBase58(state.ChannelID), keySigner{fx.signer})
	if _, err := session.CloseAction(0); err == nil {
		t.Fatal("close without any voucher should fail on the client")
	}
	zero := fx.signVoucher(t, state.ChannelID, "0", fx.signer)
	_, err := fx.server().ProcessClose(context.Background(), &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &zero})
	requireRejected(t, "a zero voucher", err, "must exceed watermark")
}
