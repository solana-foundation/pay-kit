package server

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

func TestOperatorUseRefusesUnusableChannelsAndKeys(t *testing.T) {
	ctx := context.Background()
	now := uint64(1)
	cases := map[string]struct {
		mutate func(*ChannelState)
		target string
		key    string
		want   string
	}{
		"oversized key":  {key: strings.Repeat("k", MaxIdempotencyKeyBytes+1), want: "exceeds"},
		"unknown":        {target: "missing", key: "k", want: "not found"},
		"sealed":         {mutate: func(s *ChannelState) { s.Sealed = true }, key: "k", want: "closed"},
		"closing":        {mutate: func(s *ChannelState) { s.CloseRequestedAt = &now }, key: "k", want: "closed"},
		"no proof bound": {mutate: func(s *ChannelState) { s.OpeningChallengeID, s.Authentication = "", nil }, key: "k", want: "predates proof binding"},
	}
	for name, tc := range cases {
		fx := newSessionFixture(t, func(fx *sessionFixture) { fx.operatorMode() })
		state := fx.seedChannel(t, nil)
		auth := *state.Authentication
		fx.seedChannel(t, tc.mutate)
		target := state.ChannelID
		if tc.target != "" {
			target = tc.target
		}
		_, err := fx.server().ProcessUse(ctx, &intents.UsePayload{ChannelID: target, Authentication: auth}, fixtureChallengeID, tc.key, fx.config.Amount)
		requireRejected(t, name, err, tc.want)
	}

	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.operatorMode() })
	state := fx.seedChannel(t, nil)
	fx.config.OperatorSigner = nil
	_, err := fx.server().ProcessUse(ctx, &intents.UsePayload{ChannelID: state.ChannelID, Authentication: *state.Authentication}, fixtureChallengeID, "k", fx.config.Amount)
	requireRejected(t, "no operator signer", err, "configured operator signer")
}

func TestOperatorChargeRefusesForeignSignersAndOverflow(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.operatorMode() })
	state := fx.seedChannel(t, nil)
	server := fx.server()
	authenticated, err := server.AuthenticateUse(ctx, &intents.UsePayload{ChannelID: state.ChannelID, Authentication: *state.Authentication}, fixtureChallengeID, "k")
	if err != nil {
		t.Fatal(err)
	}
	_, err = server.ChargeOperatorRequest(ctx, authenticated, keySigner{newKey(t)}, 1)
	requireRejected(t, "foreign operator", err, "does not match configured operator")

	fx.seedChannel(t, func(s *ChannelState) { s.Cumulative, s.Deposit = math.MaxUint64-1, math.MaxUint64 })
	_, err = server.ChargeOperatorRequest(ctx, authenticated, keySigner{fx.operator}, 5)
	if err == nil {
		t.Fatal("a charge past u64 was signed")
	}

	client := newSessionFixture(t, nil)
	clientServer := client.server()
	_, err = clientServer.ChargeOperatorRequest(ctx, authenticated, keySigner{fx.operator}, 1)
	requireRejected(t, "client-signed server", err, "only valid for an operator-signed channel")
	_, err = clientServer.AuthenticateUse(ctx, &intents.UsePayload{ChannelID: state.ChannelID}, fixtureChallengeID, "k")
	requireRejected(t, "client-signed authenticate", err, "only valid for an operator-signed channel")
}

func TestOperatorUsesKeepABoundedHistory(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.operatorMode() })
	state := fx.seedChannel(t, func(s *ChannelState) { s.Deposit = 1 << 40 })
	server := fx.server()
	use := &intents.UsePayload{ChannelID: state.ChannelID, Authentication: *state.Authentication}
	for i := 0; i < MaxProcessedUses+2; i++ {
		if _, err := server.ProcessUse(ctx, use, fixtureChallengeID, fmt.Sprintf("key-%d", i), fx.config.Amount); err != nil {
			t.Fatalf("use %d: %v", i, err)
		}
	}
	stored, err := fx.store.GetChannel(ctx, state.ChannelID)
	if err != nil || len(stored.ProcessedUses) != MaxProcessedUses {
		t.Fatalf("kept %d uses (%v), want %d", len(stored.ProcessedUses), err, MaxProcessedUses)
	}
}
