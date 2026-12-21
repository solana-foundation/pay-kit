package server

import (
	"context"
	"encoding/json"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

// fixtureHooks is a V2 hook policy with a fund-phase and a
// distribution-phase hook, so either bundle being dropped shows.
func fixtureHooks(t *testing.T) *paymentchannels.ChannelHooks {
	t.Helper()
	raw := `{"preFund":{"programId":"HqznL4EpJTbWZmqqetb4sJPftBUN1s6uNdQURBAfAsBr","entrypoint":[1,1,1,1,1,1,1,1],` +
		`"accounts":[{"address":"7Squ4c2HpaTTVZSXyTZYte7Eei2UL8cceHqVL56fjo17","writable":true}]},` +
		`"postDistribute":{"programId":"HqznL4EpJTbWZmqqetb4sJPftBUN1s6uNdQURBAfAsBr","entrypoint":[2,2,2,2,2,2,2,2]}}`
	var hooks paymentchannels.ChannelHooks
	if err := json.Unmarshal([]byte(raw), &hooks); err != nil {
		t.Fatal(err)
	}
	return &hooks
}

func (fx *sessionFixture) hooked(t *testing.T) {
	t.Helper()
	version := paymentchannels.ChannelVersion2
	fx.config.ChannelVersion, fx.config.ChannelHooks = &version, fixtureHooks(t)
}

// TestSettlementOfAHookedChannelDistributesWithHooks: a V2 channel pays out
// only through distributeWithHooks (12) carrying the committed
// distribution-phase hooks; the plain V1 distribute never operates on a V2
// account, so the close would revert and strand the channel.
func TestSettlementOfAHookedChannelDistributesWithHooks(t *testing.T) {
	ctx := context.Background()
	merchant := newKey(t).PublicKey()
	cases := []struct {
		name          string
		hooked        bool
		discriminator byte
	}{
		{name: "V1 channel", discriminator: byte(pcgen.DistributeDiscriminator)},
		{name: "V2 hooked channel", hooked: true, discriminator: paymentchannels.DistributeWithHooksDiscriminator},
	}
	for _, tc := range cases {
		fx := newSessionFixture(t, func(fx *sessionFixture) {
			if tc.hooked {
				fx.hooked(t)
			}
		})
		state := fx.seedChannel(t, nil)
		instructions, err := fx.server().SettlementInstructions(ctx, state.ChannelID, merchant)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		distribute := instructions[len(instructions)-1]
		data, err := distribute.Data()
		if err != nil {
			t.Fatal(err)
		}
		if data[0] != tc.discriminator {
			t.Fatalf("%s: distribute tag %d, want %d", tc.name, data[0], tc.discriminator)
		}
		if !tc.hooked {
			continue
		}
		channel := solana.MustPublicKeyFromBase58(state.ChannelID)
		bundle, err := paymentchannels.DistributePhaseHookAccounts(channel, *fx.config.ChannelHooks, distribute.ProgramID())
		if err != nil {
			t.Fatal(err)
		}
		accounts := distribute.Accounts()
		tail := accounts[len(accounts)-len(bundle):]
		for i, meta := range bundle {
			if *tail[i] != *meta {
				t.Fatalf("%s: distribution hook account %d missing", tc.name, i)
			}
		}
	}
}
