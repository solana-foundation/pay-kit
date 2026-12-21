package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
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

// hookedOpen is the fixture's valid open on a hooked V2 server.
func (fx *sessionFixture) hookedOpen(t *testing.T) (intents.OpenPayload, paymentchannels.OpenChannelParams) {
	t.Helper()
	params := fx.openParams(t, 1000)
	instruction, err := paymentchannels.BuildOpenWithHooksInstruction(params, *fx.config.ChannelHooks)
	if err != nil {
		t.Fatal(err)
	}
	tx := fx.signedTx(t, params.RentPayer, []solana.Instruction{instruction}, fx.payer)
	return fx.openPayload(t, params, tx), params
}

// confirmedV2Channel is the 1121-byte account the program writes for a
// hooked open of params committing hooks, with mutate applied to the bytes.
func confirmedV2Channel(t *testing.T, params paymentchannels.OpenChannelParams, distribution [32]byte, hooks paymentchannels.ChannelHooks, mutate func([]byte)) *rpc.Account {
	t.Helper()
	base := confirmedChannel(t, params, distribution, func(c *pcgen.Channel, _ *rpc.Account) {
		c.Version = paymentchannels.ChannelVersion2
	})
	data := make([]byte, paymentchannels.ChannelAccountV2Size)
	copy(data, base.Data.GetBinary())
	hash, err := hooks.ConfigHash()
	if err != nil {
		t.Fatal(err)
	}
	fixed, err := hooks.EncodeFixed()
	if err != nil {
		t.Fatal(err)
	}
	// guard (idle) and operation sequence stay zero.
	copy(data[paymentchannels.ChannelAccountV1Size+9:], hash[:])
	copy(data[paymentchannels.ChannelAccountV1Size+41:], fixed[:])
	if mutate != nil {
		mutate(data)
	}
	base.Data = rpc.DataBytesOrJSONFromBytes(data)
	return base
}

// TestOpenVerifierRequiresTheCommittedHooks: a client can pre-open the
// challenged channel address with another hook policy; the challenged open
// then fails to broadcast, and the existing account matches every V1 field.
// The verifier must credit only an account committing exactly the
// advertised hooks, with an idle guard and the V2 version byte.
func TestOpenVerifierRequiresTheCommittedHooks(t *testing.T) {
	foreign := fixtureHooks(t)
	foreign.PostDistribute.Entrypoint[0] ^= 1
	unhooked := paymentchannels.ChannelHooks{}
	cases := []struct {
		name    string
		hooks   *paymentchannels.ChannelHooks // nil: the advertised policy
		mutate  func([]byte)
		sendErr error
		want    string // "" accepts
	}{
		{name: "advertised hooks"},
		{name: "advertised hooks, lost send", sendErr: errors.New("connection reset")},
		{name: "pre-opened with other hooks", hooks: foreign, sendErr: errors.New("already in use"),
			want: "hooks do not match"},
		{name: "other hooks", hooks: foreign, want: "hooks do not match"},
		{name: "no hooks", hooks: &unhooked, want: "hooks do not match"},
		{name: "active guard", mutate: func(d []byte) { d[paymentchannels.ChannelAccountV1Size] = 1 }, want: "guard"},
		{name: "V1 version byte", mutate: func(d []byte) { d[1] = paymentchannels.ChannelVersion1 }, want: "version"},
	}
	for _, tc := range cases {
		fx := newSessionFixture(t, func(fx *sessionFixture) { fx.hooked(t) })
		payload, params := fx.hookedOpen(t)
		server := fx.server()
		committed := *fx.config.ChannelHooks
		if tc.hooks != nil {
			committed = *tc.hooks
		}
		fake := testutil.NewFakeRPC()
		fake.SendErr = tc.sendErr
		fake.Accounts[payload.ChannelID] = confirmedV2Channel(t, params, server.distributionHash(), committed, tc.mutate)
		err := NewOpenTxVerifier(server, fake)(context.Background(), &payload, fx.context())
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		requireRejected(t, tc.name, err, tc.want)
	}
}
