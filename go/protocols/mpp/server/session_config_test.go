package server

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

func staticOpenContext(context.Context) (string, uint64, error) {
	return "EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N", 250_000_000, nil
}

// The challenge advertises exactly the open terms the server will enforce.
func TestBuildChallengeRequestAdvertisesTheEnforcedTerms(t *testing.T) {
	ctx := context.Background()
	suggested, minimum := uint64(5000), uint64(1000)
	split := newKey(t).PublicKey()
	fx := newSessionFixture(t, func(fx *sessionFixture) {
		fx.config.OpenContext = staticOpenContext
		fx.config.SuggestedDeposit, fx.config.MinimumDeposit = &suggested, &minimum
		fx.config.MinVoucherDelta = 7
		fx.config.TransactionVersions = []paycore.TxVersion{0, 1}
		fx.config.Splits = []Split{{Recipient: split, BPS: 250}}
	})
	fx.sponsored()
	request, err := fx.server().BuildChallengeRequest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	details := request.MethodDetails
	if request.SuggestedDeposit == nil || *request.SuggestedDeposit != "5000" || request.MinimumDeposit == nil || *request.MinimumDeposit != "1000" {
		t.Fatalf("deposit bounds %+v", request)
	}
	if details.FeePayer == nil || !*details.FeePayer || details.FeePayerKey == nil || *details.FeePayerKey != fx.sponsor.PublicKey().String() {
		t.Fatalf("fee payer %+v", details)
	}
	if details.MinVoucherDelta == nil || *details.MinVoucherDelta != "7" || details.TransactionVersions == nil ||
		len(*details.TransactionVersions) != 2 || len(details.DistributionSplits) != 1 || details.DistributionSplits[0].ShareBps != 250 {
		t.Fatalf("details %+v", details)
	}
	if details.RecentBlockhash == nil || details.RecentSlot == nil || uint64(*details.RecentSlot) != 250_000_000 {
		t.Fatalf("open context %+v", details)
	}
}

func TestBuildChallengeRequestFailsClosed(t *testing.T) {
	ctx := context.Background()
	two := paymentchannels.ChannelVersion2
	cases := map[string]func(*sessionFixture){
		"no open context": func(*sessionFixture) {},
		"open context error": func(fx *sessionFixture) {
			fx.config.OpenContext = func(context.Context) (string, uint64, error) { return "", 0, errors.New("rpc down") }
		},
		"native SOL": func(fx *sessionFixture) {
			fx.config.OpenContext, fx.config.Currency = staticOpenContext, "SOL"
		},
		"version 2 without hooks": func(fx *sessionFixture) {
			fx.config.OpenContext, fx.config.ChannelVersion = staticOpenContext, &two
		},
		"hooks without version 2": func(fx *sessionFixture) {
			fx.config.OpenContext = staticOpenContext
			fx.config.ChannelHooks = &paymentchannels.ChannelHooks{}
		},
	}
	for name, mutate := range cases {
		fx := newSessionFixture(t, mutate)
		if _, err := fx.server().BuildChallengeRequest(ctx); err == nil {
			t.Errorf("%s: a challenge was built", name)
		}
	}
}

func TestSessionServerDefaultsAndOverrides(t *testing.T) {
	window := int64(42)
	program := newKey(t).PublicKey()
	fx := newSessionFixture(t, func(fx *sessionFixture) {
		fx.config.SettlementWindowSeconds = &window
		fx.config.ChannelProgram = &program
		fx.config.IdleTimeoutSeconds = 77
	})
	server := fx.server()
	if server.settlementWindow() != 42 || !server.channelProgram().Equals(program) || server.idleTimeoutSeconds() != 77 {
		t.Fatalf("overrides: window %d program %s idle %d", server.settlementWindow(), server.channelProgram(), server.idleTimeoutSeconds())
	}
	if server.Config().Amount != fx.config.Amount {
		t.Fatal("Config does not return the configuration")
	}
	if _, err := server.VerifyVoucher(context.Background(), &intents.VoucherPayload{}, 0); err == nil {
		t.Fatal("a zero voucher price was accepted")
	}
}

func TestTopUpRefusesUnusableChannelsAndOverflow(t *testing.T) {
	ctx := context.Background()
	now := uint64(1)
	cases := map[string]struct {
		mutate func(*ChannelState)
		amount string
		want   string
	}{
		"zero amount":   {nil, "0", "must be positive"},
		"bad amount":    {nil, "1.5", "additionalAmount"},
		"sealed":        {func(s *ChannelState) { s.Sealed = true }, "5", "closed"},
		"close pending": {func(s *ChannelState) { s.CloseRequestedAt = &now }, "5", "closed"},
	}
	for name, tc := range cases {
		fx := newSessionFixture(t, nil)
		state := fx.seedChannel(t, tc.mutate)
		_, err := fx.server().ProcessTopUp(ctx, &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: tc.amount, Transaction: "AA=="})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// Offline checks run before the verifier is consulted, so the missing
	// verifier only surfaces for a top-up that is otherwise well formed.
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	valid := topUpTx(t, fx, solana.MustPublicKeyFromBase58(state.ChannelID), 5, fx.payer.PublicKey())
	_, err := fx.server().ProcessTopUp(ctx, &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: "5", Transaction: valid})
	if err == nil || !strings.Contains(err.Error(), "requires a configured RPC verifier") {
		t.Errorf("no verifier: %v", err)
	}
	if _, err := fx.server().ProcessTopUp(ctx, &intents.TopUpPayload{ChannelID: "missing", AdditionalAmount: "5"}); err == nil {
		t.Error("a top-up of an unknown channel was accepted")
	}

	full := ChannelState{ChannelID: "c", Deposit: math.MaxUint64}
	if _, err := creditTopUp(&full, "c", 1, "sig"); err == nil {
		t.Error("a top-up overflowed the deposit")
	}
	if _, err := creditTopUp(nil, "c", 1, "sig"); err == nil {
		t.Error("a vanished channel was credited")
	}
	sealed := ChannelState{ChannelID: "c", Sealed: true}
	if _, err := creditTopUp(&sealed, "c", 1, "sig"); err == nil {
		t.Error("a sealed channel was credited")
	}
	credited := ChannelState{ChannelID: "c", Deposit: 10, ProcessedTopUpSignatures: []string{"sig"}}
	if next, err := creditTopUp(&credited, "c", 5, "sig"); err != nil || next.Deposit != 10 {
		t.Errorf("a processed top-up was credited again: %+v %v", next, err)
	}
}
