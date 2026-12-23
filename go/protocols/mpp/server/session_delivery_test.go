package server

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// deliveryFixture is a fixture with one open client-signed channel of
// deposit 1000 and nothing spent.
func deliveryFixture(t *testing.T, mutate func(*ChannelState)) (*sessionFixture, *SessionServer, ChannelState) {
	t.Helper()
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, mutate)
	return fx, fx.server(), state
}

func TestBeginDeliveryReservesUpToTheDepositExactly(t *testing.T) {
	_, server, state := deliveryFixture(t, nil)
	ctx := context.Background()

	first, err := server.BeginDelivery(ctx, DeliveryRequest{SessionID: state.ChannelID, Amount: 600})
	if err != nil {
		t.Fatal(err)
	}
	if first.DeliveryID != state.ChannelID+":1" || first.Sequence != 1 || first.Amount != "600" {
		t.Fatalf("first directive = %+v", first)
	}
	if first.ExpiresAt != intents.DefaultSessionExpiresAt || first.CommitURL != nil || first.Proof != nil {
		t.Fatalf("defaults not applied: %+v", first)
	}
	// 600 + 400 == deposit: the boundary is inclusive.
	second, err := server.BeginDelivery(ctx, DeliveryRequest{
		SessionID: state.ChannelID, Amount: 400, DeliveryID: "custom", CommitURL: "https://x/commit", Proof: "p", ExpiresAt: 42,
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.DeliveryID != "custom" || second.Sequence != 2 || second.ExpiresAt != 42 ||
		second.CommitURL == nil || *second.CommitURL != "https://x/commit" || second.Proof == nil || *second.Proof != "p" {
		t.Fatalf("second directive = %+v", second)
	}
	// One more base unit is past the deposit once both reservations count.
	_, err = server.BeginDelivery(ctx, DeliveryRequest{SessionID: state.ChannelID, Amount: 1})
	requireRejected(t, "over deposit", err, "exceeds available deposit")

	stored, err := server.Store().GetChannel(ctx, state.ChannelID)
	if err != nil || stored == nil {
		t.Fatalf("GetChannel: %v", err)
	}
	if len(stored.PendingDeliveries) != 2 || stored.NextDeliverySequence != 2 {
		t.Fatalf("stored reservations = %+v", stored.PendingDeliveries)
	}
}

func TestBeginDeliveryCountsTheSpentCumulative(t *testing.T) {
	_, server, state := deliveryFixture(t, func(s *ChannelState) { s.Cumulative = 900 })
	ctx := context.Background()
	if _, err := server.BeginDelivery(ctx, DeliveryRequest{SessionID: state.ChannelID, Amount: 101}); err == nil {
		t.Fatal("reserved past deposit - cumulative")
	}
	if _, err := server.BeginDelivery(ctx, DeliveryRequest{SessionID: state.ChannelID, Amount: 100}); err != nil {
		t.Fatalf("positive control: %v", err)
	}
}

func TestBeginDeliveryRefusesUnusableChannels(t *testing.T) {
	ctx := context.Background()
	now := uint64(time.Now().Unix())
	cases := []struct {
		name   string
		mutate func(*ChannelState)
		amount uint64
		target string
		want   string
	}{
		{name: "zero amount", amount: 0, want: "greater than zero"},
		{name: "missing channel", amount: 1, target: "unknown", want: "not found"},
		{name: "sealed", mutate: func(s *ChannelState) { s.Sealed = true }, amount: 1, want: "sealed"},
		{name: "close pending", mutate: func(s *ChannelState) { s.CloseRequestedAt = &now }, amount: 1, want: "close is pending"},
	}
	for _, tc := range cases {
		_, server, state := deliveryFixture(t, tc.mutate)
		target := state.ChannelID
		if tc.target != "" {
			target = tc.target
		}
		_, err := server.BeginDelivery(ctx, DeliveryRequest{SessionID: target, Amount: tc.amount})
		requireRejected(t, tc.name, err, tc.want)
	}
}

func TestBeginDeliveryRefusesAReusedDeliveryID(t *testing.T) {
	ctx := context.Background()
	_, server, state := deliveryFixture(t, func(s *ChannelState) {
		s.PendingDeliveries = []PendingDelivery{{DeliveryID: "pending", Amount: 1, Sequence: 1}}
		s.CommittedDeliveries = []CommittedDelivery{{DeliveryID: "done", Amount: 1, Cumulative: 1}}
		s.NextDeliverySequence = 1
	})
	for _, id := range []string{"pending", "done"} {
		_, err := server.BeginDelivery(ctx, DeliveryRequest{SessionID: state.ChannelID, Amount: 1, DeliveryID: id})
		requireRejected(t, id, err, "already exists")
	}
}

func TestFitsInDepositTreatsOverflowAsExceeding(t *testing.T) {
	cases := []struct {
		cumulative, pending, amount, deposit uint64
		want                                 bool
	}{
		{0, 0, 10, 10, true},
		{0, 0, 11, 10, false},
		{4, 3, 3, 10, true},
		{4, 3, 4, 10, false},
		{math.MaxUint64, 1, 0, math.MaxUint64, false},
		{1, math.MaxUint64 - 1, 1, math.MaxUint64, false},
		{0, 0, math.MaxUint64, math.MaxUint64, true},
	}
	for _, tc := range cases {
		if got := fitsInDeposit(tc.cumulative, tc.pending, tc.amount, tc.deposit); got != tc.want {
			t.Errorf("fitsInDeposit(%d, %d, %d, %d) = %v, want %v", tc.cumulative, tc.pending, tc.amount, tc.deposit, got, tc.want)
		}
	}
}

func TestProcessCommitSettlesTheReservationOnceAndReplays(t *testing.T) {
	fx, server, state := deliveryFixture(t, nil)
	ctx := context.Background()
	directive, err := server.BeginDelivery(ctx, DeliveryRequest{SessionID: state.ChannelID, Amount: 600})
	if err != nil {
		t.Fatal(err)
	}
	// The client may commit less than it reserved.
	voucher := fx.signVoucher(t, state.ChannelID, "500", fx.signer)
	receipt, err := server.ProcessCommit(ctx, &intents.CommitPayload{DeliveryID: directive.DeliveryID, Voucher: voucher})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Status != intents.CommitStatusCommitted || receipt.Amount != "500" || receipt.Cumulative != "500" {
		t.Fatalf("receipt = %+v", receipt)
	}
	stored, err := server.Store().GetChannel(ctx, state.ChannelID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Cumulative != 500 || stored.SpentAmount != 500 || len(stored.PendingDeliveries) != 0 ||
		len(stored.CommittedDeliveries) != 1 || stored.HighestVoucherSignature == nil || *stored.HighestVoucherSignature != voucher.Signature {
		t.Fatalf("stored after commit = %+v", stored)
	}

	replay, err := server.ProcessCommit(ctx, &intents.CommitPayload{DeliveryID: directive.DeliveryID, Voucher: voucher})
	if err != nil {
		t.Fatal(err)
	}
	if replay.Status != intents.CommitStatusReplayed || replay.Amount != "500" {
		t.Fatalf("replay = %+v", replay)
	}
	again, err := server.Store().GetChannel(ctx, state.ChannelID)
	if err != nil {
		t.Fatal(err)
	}
	if again.Cumulative != 500 || again.SpentAmount != 500 {
		t.Fatalf("replay moved the watermark: %+v", again)
	}

	other := fx.signVoucher(t, state.ChannelID, "501", fx.signer)
	_, err = server.ProcessCommit(ctx, &intents.CommitPayload{DeliveryID: directive.DeliveryID, Voucher: other})
	requireRejected(t, "different voucher", err, "already committed with different voucher")
}

func TestProcessCommitReplayStillVerifiesTheSignature(t *testing.T) {
	fx, server, state := deliveryFixture(t, nil)
	forged := fx.signVoucher(t, state.ChannelID, "5", fx.payer)
	fx.seedChannel(t, func(s *ChannelState) {
		s.Cumulative = 5
		s.CommittedDeliveries = []CommittedDelivery{{DeliveryID: "d", Amount: 5, Cumulative: 5, VoucherSignature: forged.Signature}}
	})
	_, err := server.ProcessCommit(context.Background(), &intents.CommitPayload{DeliveryID: "d", Voucher: forged})
	if err == nil {
		t.Fatal("replay with a voucher the authorized signer did not sign was accepted")
	}
	if state.AuthorizedSigner == fx.payer.PublicKey().String() {
		t.Fatal("fixture invariant: payer must not be the authorized signer")
	}
}

func TestProcessCommitRefusesInvalidCommits(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		reserve    uint64
		expiresAt  int64
		watermark  uint64
		delivery   string
		cumulative string
		wrongKey   bool
		target     string
		want       string
	}{
		{name: "unknown delivery", reserve: 10, delivery: "other", cumulative: "5", want: "not found"},
		{name: "expired delivery", reserve: 10, expiresAt: 1, cumulative: "5", want: "expired"},
		{name: "not above watermark", reserve: 10, watermark: 5, cumulative: "5", want: "must exceed watermark"},
		{name: "more than reserved", reserve: 10, cumulative: "11", want: "exceeds reserved amount"},
		{name: "wrong signer", reserve: 10, cumulative: "5", wrongKey: true, want: "authorized signer"},
		{name: "bad cumulative", reserve: 10, cumulative: "-1", want: "invalid cumulative"},
		{name: "missing channel", reserve: 10, cumulative: "5", target: "random", want: "not found"},
	}
	for _, tc := range cases {
		fx, server, state := deliveryFixture(t, func(s *ChannelState) { s.Cumulative = tc.watermark })
		directive, err := server.BeginDelivery(ctx, DeliveryRequest{SessionID: state.ChannelID, Amount: tc.reserve, ExpiresAt: tc.expiresAt})
		if err != nil {
			t.Fatalf("%s: reserve: %v", tc.name, err)
		}
		deliveryID := directive.DeliveryID
		if tc.delivery != "" {
			deliveryID = tc.delivery
		}
		key := fx.signer
		if tc.wrongKey {
			key = fx.payer
		}
		channelID := state.ChannelID
		if tc.target == "random" {
			channelID = newKey(t).PublicKey().String()
		}
		voucher := fx.signVoucher(t, channelID, "1", key)
		voucher.Data.CumulativeAmount = tc.cumulative
		if tc.cumulative != "-1" {
			voucher = fx.signVoucher(t, channelID, tc.cumulative, key)
		}
		_, err = server.ProcessCommit(ctx, &intents.CommitPayload{DeliveryID: deliveryID, Voucher: voucher})
		requireRejected(t, tc.name, err, tc.want)
	}
}

// staleStore serves one snapshot to the unlocked preflight read while the
// locked update sees the live state, so the in-lock re-checks are exercised
// the way a concurrent writer would trigger them.
type staleStore struct {
	*MemoryChannelStore
	snapshot *ChannelState
}

func (s staleStore) GetChannel(context.Context, string) (*ChannelState, error) {
	copied := s.snapshot.clone()
	return &copied, nil
}

func TestProcessCommitRechecksUnderTheChannelLock(t *testing.T) {
	ctx := context.Background()
	now := uint64(time.Now().Unix())
	cases := []struct {
		name string
		live func(*ChannelState, CommittedDelivery)
		want string
	}{
		{name: "sealed meanwhile", live: func(s *ChannelState, _ CommittedDelivery) { s.Sealed = true }, want: "sealed"},
		{name: "close requested meanwhile", live: func(s *ChannelState, _ CommittedDelivery) { s.CloseRequestedAt = &now }, want: "close is pending"},
		{name: "reservation gone", live: func(s *ChannelState, _ CommittedDelivery) { s.PendingDeliveries = nil }, want: "not found"},
		{name: "watermark moved", live: func(s *ChannelState, _ CommittedDelivery) { s.Cumulative = 7 }, want: "must exceed watermark"},
		{name: "expired meanwhile", live: func(s *ChannelState, _ CommittedDelivery) { s.PendingDeliveries[0].ExpiresAt = 1 }, want: "expired"},
		{name: "committed differently", live: func(s *ChannelState, c CommittedDelivery) {
			c.VoucherSignature = "other"
			s.CommittedDeliveries = []CommittedDelivery{c}
		}, want: "different voucher"},
	}
	for _, tc := range cases {
		fx := newSessionFixture(t, nil)
		snapshot := fx.seedChannel(t, func(s *ChannelState) {
			s.PendingDeliveries = []PendingDelivery{{DeliveryID: "d", Amount: 10, Sequence: 1, ExpiresAt: intents.DefaultSessionExpiresAt}}
		})
		voucher := fx.signVoucher(t, snapshot.ChannelID, "5", fx.signer)
		fx.seedChannel(t, func(s *ChannelState) {
			s.PendingDeliveries = []PendingDelivery{{DeliveryID: "d", Amount: 10, Sequence: 1, ExpiresAt: intents.DefaultSessionExpiresAt}}
			tc.live(s, CommittedDelivery{DeliveryID: "d", Amount: 5, Cumulative: 5, VoucherSignature: voucher.Signature})
		})
		server := NewSessionServer(fx.config, staleStore{MemoryChannelStore: fx.store, snapshot: &snapshot})
		_, err := server.ProcessCommit(ctx, &intents.CommitPayload{DeliveryID: "d", Voucher: voucher})
		requireRejected(t, tc.name, err, tc.want)
	}

	// A concurrent identical commit is reported as a replay, not charged twice.
	fx := newSessionFixture(t, nil)
	snapshot := fx.seedChannel(t, func(s *ChannelState) {
		s.PendingDeliveries = []PendingDelivery{{DeliveryID: "d", Amount: 10, Sequence: 1, ExpiresAt: intents.DefaultSessionExpiresAt}}
	})
	voucher := fx.signVoucher(t, snapshot.ChannelID, "5", fx.signer)
	fx.seedChannel(t, func(s *ChannelState) {
		s.Cumulative = 5
		s.CommittedDeliveries = []CommittedDelivery{{DeliveryID: "d", Amount: 5, Cumulative: 5, VoucherSignature: voucher.Signature}}
	})
	server := NewSessionServer(fx.config, staleStore{MemoryChannelStore: fx.store, snapshot: &snapshot})
	receipt, err := server.ProcessCommit(ctx, &intents.CommitPayload{DeliveryID: "d", Voucher: voucher})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Status != intents.CommitStatusReplayed {
		t.Fatalf("concurrent identical commit status = %s, want replayed", receipt.Status)
	}
}
