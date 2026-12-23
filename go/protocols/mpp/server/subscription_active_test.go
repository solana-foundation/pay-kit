package server

import (
	"context"
	"strings"
	"testing"
	"time"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
)

// The on-chain delegation, its authority and the route's configured expiry
// must all hold before subscription-gated work is served.
func TestVerifyActiveSubscriptionRefusesForeignAndExpiredState(t *testing.T) {
	ctx := context.Background()
	s := newSubscriptionScenario(t)
	now := s.now.Unix()
	delegation, _ := subscriptions.FindSubscriptionPDA(s.plan, s.subscriber.PublicKey(), subscriptions.DefaultProgramID())
	s.put(delegation, s.delegationBytes(scenarioInitID, 10_000_000, now-3600, 0))
	srv := s.server(t, s.config())
	if _, err := srv.VerifyActiveSubscription(ctx, s.subscriber.PublicKey(), "10000000", s.now); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	refuse := func(name string, srv *SubscriptionServer, amount, want string) {
		t.Helper()
		if _, err := srv.VerifyActiveSubscription(ctx, s.subscriber.PublicKey(), amount, s.now); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	refuse("bad amount", srv, "ten", "unsigned integer")
	refuse("other price", srv, "5000000", "not paid")

	past := s.now.Add(-time.Hour).Format(time.RFC3339)
	expired := s.config()
	expired.SubscriptionExpires = &past
	refuse("route expired", s.server(t, expired), "10000000", "has expired")

	// A delegation naming another subscriber (written at this subscriber's
	// PDA) is refused rather than trusted.
	forged := s.delegationBytes(scenarioInitID, 10_000_000, now-3600, 0)
	other := solana.NewWallet().PublicKey()
	copy(forged[3:35], other[:])
	s.put(delegation, forged)
	refuse("foreign delegation", srv, "10000000", "does not match the bound plan")

	s.rpc.MintOwners[delegation.String()] = solana.SystemProgramID
	refuse("foreign owner", srv, "10000000", "owner mismatch")

	s.put(delegation, []byte{1, 2, 3})
	refuse("malformed delegation", srv, "10000000", "")

	s.put(delegation, s.delegationBytes(scenarioInitID, 10_000_000, now-3600, 0))
	s.put(s.authority(), []byte{1})
	refuse("malformed authority", srv, "10000000", "")
}
