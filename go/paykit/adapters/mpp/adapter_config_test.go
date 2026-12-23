package mpp

import (
	"strings"
	"testing"

	"github.com/solana-foundation/pay-kit/go/paykit"
)

// The adapter refuses to start without the challenge HMAC secret or a
// replay store: either missing would make every credential unverifiable or
// replayable.
func TestNewRequiresTheSecretAndTheReplayStore(t *testing.T) {
	cfg := testCfg()
	adapter, err := New(cfg)
	if err != nil {
		t.Fatalf("positive control: %v", err)
	}
	if adapter.Protocol() != paykit.MPP {
		t.Fatalf("protocol %v", adapter.Protocol())
	}
	noSecret := testCfg()
	noSecret.MPP.ChallengeBindingSecret = nil
	if _, err := New(noSecret); err == nil || !strings.Contains(err.Error(), "ChallengeBindingSecret") {
		t.Fatalf("no secret: %v", err)
	}
	noStore := testCfg()
	noStore.MPP.Store = nil
	if _, err := New(noStore); err == nil || !strings.Contains(err.Error(), "Store") {
		t.Fatalf("no store: %v", err)
	}
}
