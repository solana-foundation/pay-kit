package client

// Branch-coverage tests for the upto client: the challenge recentSlot
// requirement, header-build error propagation, and the malformed-challenge
// parse branches.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	x402 "github.com/solana-foundation/pay-kit/go/protocols/x402"
)

func TestBuildUptoPayloadWithoutSlotHintNeedsRPC(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}

	missing := uptoRequirements(priv.PublicKey())
	missing.Extra.RecentSlot = nil
	if _, err := BuildUptoPayload(context.Background(), signer, missing, 4102444800, "n-1", UptoBuildOptions{}); err == nil ||
		!strings.Contains(err.Error(), "no rpc") {
		t.Fatalf("error = %v, want missing recentSlot rejection", err)
	}
}

func TestParseUptoRequirementsRejectsNonIntegerSlot(t *testing.T) {
	raw := []byte(`{"scheme":"upto","extra":{"recentSlot":"not-a-slot"}}`)
	if _, err := x402.ParseUptoRequirements(raw); x402.UptoReasonOf(err) != x402.UptoRejectInvalidChallenge {
		t.Fatalf("error = %v, want invalid-challenge", err)
	}
	raw = []byte(`{"scheme":"upto","extra":{"recentSlot":341000000,"withdrawDelay":900}}`)
	parsed, err := x402.ParseUptoRequirements(raw)
	if err != nil || parsed.Extra.RecentSlot == nil || *parsed.Extra.RecentSlot != 341_000_000 {
		t.Fatalf("a JSON-number recentSlot must parse (RULINGS U1): %v %v", parsed.Extra.RecentSlot, err)
	}
	raw = []byte(`{"scheme":"upto","extra":{"withdrawDelay":900.5}}`)
	if _, err := x402.ParseUptoRequirements(raw); x402.UptoReasonOf(err) != x402.UptoRejectInvalidChallenge {
		t.Fatalf("error = %v, want invalid-challenge for a fractional withdrawDelay", err)
	}
}

func TestBuildUptoHeaderPropagatesPayloadError(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Extra.RecentSlot = nil
	if _, err := BuildUptoHeader(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{}); err == nil ||
		!strings.Contains(err.Error(), "no rpc") {
		t.Fatalf("error = %v, want payload error propagation", err)
	}
}

func TestParseUptoChallengeMalformedInputs(t *testing.T) {
	// Invalid base64 in the header.
	h := http.Header{}
	h.Set("payment-required", "!!not-base64!!")
	if _, ok := ParseUptoChallenge(h, nil); ok {
		t.Fatal("expected not-ok for invalid base64 header")
	}

	// Valid base64, invalid JSON in the header.
	h.Set("payment-required", "bm90LWpzb24=") // "not-json"
	if _, ok := ParseUptoChallenge(h, nil); ok {
		t.Fatal("expected not-ok for invalid JSON header")
	}

	// Invalid JSON body.
	if _, ok := ParseUptoChallenge(http.Header{}, []byte("not-json")); ok {
		t.Fatal("expected not-ok for invalid JSON body")
	}

	// No header and no body.
	if _, ok := ParseUptoChallenge(http.Header{}, nil); ok {
		t.Fatal("expected not-ok for empty inputs")
	}
}
