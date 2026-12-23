package x402

// Payload and accepted-requirement parsing of the upto preflight: every
// field is required at its JSON type, and integers hold their range.

import (
	"testing"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
)

func TestUptoPreflightRequiresEveryPayloadField(t *testing.T) {
	for _, field := range []string{"from", "maxAmount", "expiresAt", "validAfter", "nonce", "channelId", "deposit",
		"authorizedSigner", "openSlot", "openTransaction"} {
		f := newPreflightFixture()
		f.payload = func(p map[string]any) { delete(p, field) }
		expectReasonNamed(t, field+" missing", f.verify(t, testutil.NewFakeRPC()), UptoRejectInvalidPayload)
	}
	cases := map[string]func(map[string]any){
		"numeric from":         func(p map[string]any) { p["from"] = 1 },
		"numeric maxAmount":    func(p map[string]any) { p["maxAmount"] = 1000000 },
		"string expiresAt":     func(p map[string]any) { p["expiresAt"] = "1800000300" },
		"string validAfter":    func(p map[string]any) { p["validAfter"] = "0" },
		"hex nonce":            func(p map[string]any) { p["nonce"] = "0x10" },
		"negative nonce":       func(p map[string]any) { p["nonce"] = "-1" },
		"fractional openSlot":  func(p map[string]any) { p["openSlot"] = "1.5" },
		"overflowing openSlot": func(p map[string]any) { p["openSlot"] = "18446744073709551616" },
		"numeric transaction":  func(p map[string]any) { p["openTransaction"] = 7 },
		"payload array":        nil,
	}
	for name, mutate := range cases {
		f := newPreflightFixture()
		f.payload = mutate
		if mutate == nil {
			f.payload = func(p map[string]any) {
				for key := range p {
					delete(p, key)
				}
			}
		}
		expectReasonNamed(t, name, f.verify(t, testutil.NewFakeRPC()), UptoRejectInvalidPayload)
	}
}

func TestUptoPreflightRequiresTheAcceptedShape(t *testing.T) {
	extra := func(r map[string]any) map[string]any { return r["extra"].(map[string]any) }
	cases := map[string]func(map[string]any){
		"no extra":              func(r map[string]any) { delete(r, "extra") },
		"no network":            func(r map[string]any) { delete(r, "network") },
		"numeric asset":         func(r map[string]any) { r["asset"] = 1 },
		"string timeout":        func(r map[string]any) { r["maxTimeoutSeconds"] = "300" },
		"no timeout":            func(r map[string]any) { delete(r, "maxTimeoutSeconds") },
		"no withdraw delay":     func(r map[string]any) { delete(extra(r), "withdrawDelay") },
		"oversized delay":       func(r map[string]any) { extra(r)["withdrawDelay"] = 4294967296 },
		"numeric token program": func(r map[string]any) { extra(r)["tokenProgram"] = 1 },
		"numeric memo":          func(r map[string]any) { extra(r)["memo"] = 1 },
		"string versions":       func(r map[string]any) { extra(r)["transactionVersions"] = "0" },
		"fractional validAfter": func(r map[string]any) { extra(r)["validAfter"] = 1.5 },
		"negative recentSlot":   func(r map[string]any) { extra(r)["recentSlot"] = "-1" },
		"numeric receiver":      func(r map[string]any) { extra(r)["receiverAuthorizer"] = 1 },
	}
	for name, mutate := range cases {
		f := newPreflightFixture()
		f.accepted = mutate
		if err := f.verify(t, testutil.NewFakeRPC()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func expectReasonNamed(t *testing.T, name string, err error, want UptoRejectReason) {
	t.Helper()
	if got := UptoReasonOf(err); got != want {
		t.Errorf("%s: reason %d (%v), want %d", name, got, err, want)
	}
}
