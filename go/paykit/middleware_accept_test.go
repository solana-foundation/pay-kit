package paykit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Payout addresses for the accept-routing tests; any non-empty string works
// because the fake adapters never touch the chain.
const (
	acceptTestSeller   Address = "SELLER1111111111111111111111111111111111111"
	acceptTestPlatform Address = "PLATFORM11111111111111111111111111111111111"
)

// protocolEntry is an accepts[] entry that serialises its protocol, so a
// test can read which adapters the 402 offered.
type protocolEntry struct {
	Protocol Protocol `json:"protocol"`
}

func (e protocolEntry) AcceptsProtocol() Protocol { return e.Protocol }

// namedAdapter is a captureAdapter whose accepts[] entry names its protocol.
type namedAdapter struct{ captureAdapter }

func (a *namedAdapter) AcceptsEntry(*Gate) AcceptsEntry { return protocolEntry{a.protocol} }

// bothAdaptersClient wires a capturing x402 and MPP adapter behind a config
// that accepts both, so only the gate decides which one may verify.
func bothAdaptersClient() (*Client, *namedAdapter, *namedAdapter) {
	x402 := &namedAdapter{captureAdapter{protocol: X402, pmt: &Payment{Protocol: X402}}}
	mpp := &namedAdapter{captureAdapter{protocol: MPP, pmt: &Payment{Protocol: MPP}}}
	c := &Client{
		Config:       Config{Network: SolanaLocalnet, Accept: []Protocol{X402, MPP}},
		x402Adapter:  x402,
		mppAdapter:   mpp,
		errorHandler: DefaultErrorHandler,
	}
	return c, x402, mpp
}

func feeGate() Gate {
	return Gate{
		Amount:   MustParseUSD("1.00"),
		PayTo:    acceptTestSeller,
		FeeOnTop: Fees{acceptTestPlatform: MustParseUSD("0.25")},
	}
}

// serveWithX402Credential sends a request carrying both x402 headers through
// the gate and returns the recorder.
func serveWithX402Credential(c *Client, gate Gate) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/paid", nil)
	r.Header.Set("Payment-Signature", "v2-cred")
	r.Header.Set("X-PAYMENT", "v1-cred")
	rec := httptest.NewRecorder()
	c.Require(gate)(okHandler()).ServeHTTP(rec, r)
	return rec
}

func acceptedProtocols(t *testing.T, rec *httptest.ResponseRecorder) []Protocol {
	t.Helper()
	var body struct {
		Accepts []struct {
			Protocol Protocol `json:"protocol"`
		} `json:"accepts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode 402 body: %v (%s)", err, rec.Body.String())
	}
	out := make([]Protocol, 0, len(body.Accepts))
	for _, a := range body.Accepts {
		out = append(out, a.Protocol)
	}
	return out
}

// Positive control: without fees an x402 credential reaches the x402 adapter.
func TestRequireRoutesX402CredentialOnPlainGate(t *testing.T) {
	c, x402, _ := bothAdaptersClient()
	rec := serveWithX402Credential(c, Gate{Amount: MustParseUSD("1.00"), PayTo: acceptTestSeller})
	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d want 200", rec.Code)
	}
	if x402.seen == nil {
		t.Fatal("x402 adapter was not asked to verify a plain gate's credential")
	}
}

// A fee gate with an inherited accept list must never hand an x402
// credential to the exact adapter: it verifies one transfer of Total() to
// PayTo, so the fee legs would be skipped.
func TestRequireNeverRoutesX402OnFeeGate(t *testing.T) {
	c, x402, mpp := bothAdaptersClient()
	rec := serveWithX402Credential(c, feeGate())
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status: got %d want 402", rec.Code)
	}
	if x402.seen != nil {
		t.Fatal("x402 adapter verified a credential for a fee-bearing gate")
	}
	if mpp.seen != nil {
		t.Fatal("mpp adapter verified a request that carried no MPP credential")
	}
	got := acceptedProtocols(t, rec)
	if len(got) != 1 || got[0] != MPP {
		t.Fatalf("402 accepts: got %v want [mpp]", got)
	}
}

// A gate that names only MPP refuses x402 even when the client accepts it.
func TestRequireNeverRoutesX402OnExplicitMppGate(t *testing.T) {
	c, x402, _ := bothAdaptersClient()
	rec := serveWithX402Credential(c, Gate{Amount: MustParseUSD("1.00"), Accept: []Protocol{MPP}})
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status: got %d want 402", rec.Code)
	}
	if x402.seen != nil {
		t.Fatal("x402 adapter verified a credential for an MPP-only gate")
	}
}

// A fee gate still routes an MPP credential to the MPP adapter.
func TestRequireRoutesMppCredentialOnFeeGate(t *testing.T) {
	c, x402, mpp := bothAdaptersClient()
	r := paidRequest()
	r.Header.Set("Payment-Signature", "v2-cred")
	rec := httptest.NewRecorder()
	c.Require(feeGate())(okHandler()).ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d want 200", rec.Code)
	}
	if mpp.seen == nil || x402.seen != nil {
		t.Fatalf("fee gate routed to the wrong adapter: mpp=%v x402=%v", mpp.seen != nil, x402.seen != nil)
	}
}

func TestGateAcceptedProtocols(t *testing.T) {
	inherited := []Protocol{X402, MPP}
	cases := []struct {
		name string
		gate Gate
		want []Protocol
	}{
		{"inherits in order", Gate{}, []Protocol{X402, MPP}},
		{"explicit list wins", Gate{Accept: []Protocol{MPP}}, []Protocol{MPP}},
		{"fee within drops x402", Gate{FeeWithin: Fees{acceptTestPlatform: MustParseUSD("0.10")}}, []Protocol{MPP}},
		{"fee on top drops x402", Gate{FeeOnTop: Fees{acceptTestPlatform: MustParseUSD("0.10")}}, []Protocol{MPP}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.gate.AcceptedProtocols(inherited)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v want %v", got, tc.want)
				}
			}
			for _, p := range []Protocol{X402, MPP} {
				if tc.gate.Accepts(p, inherited) != containsProtocol(tc.want, p) {
					t.Fatalf("Accepts(%s) disagrees with AcceptedProtocols %v", p, got)
				}
			}
		})
	}
	// An x402-only inherited list on a fee gate leaves nothing to accept.
	fee := feeGate()
	if got := fee.AcceptedProtocols([]Protocol{X402}); len(got) != 0 {
		t.Fatalf("fee gate over x402-only config: got %v want []", got)
	}
}
