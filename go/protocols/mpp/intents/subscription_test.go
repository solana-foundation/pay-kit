package intents

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

func TestPeriodMapping(t *testing.T) {
	for _, tc := range []struct {
		unit  SubscriptionPeriodUnit
		count string
		hours uint64
		ok    bool
	}{
		{PeriodUnitDay, "1", 24, true},
		{PeriodUnitDay, "365", 8760, true},
		{PeriodUnitWeek, "52", 8736, true},
		{PeriodUnitDay, "366", 0, false},
		{PeriodUnitWeek, "53", 0, false},
		{PeriodUnitDay, "0", 0, false},
		{PeriodUnitDay, "07", 0, false},
		{PeriodUnitDay, "+7", 0, false},
		{PeriodUnitDay, "7.0", 0, false},
		{PeriodUnitDay, "7e0", 0, false},
		{PeriodUnitDay, " 7", 0, false},
		{PeriodUnitDay, "18446744073709551616", 0, false},
	} {
		hours, err := BillingPeriodHours(tc.unit, tc.count)
		if (err == nil) != tc.ok || hours != tc.hours {
			t.Errorf("%s x %q = %d, %v", tc.unit, tc.count, hours, err)
		}
	}
	if _, err := ParsePeriodUnit(json.RawMessage(`"month"`)); err == nil {
		t.Fatal("month parsed as a period unit")
	}
	if _, err := ParsePeriodUnit(json.RawMessage(`7`)); err == nil {
		t.Fatal("a number parsed as a period unit")
	}
}

// The bearer-proof preimage is frozen by the shared vector
// subscription-auth-message-frozen.
func TestAuthenticationMessageIsFrozenJCS(t *testing.T) {
	auth := SubscriptionAuthentication{ChallengeID: "qT8wErYuI3oPlKjH6gFdSa", Payer: "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB"}
	got := string(auth.MessageBytes("AwCtiXLhCLxYytJ9Gz5qQBd8GxY6GrwfRdeevPysEgJy"))
	want := `{"domain":"mpp-subscription-auth-v1","payer":"GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB","subscriptionChallengeId":"qT8wErYuI3oPlKjH6gFdSa","subscriptionDelegation":"AwCtiXLhCLxYytJ9Gz5qQBd8GxY6GrwfRdeevPysEgJy"}`
	if got != want {
		t.Fatalf("message = %s", got)
	}
}

func TestAuthenticationVerify(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	auth := SubscriptionAuthentication{ChallengeID: "challenge", Payer: solana.PublicKeyFromBytes(public).String()}
	auth.Signature = solana.SignatureFromBytes(ed25519.Sign(private, auth.MessageBytes("delegation"))).String()
	if ok, err := auth.Verify("delegation"); !ok || err != nil {
		t.Fatalf("valid proof = %v, %v", ok, err)
	}
	if ok, _ := auth.Verify("other-delegation"); ok {
		t.Fatal("proof verified for another delegation")
	}
	other := auth
	other.ChallengeID = "other"
	if ok, _ := other.Verify("delegation"); ok {
		t.Fatal("proof verified for another challenge")
	}
	other = auth
	other.Payer = "not-a-key"
	if _, err := other.Verify("delegation"); err == nil {
		t.Fatal("a malformed payer verified")
	}
}

func specRequest() map[string]any {
	return map[string]any{
		"amount": "10000000", "currency": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
		"periodUnit": "day", "periodCount": "30", "recipient": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
		"externalId": "merchant-subscription-270",
		"methodDetails": map[string]any{
			"decimals": 6, "mint": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "network": "mainnet",
			"planAddress": "8tWbqLkUJoYy7zXc5h2EvCRoaQEv2xnQjUuYhc3rzCgT", "puller": "5fKb5cF22cFybZB1H4hLDydFhwoQy9JzKzRWaSbMkB6h",
			"subscriptionProgram": "De1egAFMkMWZSN5rYXRj9CAdheBamobVNubTsi9avR44",
			"tokenProgram":        "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
		},
	}
}

func parseTerms(t *testing.T, request map[string]any) (SubscriptionTerms, error) {
	t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSubscriptionRequest(raw)
	if err != nil {
		return SubscriptionTerms{}, err
	}
	return ParseSubscriptionTerms(parsed)
}

func TestRequestRoundTripsAsJCS(t *testing.T) {
	raw, _ := json.Marshal(specRequest())
	request, err := ParseSubscriptionRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := wire.CanonicalJSON(request.ToMap())
	want, _ := wire.CanonicalJSON(specRequest())
	if string(got) != string(want) {
		t.Fatalf("round trip = %s, want %s", got, want)
	}
}

func TestTermsRefuseOutOfProfileRequests(t *testing.T) {
	if _, err := parseTerms(t, specRequest()); err != nil {
		t.Fatalf("spec request refused: %v", err)
	}
	details := func(r map[string]any) map[string]any { return r["methodDetails"].(map[string]any) }
	for name, mutate := range map[string]func(map[string]any){
		"month":               func(r map[string]any) { r["periodUnit"] = "month" },
		"no recipient":        func(r map[string]any) { delete(r, "recipient") },
		"zero amount":         func(r map[string]any) { r["amount"] = "0" },
		"currency not mint":   func(r map[string]any) { r["currency"] = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU" },
		"no decimals":         func(r map[string]any) { delete(details(r), "decimals") },
		"no puller":           func(r map[string]any) { delete(details(r), "puller") },
		"token program":       func(r map[string]any) { details(r)["tokenProgram"] = "11111111111111111111111111111111" },
		"fee payer no key":    func(r map[string]any) { details(r)["feePayer"] = true },
		"no methodDetails":    func(r map[string]any) { delete(r, "methodDetails") },
		"versions without v0": func(r map[string]any) { details(r)["transactionVersions"] = []int{1} },
	} {
		request := specRequest()
		mutate(request)
		if _, err := parseTerms(t, request); err == nil {
			t.Errorf("%s: terms parsed", name)
		}
	}
}

func TestActivatePayloadRequiresAProof(t *testing.T) {
	_, err := DecodeActivatePayload([]byte(`{"type":"transaction","transaction":"AA=="}`))
	if err == nil || !strings.Contains(err.Error(), `missing authentication.type="proof"`) {
		t.Fatalf("missing proof error = %v", err)
	}
	if _, err := ParseSubscriptionAccessPayload([]byte(`{"type":"transaction","subscriptionDelegation":"x","authentication":{}}`)); err == nil {
		t.Fatal("an access payload of type transaction parsed")
	}
}
