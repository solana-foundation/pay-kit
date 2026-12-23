package intents

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

// fullSubscriptionRequest sets every optional field of the request and its
// methodDetails on top of the spec example.
func fullSubscriptionRequest() map[string]any {
	request := specRequest()
	request["subscriptionExpires"] = "2027-01-01T00:00:00Z"
	request["description"] = "Pro plan"
	details := request["methodDetails"].(map[string]any)
	for key, value := range map[string]any{
		"merchant": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin", "recipient": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
		"amount": "10000000", "feePayer": true, "feePayerKey": "5fKb5cF22cFybZB1H4hLDydFhwoQy9JzKzRWaSbMkB6h",
		"recentBlockhash": "EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N", "planIdNumeric": 7, "planBump": 254,
		"expectedPeriodHours": 720, "expectedCreatedAt": -1, "transactionVersions": []int{0, 1},
	} {
		details[key] = value
	}
	return request
}

func TestSubscriptionRequestRoundTripsEveryField(t *testing.T) {
	raw, err := json.Marshal(fullSubscriptionRequest())
	if err != nil {
		t.Fatal(err)
	}
	request, err := ParseSubscriptionRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := wire.CanonicalJSON(request.ToMap())
	want, _ := wire.CanonicalJSON(fullSubscriptionRequest())
	if string(got) != string(want) {
		t.Fatalf("round trip\n got  %s\n want %s", got, want)
	}
	if hours, err := request.PeriodHours(); err != nil || hours != 720 {
		t.Fatalf("period hours %d %v", hours, err)
	}
	terms, err := ParseSubscriptionTerms(request)
	if err != nil {
		t.Fatalf("terms: %v", err)
	}
	if terms.FeePayer == nil || terms.RecentBlockhash == nil || len(terms.TransactionVersions) != 2 {
		t.Fatalf("terms dropped optional fields: %+v", terms)
	}
}

func TestSubscriptionRequestRefusesWrongTypes(t *testing.T) {
	details := func(r map[string]any) map[string]any { return r["methodDetails"].(map[string]any) }
	for name, mutate := range map[string]func(map[string]any){
		"not an object":            func(r map[string]any) { r["methodDetails"] = []int{} },
		"amount number":            func(r map[string]any) { r["amount"] = 1 },
		"currency missing":         func(r map[string]any) { delete(r, "currency") },
		"period unit missing":      func(r map[string]any) { delete(r, "periodUnit") },
		"period count number":      func(r map[string]any) { r["periodCount"] = 30 },
		"expires number":           func(r map[string]any) { r["subscriptionExpires"] = 1 },
		"description number":       func(r map[string]any) { r["description"] = 1 },
		"external id number":       func(r map[string]any) { r["externalId"] = 1 },
		"plan address number":      func(r map[string]any) { details(r)["planAddress"] = 1 },
		"merchant number":          func(r map[string]any) { details(r)["merchant"] = 1 },
		"decimals string":          func(r map[string]any) { details(r)["decimals"] = "6" },
		"decimals over u8":         func(r map[string]any) { details(r)["decimals"] = 256 },
		"plan bump negative":       func(r map[string]any) { details(r)["planBump"] = -1 },
		"created at fractional":    func(r map[string]any) { details(r)["expectedCreatedAt"] = 1.5 },
		"fee payer string":         func(r map[string]any) { details(r)["feePayer"] = "yes" },
		"versions not array":       func(r map[string]any) { details(r)["transactionVersions"] = 0 },
		"version two":              func(r map[string]any) { details(r)["transactionVersions"] = []int{0, 2} },
		"versions empty":           func(r map[string]any) { details(r)["transactionVersions"] = []int{} },
		"plan address empty":       func(r map[string]any) { details(r)["planAddress"] = "" },
		"mint empty":               func(r map[string]any) { details(r)["mint"] = "" },
		"token program empty":      func(r map[string]any) { details(r)["tokenProgram"] = "" },
		"puller empty":             func(r map[string]any) { details(r)["puller"] = "" },
		"no subscription program":  func(r map[string]any) { delete(details(r), "subscriptionProgram") },
		"bad recipient":            func(r map[string]any) { r["recipient"] = "x" },
		"bad mint":                 func(r map[string]any) { details(r)["mint"] = "x"; r["currency"] = "x" },
		"bad fee payer key":        func(r map[string]any) { details(r)["feePayer"] = true; details(r)["feePayerKey"] = "x" },
		"bad recent blockhash":     func(r map[string]any) { details(r)["recentBlockhash"] = "x" },
		"bad plan address":         func(r map[string]any) { details(r)["planAddress"] = "x" },
		"bad puller":               func(r map[string]any) { details(r)["puller"] = "x" },
		"bad subscription program": func(r map[string]any) { details(r)["subscriptionProgram"] = "x" },
		"zero period count":        func(r map[string]any) { r["periodCount"] = "0" },
		"period over a year":       func(r map[string]any) { r["periodCount"] = "400" },
	} {
		request := specRequest()
		mutate(request)
		if _, err := parseTerms(t, request); err == nil {
			t.Errorf("%s: terms parsed", name)
		}
	}
	if _, err := ParseSubscriptionRequest([]byte(`[]`)); err == nil {
		t.Error("an array parsed as a request")
	}
	if _, err := ParseSubscriptionRequest([]byte(`{"amount":`)); err == nil {
		t.Error("truncated JSON parsed as a request")
	}
	if _, err := ParseSubscriptionMethodDetails([]byte(`{"planAddress":"p"}`)); err == nil || !strings.HasPrefix(err.Error(), "invalid methodDetails") {
		t.Errorf("partial methodDetails: %v", err)
	}
}

func TestParseTokenProgramAllowsOnlyTheTokenPrograms(t *testing.T) {
	for program, ok := range map[string]bool{
		"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": true, "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": true,
		"11111111111111111111111111111111": false, "x": false,
	} {
		if _, err := ParseTokenProgram(program); (err == nil) != ok {
			t.Errorf("%s: %v, want ok=%v", program, err, ok)
		}
	}
}

func TestPeriodUnitsAndCounts(t *testing.T) {
	for text, ok := range map[string]bool{"day": true, "week": true, "month": false, "": false} {
		if _, err := PeriodUnitFromString(text); (err == nil) != ok {
			t.Errorf("unit %q: %v", text, err)
		}
	}
	if _, err := ParsePositiveInteger("", "n"); err == nil {
		t.Error("an empty count parsed")
	}
	if _, err := PeriodHoursFor(PeriodUnitDay, 0); err == nil {
		t.Error("a zero count mapped to hours")
	}
	if _, err := PeriodHoursFor(SubscriptionPeriodUnit("fortnight"), 1); err == nil {
		t.Error("an unknown unit mapped to hours")
	}
}

const testProof = `{"type":"proof","challengeId":"c","payer":"GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB","signature":"s"}`

func TestActivationAndAccessPayloadsRoundTrip(t *testing.T) {
	for _, raw := range []string{
		`{"type":"transaction","transaction":"AA==","authentication":` + testProof + `}`,
		`{"type":"signature","signature":"sig","authentication":` + testProof + `}`,
	} {
		payload, err := DecodeActivatePayload([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := wire.CanonicalJSON(json.RawMessage(encoded))
		want, _ := wire.CanonicalJSON(json.RawMessage(raw))
		if string(got) != string(want) {
			t.Fatalf("activation round trip\n got  %s\n want %s", got, want)
		}
	}
	access := `{"type":"proof","subscriptionDelegation":"d","authentication":` + testProof + `}`
	payload, err := ParseSubscriptionAccessPayload([]byte(access))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := wire.CanonicalJSON(json.RawMessage(encoded))
	want, _ := wire.CanonicalJSON(json.RawMessage(access))
	if string(got) != string(want) {
		t.Fatalf("access round trip\n got  %s\n want %s", got, want)
	}
}

func TestActivationAndAccessPayloadsRefuseMalformedProofs(t *testing.T) {
	activation := map[string]string{
		"not an object":           `"x"`,
		"type number":             `{"type":1,"authentication":` + testProof + `}`,
		"transaction number":      `{"type":"transaction","transaction":1,"authentication":` + testProof + `}`,
		"signature number":        `{"type":"signature","signature":1,"authentication":` + testProof + `}`,
		"proof not an object":     `{"type":"signature","authentication":"x"}`,
		"proof of another type":   `{"type":"signature","authentication":{"type":"jwt","challengeId":"c","payer":"p","signature":"s"}}`,
		"proof without payer":     `{"type":"signature","authentication":{"type":"proof","challengeId":"c","signature":"s"}}`,
		"proof without challenge": `{"type":"signature","authentication":{"type":"proof","payer":"p","signature":"s"}}`,
		"proof without signature": `{"type":"signature","authentication":{"type":"proof","challengeId":"c","payer":"p"}}`,
		"proof without type":      `{"type":"signature","authentication":{"challengeId":"c","payer":"p","signature":"s"}}`,
	}
	for name, raw := range activation {
		if _, err := DecodeActivatePayload([]byte(raw)); err == nil {
			t.Errorf("activation %s: parsed", name)
		}
	}
	access := map[string]string{
		"not an object":      `[]`,
		"no type":            `{"subscriptionDelegation":"d","authentication":` + testProof + `}`,
		"no delegation":      `{"type":"proof","authentication":` + testProof + `}`,
		"no authentication":  `{"type":"proof","subscriptionDelegation":"d"}`,
		"bad authentication": `{"type":"proof","subscriptionDelegation":"d","authentication":{"type":"proof"}}`,
	}
	for name, raw := range access {
		if _, err := ParseSubscriptionAccessPayload([]byte(raw)); err == nil {
			t.Errorf("access %s: parsed", name)
		}
	}
	bad := SubscriptionAuthentication{ChallengeID: "c", Payer: "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB", Signature: "short"}
	if _, err := bad.Verify("d"); err == nil {
		t.Error("a malformed signature verified without an error")
	}
}
