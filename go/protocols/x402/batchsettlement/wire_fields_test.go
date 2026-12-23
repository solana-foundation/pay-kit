package batchsettlement

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Every field of every wire shape, populated. Values are illustrative; the
// wire layer only checks JSON types and integer ranges.
const (
	fullConfig = `{"payer":"P","payerAuthorizer":"PA","receiver":"R","receiverAuthorizer":"RA","token":"T",` +
		`"withdrawDelay":3600,"salt":"42","openSlot":341000000,"voucherSigner":"VS"}`
	fullVoucher       = `{"channelId":"C","maxClaimableAmount":"4000","expiresAt":-5,"signature":"S"}`
	fullAuthorization = `{"type":"refund","channelId":"C","payer":"P","requestId":"Q","authorizedAmount":"10","expiresAt":99,"signature":"S"}`
	fullClose         = `{"validBefore":1700000000,"signature":"S"}`
	fullChannelState  = `{"channelId":"C","balance":"10","totalClaimed":"4","withdrawRequestedAt":0,"chargedCumulativeAmount":"3"}`
	fullExtra         = `{"paymentFlow":"push","feePayer":"F","transactionVersions":[0,1],"receiverAuthorizer":"RA",` +
		`"withdrawDelay":3600,"tokenProgram":"TP","memo":"m","recentBlockhash":"BH","recentSlot":7,"minDeposit":"100",` +
		`"voucherSigner":"client","operator":"O","maxIdleSecs":60,"maxClaimChannels":4,"maxSettleChannels":8,` +
		`"channelState":` + fullChannelState + `,"voucherState":{"signedMaxClaimable":"9","expiresAt":0,"signature":"S"}}`
	fullRequirements = `{"scheme":"batch-settlement","network":"N","amount":"1000","asset":"A","payTo":"PT",` +
		`"maxTimeoutSeconds":300,"extra":` + fullExtra + `}`
)

// fullSamples are, per shape, documents that set every field the shape
// knows, one per variant.
var fullSamples = []struct {
	name  string
	shape WireShape
	raw   string
}{
	{"requirements", ShapeRequirements, fullRequirements},
	{"payment required", ShapePaymentRequired, `{"x402Version":2,"resource":{"url":"U","description":"D","mimeType":"M"},` +
		`"accepts":[` + fullRequirements + `],"error":"E"}`},
	{"deposit payload", ShapePayload, `{"type":"deposit","channelConfig":` + fullConfig + `,"voucher":` + fullVoucher +
		`,"deposit":{"amount":"5","transaction":"TX"},"authorization":` + fullAuthorization + `}`},
	{"voucher payload", ShapePayload, `{"type":"voucher","channelConfig":` + fullConfig + `,"voucher":` + fullVoucher + `}`},
	{"authorization payload", ShapePayload, `{"type":"authorization","channelConfig":` + fullConfig + `,"authorization":` + fullAuthorization + `}`},
	{"client refund", ShapePayload, `{"type":"refund","channelConfig":` + fullConfig + `,"voucher":` + fullVoucher +
		`,"transaction":"TX","closeAuthorization":` + fullClose + `,"amount":"3"}`},
	{"server refund", ShapePayload, `{"type":"refund","channelConfig":` + fullConfig + `,"authorization":` + fullAuthorization + `}`},
	{"payment payload", ShapePaymentPayload, `{"x402Version":2,"accepted":` + fullRequirements +
		`,"payload":{"type":"voucher","channelConfig":` + fullConfig + `,"voucher":` + fullVoucher + `}}`},
	{"claim", ShapeRedemption, `{"type":"claim","claims":[{"channelId":"C","channelConfig":` + fullConfig + `,"voucher":` + fullVoucher + `}]}`},
	{"settle", ShapeRedemption, `{"type":"settle","channels":[{"channelId":"C","channelConfig":` + fullConfig + `}]}`},
	{"seal", ShapeRedemption, `{"type":"seal","channelId":"C","channelConfig":` + fullConfig + `,"voucher":` + fullVoucher +
		`,"closeAuthorization":` + fullClose + `}`},
	{"settlement response", ShapeSettlementResponse, `{"success":false,"errorReason":"E","payer":"P","transaction":"TX",` +
		`"network":"N","amount":"7","extra":{"commitmentId":"CI","chargedAmount":"7","channelState":` + fullChannelState +
		`,"voucher":` + fullVoucher + `}}`},
}

// defaultedOnAbsence are the only fields the canonical form fills in when the
// input leaves them out; every other absent field stays absent.
var defaultedOnAbsence = map[string]bool{
	"requirements.scheme":               true,
	"payment required.accepts":          true,
	"payment payload.accepted.scheme":   true,
	"payment required.accepts.0.scheme": true,
	"settlement response.amount":        true,
}

func decodeJSON(t *testing.T, raw []byte) any {
	t.Helper()
	value, err := decodeValue(raw)
	if err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return value
}

func TestWireFullSamplesRoundTripLosslessly(t *testing.T) {
	for _, sample := range fullSamples {
		out, err := WireRoundTrip(sample.shape, []byte(sample.raw))
		if err != nil {
			t.Fatalf("%s: %v", sample.name, err)
		}
		if !reflect.DeepEqual(decodeJSON(t, out), decodeJSON(t, []byte(sample.raw))) {
			t.Errorf("%s: round trip changed the document:\n in  %s\n out %s", sample.name, sample.raw, out)
		}
	}
}

// fieldPath addresses one value inside a decoded document: object keys and,
// for arrays, the index 0.
type fieldPath []string

func (p fieldPath) String() string { return strings.Join(p, ".") }

// collectPaths lists every path under value, depth first.
func collectPaths(value any, prefix fieldPath, out *[]fieldPath) {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			path := append(append(fieldPath{}, prefix...), key)
			*out = append(*out, path)
			collectPaths(typed[key], path, out)
		}
	case []any:
		if len(typed) > 0 {
			path := append(append(fieldPath{}, prefix...), "0")
			*out = append(*out, path)
			collectPaths(typed[0], path, out)
		}
	}
}

// rewrite returns a deep copy of root with the value at path replaced by
// replace(old); replace returning (nil, false) deletes an object key.
func rewrite(root any, path fieldPath, replace func(any) (any, bool)) any {
	if len(path) == 0 {
		next, _ := replace(root)
		return next
	}
	switch typed := root.(type) {
	case map[string]any:
		copied := make(map[string]any, len(typed))
		for key, value := range typed {
			copied[key] = value
		}
		if len(path) == 1 {
			if next, keep := replace(typed[path[0]]); keep {
				copied[path[0]] = next
			} else {
				delete(copied, path[0])
			}
			return copied
		}
		copied[path[0]] = rewrite(typed[path[0]], path[1:], replace)
		return copied
	case []any:
		copied := append([]any{}, typed...)
		copied[0] = rewrite(typed[0], path[1:], replace)
		return copied
	}
	panic("rewrite: path does not exist")
}

// wrongType is a non-null JSON value of a different type than value.
func wrongType(value any) any {
	switch value.(type) {
	case string:
		return json.Number("7")
	default:
		return "wrong"
	}
}

func lookup(root any, path fieldPath) (any, bool) {
	current := root
	for _, step := range path {
		switch typed := current.(type) {
		case map[string]any:
			next, ok := typed[step]
			if !ok {
				return nil, false
			}
			current = next
		case []any:
			if len(typed) == 0 {
				return nil, false
			}
			current = typed[0]
		default:
			return nil, false
		}
	}
	return current, true
}

func TestWireRefusesEveryFieldOfTheWrongType(t *testing.T) {
	for _, sample := range fullSamples {
		root := decodeJSON(t, []byte(sample.raw))
		var paths []fieldPath
		collectPaths(root, nil, &paths)
		for _, path := range paths {
			if path[len(path)-1] == "0" {
				continue // An array element: its container's type is what is checked.
			}
			mutated := rewrite(root, path, func(old any) (any, bool) { return wrongType(old), true })
			raw, err := json.Marshal(mutated)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := WireRoundTrip(sample.shape, raw); err == nil {
				t.Errorf("%s: %s of the wrong type was accepted", sample.name, path)
			}
		}
	}
}

func TestWireNeverInventsAnAbsentField(t *testing.T) {
	for _, sample := range fullSamples {
		root := decodeJSON(t, []byte(sample.raw))
		var paths []fieldPath
		collectPaths(root, nil, &paths)
		for _, path := range paths {
			if path[len(path)-1] == "0" {
				continue
			}
			for _, how := range []string{"absent", "null"} {
				mutated := rewrite(root, path, func(any) (any, bool) { return nil, how == "null" })
				raw, err := json.Marshal(mutated)
				if err != nil {
					t.Fatal(err)
				}
				out, err := WireRoundTrip(sample.shape, raw)
				if err != nil {
					continue // A required field: refusing is correct.
				}
				if defaultedOnAbsence[sample.name+"."+path.String()] {
					continue
				}
				if _, present := lookup(decodeJSON(t, out), path); present {
					t.Errorf("%s: %s %s came back in %s", sample.name, path, how, out)
				}
			}
		}
	}
}

func TestWireRequiresTheFieldsTheProtocolNeeds(t *testing.T) {
	required := map[string][]string{
		"requirements":        {"network", "amount", "asset", "payTo", "maxTimeoutSeconds", "extra", "extra.feePayer", "extra.withdrawDelay", "extra.tokenProgram"},
		"voucher payload":     {"type", "channelConfig", "voucher", "voucher.channelId", "voucher.maxClaimableAmount", "voucher.expiresAt", "voucher.signature", "channelConfig.payer", "channelConfig.salt", "channelConfig.openSlot", "channelConfig.withdrawDelay"},
		"deposit payload":     {"deposit", "deposit.amount", "deposit.transaction"},
		"settlement response": {"success", "transaction", "network"},
		"seal":                {"channelId", "channelConfig", "voucher", "closeAuthorization.validBefore", "closeAuthorization.signature"},
		"payment required":    {"x402Version", "resource.url"},
		"payment payload":     {"x402Version", "accepted", "payload"},
	}
	for _, sample := range fullSamples {
		root := decodeJSON(t, []byte(sample.raw))
		for _, field := range required[sample.name] {
			mutated := rewrite(root, strings.Split(field, "."), func(any) (any, bool) { return nil, false })
			raw, err := json.Marshal(mutated)
			if err != nil {
				t.Fatal(err)
			}
			_, err = WireRoundTrip(sample.shape, raw)
			if err == nil || !errors.Is(err, ErrWire) {
				t.Errorf("%s: without %s: %v, want a wire error", sample.name, field, err)
			}
		}
	}
}

func TestWireIntegerBounds(t *testing.T) {
	cases := []struct {
		name  string
		field string
		value string
		ok    bool
	}{
		{"u32 max", "maxClaimChannels", "4294967295", true},
		{"u32 overflow", "maxClaimChannels", "4294967296", false},
		{"u32 negative", "maxSettleChannels", "-1", false},
		{"u64 max", "recentSlot", "18446744073709551615", true},
		{"u64 overflow", "recentSlot", "18446744073709551616", false},
		{"u64 negative", "maxIdleSecs", "-1", false},
		{"u64 fraction", "recentSlot", "1.0", false},
		{"u64 exponent", "recentSlot", "1e3", false},
		{"withdraw delay negative", "withdrawDelay", "-1", false},
		{"withdraw delay too large", "withdrawDelay", "4294967296", false},
		{"unknown transaction version", "transactionVersions", "[2]", false},
		{"string transaction version", "transactionVersions", `["0"]`, false},
		{"empty transaction versions", "transactionVersions", "[]", true},
	}
	for _, tc := range cases {
		var doc map[string]any
		if err := json.Unmarshal([]byte(fullRequirements), &doc); err != nil {
			t.Fatal(err)
		}
		extra := doc["extra"].(map[string]any)
		extra[tc.field] = json.RawMessage(tc.value)
		encoded, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		_, err = WireRoundTrip(ShapeRequirements, encoded)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %s=%s: err=%v, want ok=%v", tc.name, tc.field, tc.value, err, tc.ok)
		}
	}
}

func TestWireRefusesNonDocuments(t *testing.T) {
	for name, raw := range map[string]string{
		"not JSON":        `{`,
		"trailing data":   `{} {}`,
		"array root":      `[]`,
		"string root":     `"x"`,
		"redemption kind": `{"type":"burn"}`,
		"claims object":   `{"type":"claim","claims":{}}`,
		"accepts object":  `{"x402Version":2,"accepts":{}}`,
		"scheme number":   strings.Replace(fullRequirements, `"scheme":"batch-settlement"`, `"scheme":1`, 1),
	} {
		var err error
		switch {
		case strings.Contains(name, "redemption") || strings.Contains(name, "claims"):
			_, err = WireRoundTrip(ShapeRedemption, []byte(raw))
		case strings.Contains(name, "accepts"):
			_, err = WireRoundTrip(ShapePaymentRequired, []byte(raw))
		default:
			_, err = WireRoundTrip(ShapeRequirements, []byte(raw))
		}
		if !errors.Is(err, ErrWire) {
			t.Errorf("%s: %v, want a wire error", name, err)
		}
	}
	if _, err := WireRoundTrip(WireShape("bogus"), []byte(`{}`)); err == nil {
		t.Error("an unknown shape was accepted")
	}
	if _, err := ParseWireShape("bogus"); err == nil {
		t.Error("ParseWireShape accepted an unknown shape")
	}
}

func TestWireTypesMarshalThroughEncodingJSON(t *testing.T) {
	var requirements Requirements
	if err := json.Unmarshal([]byte(fullRequirements), &requirements); err != nil {
		t.Fatal(err)
	}
	if requirements.Extra.MaxClaimChannels == nil || *requirements.Extra.MaxClaimChannels != 4 || len(requirements.Extra.AcceptedVersions()) != 2 {
		t.Fatalf("requirements = %+v", requirements.Extra)
	}
	encoded, err := json.Marshal(requirements)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decodeJSON(t, encoded), decodeJSON(t, []byte(fullRequirements))) {
		t.Fatalf("Requirements JSON round trip: %s", encoded)
	}
	var config ChannelConfig
	if err := json.Unmarshal([]byte(fullConfig), &config); err != nil {
		t.Fatal(err)
	}
	if salt, err := config.SaltValue(); err != nil || salt != 42 {
		t.Fatalf("salt = %d, %v", salt, err)
	}
	for name, target := range map[string]json.Unmarshaler{
		"requirements": &Requirements{}, "config": &ChannelConfig{}, "payment payload": &PaymentPayload{}, "payment required": &RequiredEnvelope{},
	} {
		if err := target.UnmarshalJSON([]byte(`{"x402Version":"2"}`)); err == nil {
			t.Errorf("%s: a malformed document was accepted", name)
		}
		if err := target.UnmarshalJSON([]byte(`{`)); err == nil {
			t.Errorf("%s: invalid JSON was accepted", name)
		}
	}
}
