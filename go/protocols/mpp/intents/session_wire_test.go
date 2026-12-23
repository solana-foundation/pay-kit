package intents

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/gagliardetto/solana-go"
)

type sessionKey struct{ key solana.PrivateKey }

func (k sessionKey) PublicKey() solana.PublicKey                   { return k.key.PublicKey() }
func (k sessionKey) Sign(payload []byte) (solana.Signature, error) { return k.key.Sign(payload) }

type failingSigner struct{ sessionKey }

func (failingSigner) Sign([]byte) (solana.Signature, error) {
	return solana.Signature{}, errors.New("hsm offline")
}

func newSessionKey(t *testing.T) sessionKey {
	t.Helper()
	key, err := solana.NewRandomPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return sessionKey{key}
}

// fullActions are one action per variant with every field set.
func fullActions(t *testing.T) map[string]SessionAction {
	t.Helper()
	payer := newSessionKey(t)
	authentication, err := SignSessionAuthentication("challenge", testChannel, payer)
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := int64(1_900_000_000)
	voucher, err := SignVoucher(VoucherData{ChannelID: testChannel, CumulativeAmount: "100", ExpiresAt: &expiresAt}, payer)
	if err != nil {
		t.Fatal(err)
	}
	idle := uint32(60)
	return map[string]SessionAction{
		"open": NewOpenAction(OpenPayload{
			ChannelID: testChannel, Payer: testKey, Payee: testKey, Mint: testKey, AuthorizedSigner: testKey,
			Salt: 7, DepositAmount: "1000", GracePeriodSeconds: 900, IdleTimeoutSeconds: &idle, OpenSlot: 250_000_000,
			DistributionSplits:  []SessionSplit{{Recipient: testKey, ShareBps: 250}},
			AuthorizationPolicy: json.RawMessage(`{"kind":"x"}`), Authentication: &authentication,
			Transaction: "dHg=", Capabilities: json.RawMessage(`{"hooks":[]}`),
		}),
		"voucher": NewVoucherAction(VoucherPayload{ChannelID: testChannel, Voucher: voucher}),
		"use":     NewUseAction(UsePayload{ChannelID: testChannel, Authentication: authentication}),
		"topUp":   NewTopUpAction(TopUpPayload{ChannelID: testChannel, AdditionalAmount: "5", Transaction: "dHg="}),
		"close":   NewCloseAction(ClosePayload{ChannelID: testChannel, Authentication: &authentication, Voucher: &voucher}),
	}
}

func TestSessionActionsRoundTripEveryVariant(t *testing.T) {
	for name, action := range fullActions(t) {
		raw, err := json.Marshal(action)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		if !strings.Contains(string(raw), `"action":"`+name+`"`) {
			t.Fatalf("%s: tag missing from %s", name, raw)
		}
		var decoded SessionAction
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("%s: unmarshal: %v", name, err)
		}
		again, err := json.Marshal(decoded)
		if err != nil {
			t.Fatal(err)
		}
		if canonical(t, json.RawMessage(raw)) != canonical(t, json.RawMessage(again)) {
			t.Fatalf("%s: round trip changed\n %s\n %s", name, raw, again)
		}
	}
}

// removeField deletes a dotted key path from a JSON object.
func removeField(t *testing.T, raw []byte, path string) []byte {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	keys := strings.Split(path, ".")
	current := root
	for _, key := range keys[:len(keys)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			t.Fatalf("no object at %s", key)
		}
		current = next
	}
	if _, ok := current[keys[len(keys)-1]]; !ok {
		t.Fatalf("no field %s", path)
	}
	delete(current, keys[len(keys)-1])
	out, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSessionActionsRequireTheirFields(t *testing.T) {
	required := map[string][]string{
		"open": {"channelId", "payer", "payee", "mint", "authorizedSigner", "salt", "depositAmount",
			"gracePeriodSeconds", "openSlot", "transaction", "authentication.type", "authentication.challengeId",
			"authentication.payer", "authentication.signature"},
		"voucher": {"channelId", "voucher", "voucher.voucher", "voucher.signer", "voucher.signature",
			"voucher.signatureType", "voucher.voucher.channelId", "voucher.voucher.cumulativeAmount"},
		"use":   {"channelId", "authentication"},
		"topUp": {"channelId", "additionalAmount", "transaction"},
		"close": {"channelId"},
	}
	optional := map[string][]string{
		"open":    {"idleTimeoutSeconds", "distributionSplits", "authorizationPolicy", "authentication", "capabilities"},
		"voucher": {"voucher.voucher.expiresAt"},
		"close":   {"authentication", "voucher"},
	}
	for name, action := range fullActions(t) {
		raw, err := json.Marshal(action)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range required[name] {
			var decoded SessionAction
			if err := json.Unmarshal(removeField(t, raw, field), &decoded); err == nil {
				t.Errorf("%s without %s was accepted", name, field)
			}
		}
		for _, field := range optional[name] {
			var decoded SessionAction
			if err := json.Unmarshal(removeField(t, raw, field), &decoded); err != nil {
				t.Errorf("%s without optional %s: %v", name, field, err)
			}
		}
	}
}

func TestSessionActionRefusesMalformedEnvelopes(t *testing.T) {
	for name, raw := range map[string]string{
		"array":            `[]`,
		"numeric tag":      `{"action":1}`,
		"empty tag":        `{"action":""}`,
		"trailing data":    `{"action":"close","channelId":"c"} {}`,
		"open extra field": `{"action":"open","bump":1}`,
		"wrong sig type":   `{"action":"voucher","channelId":"c","voucher":{"voucher":{"channelId":"c","cumulativeAmount":"1"},"signer":"s","signature":"g","signatureType":"secp256k1"}}`,
		"proof type":       `{"action":"use","channelId":"c","authentication":{"type":"jwt","challengeId":"x","payer":"p","signature":"s"}}`,
		"numeric salt":     `{"action":"open","channelId":"c","payer":"p","payee":"p","mint":"m","authorizedSigner":"a","salt":7,"depositAmount":"1","gracePeriodSeconds":1,"openSlot":"1","transaction":"t"}`,
	} {
		var decoded SessionAction
		if err := json.Unmarshal([]byte(raw), &decoded); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := json.Marshal(SessionAction{}); err == nil {
		t.Error("an action with no variant was marshalled")
	}
	both := fullActions(t)["close"]
	both.TopUp = &TopUpPayload{ChannelID: testChannel}
	if _, err := json.Marshal(both); err == nil {
		t.Error("an action with two variants was marshalled")
	}
}

func TestDecimalU64Bounds(t *testing.T) {
	cases := []struct {
		raw string
		ok  bool
	}{
		{"0", true}, {"18446744073709551615", true}, {"18446744073709551616", false},
		{"", false}, {"-1", false}, {"+1", false}, {"1e3", false}, {" 1", false}, {"0x10", false},
	}
	for _, tc := range cases {
		value, err := ParseBaseUnits(tc.raw, "amount")
		if (err == nil) != tc.ok {
			t.Errorf("ParseBaseUnits(%q) = %d, %v; want ok=%v", tc.raw, value, err, tc.ok)
		}
		var decimal DecimalU64
		if err := json.Unmarshal([]byte(strconv.Quote(tc.raw)), &decimal); (err == nil) != tc.ok {
			t.Errorf("DecimalU64(%q): %v; want ok=%v", tc.raw, err, tc.ok)
		}
	}
	var decimal DecimalU64
	if err := json.Unmarshal([]byte(`5`), &decimal); err == nil {
		t.Error("a JSON number was accepted as a decimal string")
	}
	if value, _ := ParseBaseUnits("18446744073709551615", "a"); value != math.MaxUint64 {
		t.Errorf("max u64 parsed as %d", value)
	}
}

func TestSessionVoucherSignerIsAClosedSet(t *testing.T) {
	for raw, ok := range map[string]bool{`"client"`: true, `"operator"`: true, `"server"`: false, `1`: false} {
		var signer SessionVoucherSigner
		if err := json.Unmarshal([]byte(raw), &signer); (err == nil) != ok {
			t.Errorf("voucherSigner %s: %v, want ok=%v", raw, err, ok)
		}
	}
}

func TestSessionAuthenticationVerifyRefusesMalformedProofs(t *testing.T) {
	payer := newSessionKey(t)
	proof, err := SignSessionAuthentication("challenge", testChannel, payer)
	if err != nil {
		t.Fatal(err)
	}
	if !proof.Verify(testChannel) {
		t.Fatal("positive control")
	}
	for name, mutate := range map[string]func(*SessionAuthentication){
		"bad payer":       func(a *SessionAuthentication) { a.Payer = "x" },
		"bad signature":   func(a *SessionAuthentication) { a.Signature = "x" },
		"other payer":     func(a *SessionAuthentication) { a.Payer = testKey },
		"other challenge": func(a *SessionAuthentication) { a.ChallengeID = "other" },
	} {
		changed := proof
		mutate(&changed)
		if changed.Verify(testChannel) {
			t.Errorf("%s: verified", name)
		}
	}
	if proof.Verify(testKey) {
		t.Error("a proof for one channel verified for another")
	}
	if _, err := SignSessionAuthentication("c", testChannel, failingSigner{payer}); err == nil {
		t.Error("a signer failure was swallowed")
	}
	if _, err := SignVoucher(VoucherData{ChannelID: testChannel, CumulativeAmount: "1"}, failingSigner{payer}); err == nil {
		t.Error("a voucher signer failure was swallowed")
	}
	for name, data := range map[string]VoucherData{
		"bad channel":    {ChannelID: "x", CumulativeAmount: "1"},
		"bad cumulative": {ChannelID: testChannel, CumulativeAmount: "one"},
	} {
		if _, err := SignVoucher(data, payer); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestIdleTimeoutOptionsAreBoundedAndIncreasing(t *testing.T) {
	for name, options := range map[string][]uint32{
		"empty":      {},
		"zero":       {0, 60},
		"too long":   {MaxIdleTimeoutSeconds + 1},
		"not sorted": {300, 60},
		"duplicated": {60, 60},
	} {
		if err := ValidateIdleTimeoutOptions(options); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := ValidateIdleTimeoutOptions([]uint32{1, MaxIdleTimeoutSeconds}); err != nil {
		t.Errorf("bounds inclusive: %v", err)
	}
	for name, tc := range map[string]struct {
		defaultSeconds uint32
		options        []uint32
		selected       *uint32
		want           uint32
		ok             bool
	}{
		"zero default":          {0, nil, nil, 0, false},
		"oversized default":     {MaxIdleTimeoutSeconds + 1, nil, nil, 0, false},
		"invalid options":       {60, []uint32{}, nil, 0, false},
		"default among options": {300, []uint32{60, 300}, nil, 300, true},
		"default not offered":   {120, []uint32{60, 300}, nil, 60, true},
		"no options":            {120, nil, nil, 120, true},
	} {
		got, err := ResolveIdleTimeoutSeconds(tc.defaultSeconds, tc.options, tc.selected)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%s: %d %v, want %d ok=%v", name, got, err, tc.want, tc.ok)
		}
	}
}

func TestMeteringDirectiveSettlesAtMostTheReservation(t *testing.T) {
	directive := MeteringDirective{DeliveryID: "d", SessionID: "s", Amount: "100"}
	settled, err := directive.Settle(MeteringUsage{DeliveryID: "d", Amount: "40"})
	if err != nil || settled.Amount != "40" || directive.Amount != "100" {
		t.Fatalf("settle: %+v %v", settled, err)
	}
	if settled, err := directive.Settle(MeteringUsage{DeliveryID: "d", Amount: "100"}); err != nil || settled.Amount != "100" {
		t.Fatalf("settle the full reservation: %+v %v", settled, err)
	}
	for name, usage := range map[string]MeteringUsage{
		"over":           {DeliveryID: "d", Amount: "101"},
		"other delivery": {DeliveryID: "e", Amount: "1"},
		"bad usage":      {DeliveryID: "d", Amount: "x"},
	} {
		if _, err := directive.Settle(usage); err == nil {
			t.Errorf("%s: settled", name)
		}
	}
	broken := directive
	broken.Amount = "x"
	if _, err := broken.Settle(MeteringUsage{DeliveryID: "d", Amount: "1"}); err == nil {
		t.Error("a malformed reservation settled")
	}
}

func TestSessionRequestRequiresItsFields(t *testing.T) {
	var full map[string]any
	if err := json.Unmarshal([]byte(testRequest), &full); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"amount", "currency", "recipient", "methodDetails"} {
		request := map[string]any{}
		for key, value := range full {
			request[key] = value
		}
		delete(request, field)
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var decoded SessionRequest
		if err := json.Unmarshal(raw, &decoded); err == nil {
			t.Errorf("a request without %s decoded", field)
		}
	}
	for name, edit := range map[string]func(map[string]any){
		"split without share": func(d map[string]any) { d["distributionSplits"] = []any{map[string]any{"recipient": testKey}} },
		"split share string": func(d map[string]any) {
			d["distributionSplits"] = []any{map[string]any{"recipient": testKey, "shareBps": "1"}}
		},
		"string channelVersion": func(d map[string]any) { d["channelVersion"] = "2" },
		"huge channelVersion":   func(d map[string]any) { d["channelVersion"] = 300 },
	} {
		request := map[string]any{}
		for key, value := range full {
			request[key] = value
		}
		details := map[string]any{}
		for key, value := range full["methodDetails"].(map[string]any) {
			details[key] = value
		}
		edit(details)
		request["methodDetails"] = details
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var decoded SessionRequest
		if err := json.Unmarshal(raw, &decoded); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

func TestOpenPayloadNullOptionalsAreAbsent(t *testing.T) {
	action := fullActions(t)["open"]
	raw, err := json.Marshal(action)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["authorizationPolicy"], fields["capabilities"] = nil, nil
	raw, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SessionAction
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Open.AuthorizationPolicy != nil || decoded.Open.Capabilities != nil {
		t.Fatalf("null optionals kept: %s %s", decoded.Open.AuthorizationPolicy, decoded.Open.Capabilities)
	}
	if decoded.Open.SessionID() != testChannel {
		t.Fatalf("session id %s", decoded.Open.SessionID())
	}
	if deposit, err := decoded.Open.DepositBaseUnits(); err != nil || deposit != 1000 {
		t.Fatalf("deposit %d %v", deposit, err)
	}
	for _, raw := range []string{
		`{"action":"topUp","channelId":1,"additionalAmount":"1","transaction":"t"}`,
		`{"action":"close","channelId":["c"]}`,
		`{"action":"use","channelId":"c","authentication":{"type":"proof","challengeId":1,"payer":"p","signature":"s"}}`,
	} {
		var action SessionAction
		if err := json.Unmarshal([]byte(raw), &action); err == nil {
			t.Errorf("a mistyped field was accepted: %s", raw)
		}
	}
}
