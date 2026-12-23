package intents

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

const (
	testProgram = "CHNLxYvVA28MJP9PrFuDXccuoGXAx7jBacfLEkahyGsX"
	testKey     = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB"
	testChannel = "cGfHiC6Kgg3FpFZvgwGcswsCRtp4aBP2fzuXRQPizuN"
)

func canonical(t *testing.T, value any) string {
	t.Helper()
	out, err := wire.CanonicalJSON(value)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	return string(out)
}

const testRequest = `{"amount":"100","currency":"USDC","recipient":"` + testKey + `",` +
	`"methodDetails":{"network":"devnet","channelProgram":"` + testProgram + `",` +
	`"recentBlockhash":"EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N","recentSlot":"250000000",` +
	`"decimals":6,"voucherSigner":"operator","operator":"` + testKey + `",` +
	`"idleTimeoutOptionsSeconds":[60,300],"transactionVersions":[0,1],` +
	`"distributionSplits":[{"recipient":"` + testKey + `","shareBps":250}]}}`

func TestSessionRequestRoundTripsCanonically(t *testing.T) {
	var request SessionRequest
	if err := json.Unmarshal([]byte(testRequest), &request); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := uint64(*request.MethodDetails.RecentSlot); got != 250_000_000 {
		t.Fatalf("recentSlot = %d", got)
	}
	var generic any
	if err := json.Unmarshal([]byte(testRequest), &generic); err != nil {
		t.Fatal(err)
	}
	if got, want := canonical(t, request), canonical(t, generic); got != want {
		t.Fatalf("round trip diverged:\n got %s\nwant %s", got, want)
	}
}

func TestSessionRequestRejectsWireDrift(t *testing.T) {
	cases := map[string][2]string{
		"numeric recentSlot":         {`"recentSlot":"250000000"`, `"recentSlot":250000000`},
		"unknown voucherSigner":      {`"voucherSigner":"operator"`, `"voucherSigner":"server"`},
		"missing network":            {`"network":"devnet",`, ``},
		"missing channelProgram":     {`"channelProgram":"` + testProgram + `",`, ``},
		"legacy transactionVersion":  {`"transactionVersions":[0,1]`, `"transactionVersions":["legacy"]`},
		"unknown transactionVersion": {`"transactionVersions":[0,1]`, `"transactionVersions":[2]`},
		"string transactionVersion":  {`"transactionVersions":[0,1]`, `"transactionVersions":["0"]`},
		"unordered idle timeouts":    {`[60,300]`, `[300,60]`},
		"string channelVersion":      {`"decimals":6`, `"decimals":6,"channelVersion":"2"`},
	}
	for name, edit := range cases {
		mutated := strings.Replace(testRequest, edit[0], edit[1], 1)
		if mutated == testRequest {
			t.Fatalf("%s: mutation did not apply", name)
		}
		var request SessionRequest
		if err := json.Unmarshal([]byte(mutated), &request); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const testOpen = `{"action":"open","channelId":"` + testChannel + `","payer":"` + testKey + `",` +
	`"payee":"` + testKey + `","mint":"` + testKey + `","authorizedSigner":"` + testKey + `",` +
	`"salt":"7","depositAmount":"1000","gracePeriodSeconds":900,"openSlot":"250000000",` +
	`"transaction":"AQ=="}`

func TestOpenActionRoundTripsAndIsStrict(t *testing.T) {
	var action SessionAction
	if err := json.Unmarshal([]byte(testOpen), &action); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if action.Open == nil || uint64(action.Open.Salt) != 7 || uint64(action.Open.OpenSlot) != 250_000_000 {
		t.Fatalf("open = %+v", action.Open)
	}
	var generic any
	if err := json.Unmarshal([]byte(testOpen), &generic); err != nil {
		t.Fatal(err)
	}
	if got, want := canonical(t, action), canonical(t, generic); got != want {
		t.Fatalf("round trip diverged:\n got %s\nwant %s", got, want)
	}
	cases := map[string][2]string{
		"bump":                {`"transaction"`, `"bump":255,"transaction"`},
		"initial voucher":     {`"transaction"`, `"voucher":{},"transaction"`},
		"draft slot echo":     {`"transaction"`, `"recentSlot":"1","transaction"`},
		"numeric salt":        {`"salt":"7"`, `"salt":7`},
		"numeric openSlot":    {`"openSlot":"250000000"`, `"openSlot":250000000`},
		"missing transaction": {`,"transaction":"AQ=="`, ``},
	}
	for name, edit := range cases {
		mutated := strings.Replace(testOpen, edit[0], edit[1], 1)
		if err := json.Unmarshal([]byte(mutated), &action); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSessionActionRejectsUnknownAndMissingTags(t *testing.T) {
	for _, raw := range []string{`{"action":"commit","deliveryId":"d"}`, `{"channelId":"x"}`, `{"action":""}`} {
		var action SessionAction
		if err := json.Unmarshal([]byte(raw), &action); err == nil {
			t.Errorf("%s: accepted", raw)
		}
	}
}

func signedVoucherJSON(inner string) string {
	return `{"action":"voucher","channelId":"` + testChannel + `","voucher":{` + inner + `}}`
}

func TestVoucherActionShape(t *testing.T) {
	valid := `"voucher":{"channelId":"` + testChannel + `","cumulativeAmount":"5"},` +
		`"signer":"` + testKey + `","signature":"sig","signatureType":"ed25519"`
	var action SessionAction
	if err := json.Unmarshal([]byte(signedVoucherJSON(valid)), &action); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if action.Voucher.Voucher.Data.ExpiresAt != nil || action.Voucher.Voucher.Data.ExpiresAtOrZero() != 0 {
		t.Fatalf("absent expiresAt must stay absent")
	}
	rejects := map[string]string{
		"legacy inner data":      strings.Replace(valid, `"voucher":{`, `"data":{`, 1),
		"wrong signature type":   strings.Replace(valid, `"ed25519"`, `"secp256k1"`, 1),
		"missing signature type": strings.Replace(valid, `,"signatureType":"ed25519"`, ``, 1),
		"numeric cumulative":     strings.Replace(valid, `"cumulativeAmount":"5"`, `"cumulativeAmount":5`, 1),
	}
	for name, inner := range rejects {
		if err := json.Unmarshal([]byte(signedVoucherJSON(inner)), &action); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	missingChannel := `{"action":"voucher","voucher":{` + valid + `}}`
	if err := json.Unmarshal([]byte(missingChannel), &action); err == nil {
		t.Errorf("missing routing channelId: accepted")
	}
}

func TestSessionAuthenticationSignsAndVerifies(t *testing.T) {
	key, err := solana.NewRandomPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := SignSessionAuthentication("challenge-1", testChannel, keySigner{key})
	if err != nil {
		t.Fatal(err)
	}
	if !proof.Verify(testChannel) {
		t.Fatal("proof does not verify for its channel")
	}
	if proof.Verify(testKey) {
		t.Fatal("proof verifies for another channel")
	}
	message, err := proof.MessageBytes(testChannel)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"channelId":"` + testChannel + `","domain":"mpp-session-auth-v1","payer":"` +
		key.PublicKey().String() + `","sessionChallengeId":"challenge-1"}`
	if string(message) != want {
		t.Fatalf("message = %s", message)
	}
	var decoded SessionAuthentication
	if err := json.Unmarshal([]byte(`{"type":"bearer","challengeId":"c","payer":"p","signature":"s"}`), &decoded); err == nil {
		t.Fatal("non-proof authentication accepted")
	}
}

type keySigner struct{ key solana.PrivateKey }

func (s keySigner) PublicKey() solana.PublicKey { return s.key.PublicKey() }
func (s keySigner) Sign(payload []byte) (solana.Signature, error) {
	return s.key.Sign(payload)
}

func TestSignVoucherSignsTheFiftyBytePreimage(t *testing.T) {
	key, err := solana.NewRandomPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignVoucher(VoucherData{ChannelID: testChannel, CumulativeAmount: "42"}, keySigner{key})
	if err != nil {
		t.Fatal(err)
	}
	message, err := signed.Data.MessageBytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(message) != 50 {
		t.Fatalf("preimage is %d bytes", len(message))
	}
	signature := solana.MustSignatureFromBase58(signed.Signature)
	if !signature.Verify(key.PublicKey(), message) {
		t.Fatal("voucher signature does not verify")
	}
	if signed.Signer != key.PublicKey().String() || signed.SignatureType != VoucherSignatureEd25519 {
		t.Fatalf("signed = %+v", signed)
	}
}

func TestResolveIdleTimeoutSeconds(t *testing.T) {
	offered := []uint32{60, 300}
	selected := uint32(300)
	if got, err := ResolveIdleTimeoutSeconds(120, offered, &selected); err != nil || got != 300 {
		t.Fatalf("offered selection = %d, %v", got, err)
	}
	if got, err := ResolveIdleTimeoutSeconds(120, offered, nil); err != nil || got != 60 {
		t.Fatalf("default outside offer = %d, %v", got, err)
	}
	other := uint32(120)
	if _, err := ResolveIdleTimeoutSeconds(120, offered, &other); err == nil {
		t.Fatal("selection outside the offer accepted")
	}
	if _, err := ResolveIdleTimeoutSeconds(120, nil, &other); err == nil {
		t.Fatal("selection without an offer accepted")
	}
	if got, err := ResolveIdleTimeoutSeconds(120, nil, nil); err != nil || got != 120 {
		t.Fatalf("no offer = %d, %v", got, err)
	}
}

func TestChannelHooksWireIsStrict(t *testing.T) {
	hook := `{"programId":"` + testKey + `","entrypoint":[1,2,3,4,5,6,7,8],` +
		`"accounts":[{"address":"` + testChannel + `","writable":true}],"staticData":[]}`
	request := strings.Replace(testRequest, `"decimals":6`,
		`"decimals":6,"channelVersion":2,"channelHooks":{"preFund":`+hook+`}`, 1)
	var decoded SessionRequest
	if err := json.Unmarshal([]byte(request), &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded.MethodDetails.ChannelHooks == nil || decoded.MethodDetails.ChannelHooks.PreFund == nil {
		t.Fatal("hooks dropped")
	}
	var generic any
	if err := json.Unmarshal([]byte(request), &generic); err != nil {
		t.Fatal(err)
	}
	if got, want := canonical(t, decoded), canonical(t, generic); got != want {
		t.Fatalf("round trip diverged:\n got %s\nwant %s", got, want)
	}
	rejects := map[string][2]string{
		"short entrypoint": {`[1,2,3,4,5,6,7,8]`, `[1,2,3,4,5,6,7]`},
		"signer flag":      {`"writable":true`, `"writable":true,"signer":true`},
		"unknown slot":     {`{"preFund":`, `{"preSettle":`},
	}
	for name, edit := range rejects {
		mutated := strings.Replace(request, edit[0], edit[1], 1)
		if err := json.Unmarshal([]byte(mutated), &decoded); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
