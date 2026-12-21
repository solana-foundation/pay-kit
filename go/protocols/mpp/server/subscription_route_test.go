package server

import (
	"strings"
	"testing"
	"time"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

func TestNewSubscriptionServerRefusesIncompleteRoutes(t *testing.T) {
	s := newSubscriptionScenario(t)
	badExpiry := "next tuesday"
	for name, mutate := range map[string]func(*SubscriptionConfig){
		"no plan":            func(c *SubscriptionConfig) { c.PlanAddress = "" },
		"no secret":          func(c *SubscriptionConfig) { c.ChallengeBindingSecret = "" },
		"no RPC":             func(c *SubscriptionConfig) { c.RPC = nil },
		"zero amount":        func(c *SubscriptionConfig) { c.AmountBaseUnits = "0" },
		"bad expiry":         func(c *SubscriptionConfig) { c.SubscriptionExpires = &badExpiry },
		"bad plan":           func(c *SubscriptionConfig) { c.PlanAddress = "x" },
		"month period":       func(c *SubscriptionConfig) { c.PeriodUnit = "month" },
		"period over a year": func(c *SubscriptionConfig) { c.PeriodCount = 400 },
		"bad fee payer key":  func(c *SubscriptionConfig) { c.FeePayerKey = "x" },
		"fee payer key not the signer's": func(c *SubscriptionConfig) {
			c.FeePayerKey = solana.NewWallet().PublicKey().String()
			c.FeePayerSigner = subscriptionKeySigner{key: solana.NewWallet().PrivateKey}
		},
	} {
		config := s.config()
		mutate(&config)
		if _, err := NewSubscriptionServer(config); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	srv := s.server(t, s.config())
	if srv.Realm() != "api.example.com" || srv.ProgramID() == "" {
		t.Fatalf("realm %q program %q", srv.Realm(), srv.ProgramID())
	}
	if _, err := srv.SubscriptionChallenge("1", nil, ""); err == nil {
		t.Fatal("a challenge for another amount was issued")
	}
	description := "Pro"
	described := s.config()
	described.Description = &description
	challenge, err := s.server(t, described).SubscriptionChallenge("10000000", nil, "")
	if err != nil || challenge.Description != "Pro" || challenge.Expires == "" {
		t.Fatalf("challenge %+v %v", challenge, err)
	}
}

// A challenge issued under the same secret and realm for another route is
// refused by the route-term pinning, not activated on this one.
func TestVerifyActivationPinsTheRouteTerms(t *testing.T) {
	s := newSubscriptionScenario(t)
	srv := s.server(t, s.config())
	credential := s.activate(t, srv)
	reissue := func(edit func(*intents.SubscriptionRequest, map[string]any)) wire.PaymentCredential {
		raw, err := wire.Base64URLDecode(credential.Challenge.Request.Raw())
		if err != nil {
			t.Fatal(err)
		}
		request, err := intents.ParseSubscriptionRequest(raw)
		if err != nil {
			t.Fatal(err)
		}
		details, err := intents.ParseSubscriptionMethodDetails(request.MethodDetails)
		if err != nil {
			t.Fatal(err)
		}
		detailsMap := details.ToMap()
		edit(&request, detailsMap)
		request.MethodDetails, err = wire.CanonicalJSON(detailsMap)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := wire.NewBase64URLJSONValue(request.ToMap())
		if err != nil {
			t.Fatal(err)
		}
		challenge := wire.NewChallengeWithSecretFull("secret", credential.Challenge.Realm, credential.Challenge.Method,
			credential.Challenge.Intent, encoded, credential.Challenge.Expires, "", "", nil)
		out := credential
		out.Challenge = challenge.ToEcho()
		return out
	}
	other := solana.NewWallet().PublicKey().String()
	cases := map[string]struct {
		credential wire.PaymentCredential
		want       string
	}{
		"mint":      {reissue(func(r *intents.SubscriptionRequest, _ map[string]any) { r.Currency = other }), "mint"},
		"recipient": {reissue(func(r *intents.SubscriptionRequest, _ map[string]any) { r.Recipient = other }), "recipient"},
		"program":   {reissue(func(_ *intents.SubscriptionRequest, d map[string]any) { d["subscriptionProgram"] = other }), "subscriptionProgram"},
		"plan":      {reissue(func(_ *intents.SubscriptionRequest, d map[string]any) { d["planAddress"] = other }), "planAddress"},
		"network":   {reissue(func(_ *intents.SubscriptionRequest, d map[string]any) { d["network"] = "mainnet" }), "network"},
		"price":     {reissue(func(r *intents.SubscriptionRequest, _ map[string]any) { r.Amount = "1" }), "terms do not match"},
		"period":    {reissue(func(r *intents.SubscriptionRequest, _ map[string]any) { r.PeriodCount = "7" }), "terms do not match"},
		"no puller": {reissue(func(_ *intents.SubscriptionRequest, d map[string]any) { d["puller"] = "" }), "puller"},
	}
	for name, tc := range cases {
		if _, err := srv.VerifyActivation(tc.credential, s.now); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	for name, intent := range map[string][2]string{"method": {"tempo", "subscription"}, "intent": {"solana", "charge"}} {
		challenge := wire.NewChallengeWithSecretFull("secret", credential.Challenge.Realm, wire.MethodName(intent[0]),
			wire.IntentName(intent[1]), credential.Challenge.Request, credential.Challenge.Expires, "", "", nil)
		forged := credential
		forged.Challenge = challenge.ToEcho()
		if _, err := srv.VerifyActivation(forged, s.now); err == nil || !strings.Contains(err.Error(), "does not match") && !strings.Contains(err.Error(), "not a subscription") {
			t.Errorf("other %s: %v", name, err)
		}
	}
	challenge := wire.NewChallengeWithSecretFull("secret", "other.example.com", credential.Challenge.Method,
		credential.Challenge.Intent, credential.Challenge.Request, credential.Challenge.Expires, "", "", nil)
	forged := credential
	forged.Challenge = challenge.ToEcho()
	if _, err := srv.VerifyActivation(forged, s.now); err == nil || !strings.Contains(err.Error(), "realm") {
		t.Errorf("other realm: %v", err)
	}
}

func TestVerifyActivationRefusesMalformedPayloads(t *testing.T) {
	s := newSubscriptionScenario(t)
	srv := s.server(t, s.config())
	credential := s.activate(t, srv)
	cases := map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"access proof":    {func(p map[string]any) { p["type"] = "proof"; p["subscriptionDelegation"] = "d" }, "activation binding store"},
		"unknown type":    {func(p map[string]any) { p["type"] = "intent" }, "Unsupported payload type"},
		"no transaction":  {func(p map[string]any) { delete(p, "transaction") }, "missing `transaction`"},
		"bad transaction": {func(p map[string]any) { p["transaction"] = "AA==" }, "Tx decode"},
		"proof for other": {func(p map[string]any) { p["authentication"].(map[string]any)["challengeId"] = "other" }, "challengeId"},
		"proof by another": {func(p map[string]any) {
			p["authentication"].(map[string]any)["payer"] = solana.NewWallet().PublicKey().String()
		}, "payer"},
		"forged proof": {func(p map[string]any) {
			p["authentication"].(map[string]any)["signature"] = solana.Signature{1}.String()
		}, "Invalid subscription authentication proof"},
	}
	for name, tc := range cases {
		if _, err := srv.VerifyActivation(mutateActivation(t, credential, tc.edit), s.now); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	sponsored := s.config()
	sponsored.FeePayerSigner = subscriptionKeySigner{key: solana.NewWallet().PrivateKey}
	sponsoredServer := s.server(t, sponsored)
	push := mutateActivation(t, s.activate(t, sponsoredServer), func(p map[string]any) { p["type"] = "signature" })
	if _, err := sponsoredServer.VerifyActivation(push, s.now); err == nil || !strings.Contains(err.Error(), "fee sponsorship") {
		t.Errorf("push mode under sponsorship: %v", err)
	}
	if _, err := sponsoredServer.VerifyActivation(credential, s.now); err == nil {
		t.Error("an unsponsored activation was accepted on a sponsored route")
	}
}

func TestVerifyActivationRefusesExpiredTermsAndForeignSources(t *testing.T) {
	s := newSubscriptionScenario(t)
	past := s.now.Add(-time.Hour).UTC().Format(time.RFC3339)
	expired := s.config()
	expired.SubscriptionExpires = &past
	srv := s.server(t, expired)
	if _, err := srv.VerifyActivation(s.activate(t, srv), s.now); err == nil || !strings.Contains(err.Error(), "has expired") {
		t.Errorf("activation of an expired subscription: %v", err)
	}
	live := s.server(t, s.config())
	credential := s.activate(t, live)
	for name, source := range map[string]string{
		"web DID":     "did:web:example.com",
		"other chain": "did:pkh:eip155:1:0xabc",
	} {
		forged := credential
		forged.Source = source
		if _, err := live.VerifyActivation(forged, s.now); err == nil || !strings.Contains(err.Error(), "did:pkh:solana") && !strings.Contains(err.Error(), "source") {
			t.Errorf("%s: %v", name, err)
		}
	}
	unsourced := credential
	unsourced.Source = ""
	if _, err := live.VerifyActivation(unsourced, s.now); err != nil {
		t.Errorf("an activation without a source: %v", err)
	}
}
