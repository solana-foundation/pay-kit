package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// hasCode reports whether any *core.Error in err's chain carries code.
func hasCode(err error, code core.ErrorCode) bool {
	for current := err; current != nil; current = errors.Unwrap(current) {
		if coded, ok := current.(*core.Error); ok && coded.Code == code {
			return true
		}
	}
	return false
}

func TestNewSessionValidatesAndDefaultsOptions(t *testing.T) {
	base := SessionOptions{Recipient: sessionTestRecipient, Amount: 100, SecretKey: sessionMethodSecret, RPC: testutil.NewFakeRPC()}
	for name, mutate := range map[string]func(*SessionOptions){
		"no recipient":     func(o *SessionOptions) { o.Recipient = "" },
		"too many splits":  func(o *SessionOptions) { o.Splits = make([]Split, maxSplits+1) },
		"wrong decimals":   func(o *SessionOptions) { o.Decimals = 9 },
		"no secret":        func(o *SessionOptions) { o.SecretKey = "" },
		"unknown currency": func(o *SessionOptions) { o.Currency = "DOGE" },
	} {
		t.Setenv(secretKeyEnvVar, "")
		options := base
		mutate(&options)
		if _, err := NewSession(options); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The secret falls back to MPP_SECRET_KEY; currency and network default
	// to USDC on mainnet.
	t.Setenv(secretKeyEnvVar, "from-env")
	options := base
	options.SecretKey = ""
	session, err := NewSession(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Shutdown)
	if session.secretKey != "from-env" || session.currency == "" || session.core.config.Network != "mainnet" {
		t.Fatalf("defaults: secret %q currency %q network %q", session.secretKey, session.currency, session.core.config.Network)
	}
}

func TestSessionChallengeEchoesDescriptionAndExternalID(t *testing.T) {
	ctx := context.Background()
	session := newTestSession(t, nil)
	challenge, err := session.Challenge(ctx, SessionChallengeOptions{Description: "report", ExternalID: "order-7"})
	if err != nil {
		t.Fatal(err)
	}
	var request intents.SessionRequest
	if err := challenge.Request.Decode(&request); err != nil {
		t.Fatal(err)
	}
	if request.Description == nil || *request.Description != "report" || request.ExternalID == nil || *request.ExternalID != "order-7" {
		t.Fatalf("request %+v", request)
	}
	if _, err := session.Challenge(ctx, SessionChallengeOptions{Amount: "1.5"}); err == nil {
		t.Fatal("a fractional amount override was accepted")
	}
}

// A challenge minted with this server's secret but for another method,
// intent, currency or recipient passes the HMAC; the pinned-field backstop
// must still refuse it before any action runs.
func TestVerifyCredentialPinsTheRouteFields(t *testing.T) {
	ctx := context.Background()
	session := newTestSession(t, nil)
	genuine, err := session.Challenge(ctx, SessionChallengeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	action := intents.NewCloseAction(intents.ClosePayload{ChannelID: sessionTestRecipient})
	reissue := func(method, intent string, request core.Base64URLJSON) core.PaymentChallenge {
		return core.NewChallengeWithSecretFull(sessionMethodSecret, genuine.Realm, core.NewMethodName(method),
			core.NewIntentName(intent), request, genuine.Expires, "", "", nil)
	}
	var request intents.SessionRequest
	if err := genuine.Request.Decode(&request); err != nil {
		t.Fatal(err)
	}
	withRequest := func(mutate func(*intents.SessionRequest)) core.Base64URLJSON {
		changed := request
		mutate(&changed)
		value, err := core.NewBase64URLJSONValue(changed)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	cases := map[string]struct {
		challenge core.PaymentChallenge
		code      core.ErrorCode
	}{
		"other method":    {reissue("tempo", "session", genuine.Request), core.ErrCodeChallengeRouteMismatch},
		"other intent":    {reissue("solana", "charge", genuine.Request), core.ErrCodeChallengeRouteMismatch},
		"other currency":  {reissue("solana", "session", withRequest(func(r *intents.SessionRequest) { r.Currency = "PYUSD" })), core.ErrCodeChallengeRouteMismatch},
		"other recipient": {reissue("solana", "session", withRequest(func(r *intents.SessionRequest) { r.Recipient = testutil.NewPrivateKey().PublicKey().String() })), core.ErrCodeRecipientMismatch},
		"bad amount":      {reissue("solana", "session", withRequest(func(r *intents.SessionRequest) { r.Amount = "-1" })), core.ErrCodeInvalidPayload},
	}
	for name, tc := range cases {
		_, err := session.VerifyCredential(ctx, credentialFor(t, tc.challenge, action), SessionChallengeOptions{}, "")
		if !hasCode(err, tc.code) {
			t.Errorf("%s: %v, want %s", name, err, tc.code)
		}
	}
}

func TestVerifyCredentialRefusesAnOpenOnAnExpiredChallenge(t *testing.T) {
	ctx := context.Background()
	session := newTestSession(t, nil)
	expired, err := session.Challenge(ctx, SessionChallengeOptions{Expires: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	open := intents.NewOpenAction(intents.OpenPayload{ChannelID: sessionTestRecipient})
	if _, err := session.VerifyCredential(ctx, credentialFor(t, expired, open), SessionChallengeOptions{}, ""); !hasCode(err, core.ErrCodeChallengeExpired) {
		t.Fatalf("open on an expired challenge: %v", err)
	}
}

// The idle-close watchdog requests the close and settles the channel once;
// a second firing finds nothing to close and does not settle again.
func TestCloseOnIdleSettlesOnce(t *testing.T) {
	opened := newOpenedSession(t)
	ctx := context.Background()
	voucher, err := opened.client.VoucherAction(100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opened.session.VerifyCredential(ctx, credentialFor(t, opened.challenge, voucher), SessionChallengeOptions{}, ""); err != nil {
		t.Fatal(err)
	}
	fake := opened.session.rpc.(*testutil.FakeRPC)
	sentBefore := len(fake.Sent)
	opened.session.closeOnIdle(opened.channelID)
	state, err := opened.session.core.store.GetChannel(ctx, opened.channelID)
	if err != nil || state == nil || !state.Sealed || state.CloseRequestedAt == nil || state.SettledSignature == nil {
		t.Fatalf("after idle close: %+v %v", state, err)
	}
	if len(fake.Sent) != sentBefore+1 {
		t.Fatalf("idle close broadcast %d transactions, want 1", len(fake.Sent)-sentBefore)
	}
	opened.session.closeOnIdle(opened.channelID)
	if len(fake.Sent) != sentBefore+1 {
		t.Fatal("a second idle close settled again")
	}
	signature, err := opened.session.closeAndSettleChannel(ctx, opened.channelID)
	if err != nil || signature != *state.SettledSignature {
		t.Fatalf("settling a sealed channel returned %q %v, want the recorded signature", signature, err)
	}
	opened.session.closeOnIdle("unknown-channel")
}

func TestCloseOnIdleWithoutASignerOnlyFlagsTheClose(t *testing.T) {
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	session := &Session{core: fx.server()}
	session.closeOnIdle(state.ChannelID)
	stored, err := fx.store.GetChannel(context.Background(), state.ChannelID)
	if err != nil || stored.CloseRequestedAt == nil || stored.Sealed {
		t.Fatalf("without a signer the close is only requested: %+v %v", stored, err)
	}
}

func TestSessionLifecycleArmsOnlyWithACloseDelay(t *testing.T) {
	session := newTestSession(t, func(o *SessionOptions) { o.CloseDelay = time.Hour })
	if session.lifecycle == nil {
		t.Fatal("a positive close delay did not arm the watchdog")
	}
	session.touch("channel")
	session.Shutdown()
	if newTestSession(t, nil).lifecycle != nil {
		t.Fatal("the watchdog is armed without a close delay")
	}
}
