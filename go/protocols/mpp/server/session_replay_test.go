package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// operatorSessionSalt fixes the channel salt so the payer can sign its
// proof over the channel id before building the open.
const operatorSessionSalt = 7

// openedOperatorSession is an operator-signed session with one channel of
// deposit 1000 opened through VerifyCredential, and the payer's proof that
// authenticates its use requests.
type openedOperatorSession struct {
	session   *Session
	challenge core.PaymentChallenge
	channelID string
	proof     intents.SessionAuthentication
}

func newOpenedOperatorSession(t *testing.T) openedOperatorSession {
	t.Helper()
	ctx := context.Background()
	fake := testutil.NewFakeRPC()
	fake.Slot = sessionTestSlot
	operator := newKey(t)
	session := newTestSession(t, func(o *SessionOptions) {
		o.Network, o.RPC, o.Signer = "devnet", fake, keySigner{operator}
		o.VoucherSigner = intents.SessionVoucherSignerOperator
	})
	challenge, err := session.Challenge(ctx, SessionChallengeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var request intents.SessionRequest
	if err := challenge.Request.Decode(&request); err != nil {
		t.Fatal(err)
	}
	payer := newKey(t)
	params := paymentchannels.OpenChannelParams{
		Payer: payer.PublicKey(), RentPayer: payer.PublicKey(), Payee: solana.MustPublicKeyFromBase58(sessionTestRecipient),
		Mint: solana.MustPublicKeyFromBase58(paycore.USDCDevnetMint), AuthorizedSigner: operator.PublicKey(),
		Salt: operatorSessionSalt, OpenSlot: sessionTestSlot, Deposit: 1000,
	}
	channel, _, err := paymentchannels.FindChannelPDA(params.Payer, params.Payee, params.Mint, params.AuthorizedSigner, params.Salt, params.OpenSlot)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := intents.SignSessionAuthentication(challenge.ID, channel.String(), keySigner{payer})
	if err != nil {
		t.Fatal(err)
	}
	salt, openSlot := uint64(operatorSessionSalt), uint64(sessionTestSlot)
	opened, err := client.CreatePaymentChannelSessionOpener(request, keySigner{payer}, keySigner{newKey(t)},
		client.OpenBlockhashFromClientCluster(fake.Blockhash), client.OperatorSignedOpen(1000, operator.PublicKey()),
		client.PaymentChannelSessionOpenOptions{Authentication: &proof,
			Open: client.PaymentChannelOpenOptions{Salt: &salt, OpenSlot: &openSlot}})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !opened.Open.ChannelID.Equals(channel) {
		t.Fatalf("channel %s, proof signed over %s", opened.Open.ChannelID, channel)
	}
	params.GracePeriod = opened.Action.Open.GracePeriodSeconds
	fake.Accounts[channel.String()] = channelAccount(t, params)
	if _, err := session.VerifyCredential(ctx, credentialFor(t, challenge, opened.Action), SessionChallengeOptions{}, ""); err != nil {
		t.Fatalf("verify open: %v", err)
	}
	return openedOperatorSession{session: session, challenge: challenge, channelID: channel.String(), proof: proof}
}

func (o openedOperatorSession) use() intents.SessionAction {
	return intents.NewUseAction(intents.UsePayload{ChannelID: o.channelID, Authentication: o.proof})
}

func storedChannel(t *testing.T, session *Session, channelID string) ChannelState {
	t.Helper()
	state, err := session.core.store.GetChannel(context.Background(), channelID)
	if err != nil || state == nil {
		t.Fatalf("channel %s: %v", channelID, err)
	}
	return *state
}

// sessionGate counts how often the paid handler behind SessionMiddleware
// serves a request.
type sessionGate struct {
	handler http.Handler
	served  int
}

func newSessionGate(session *Session, challengeFn SessionChallengeFunc) *sessionGate {
	gate := &sessionGate{}
	gate.handler = SessionMiddleware(session, challengeFn)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gate.served++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("paid resource"))
	}))
	return gate
}

func (g *sessionGate) serve(t *testing.T, challenge core.PaymentChallenge, action intents.SessionAction, idempotencyKey string) *httptest.ResponseRecorder {
	t.Helper()
	header, err := core.FormatAuthorization(credentialFor(t, challenge, action))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/paid", nil)
	request.Header.Set(core.AuthorizationHeader, header)
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	recorder := httptest.NewRecorder()
	g.handler.ServeHTTP(recorder, request)
	return recorder
}

// requireReceiptOnly checks that the response body matches the receipt header.
func requireReceiptOnly(t *testing.T, name string, recorder *httptest.ResponseRecorder) {
	t.Helper()
	receipt, err := core.ParseReceipt(recorder.Header().Get(core.PaymentReceiptHeader))
	if recorder.Code != http.StatusOK || err != nil {
		t.Fatalf("%s: status %d, receipt error %v", name, recorder.Code, err)
	}
	var body core.Receipt
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || body != receipt {
		t.Fatalf("%s: expected receipt %+v, got %s", name, receipt, recorder.Body)
	}
}

// draft-solana-session-00 §Concurrency and Idempotency: "Replaying an
// already processed request MAY return the cached receipt and MUST NOT
// change channel state or deliver additional service."
func TestSessionMiddlewareAnswersAReplayedUseWithTheReceiptAlone(t *testing.T) {
	opened := newOpenedOperatorSession(t)
	gate := newSessionGate(opened.session, nil)
	first := gate.serve(t, opened.challenge, opened.use(), "request-1")
	if first.Code != http.StatusOK || first.Body.String() != "paid resource" || gate.served != 1 {
		t.Fatalf("first use: status %d, served %d", first.Code, gate.served)
	}
	for attempt := 0; attempt < 9; attempt++ {
		requireReceiptOnly(t, "replayed use", gate.serve(t, opened.challenge, opened.use(), "request-1"))
	}
	if gate.served != 1 {
		t.Fatalf("ten requests under one Idempotency-Key were served %d times", gate.served)
	}
	if spent := storedChannel(t, opened.session, opened.channelID).SpentAmount; spent != 100 {
		t.Fatalf("spent %d, want one charge of 100", spent)
	}

	// Positive control: a new Idempotency-Key is a new request, charged and served.
	second := gate.serve(t, opened.challenge, opened.use(), "request-2")
	if second.Code != http.StatusOK || second.Body.String() != "paid resource" || gate.served != 2 {
		t.Fatalf("second use: status %d, served %d", second.Code, gate.served)
	}
}

func TestSessionMiddlewareAnswersAReplayedTopUpWithTheReceiptAlone(t *testing.T) {
	opened := newOpenedSession(t)
	gate := newSessionGate(opened.session, nil)
	topUp := opened.topUp(t, 500, 1500, nil)
	first := gate.serve(t, opened.challenge, topUp, "")
	if first.Code != http.StatusOK || gate.served != 1 || opened.deposit(t) != 1500 {
		t.Fatalf("first top-up: status %d, served %d, deposit %d", first.Code, gate.served, opened.deposit(t))
	}
	for attempt := 0; attempt < 9; attempt++ {
		requireReceiptOnly(t, "replayed top-up", gate.serve(t, opened.challenge, topUp, ""))
	}
	if gate.served != 1 || opened.deposit(t) != 1500 {
		t.Fatalf("ten submissions of one top-up: served %d, deposit %d", gate.served, opened.deposit(t))
	}
}

func TestSessionMiddlewareAnswersAReplayedOpenWithTheReceiptAlone(t *testing.T) {
	opened := newPendingOpen(t)
	gate := newSessionGate(opened.session, nil)
	first := gate.serve(t, opened.challenge, opened.action, "")
	if first.Code != http.StatusOK || gate.served != 1 {
		t.Fatalf("first open: status %d, served %d", first.Code, gate.served)
	}
	requireReceiptOnly(t, "replayed open", gate.serve(t, opened.challenge, opened.action, ""))
	if gate.served != 1 {
		t.Fatalf("a replayed open was served: %d", gate.served)
	}
}

func TestSessionMiddlewareAnswersCloseWithTheReceiptAlone(t *testing.T) {
	opened := newPendingOpen(t)
	session := newTestSession(t, func(o *SessionOptions) {
		o.Network, o.RPC = "devnet", opened.fake
	})
	gate := newSessionGate(session, nil)
	if response := gate.serve(t, opened.challenge, opened.action, ""); response.Code != http.StatusOK || gate.served != 1 {
		t.Fatalf("open: status %d, served %d", response.Code, gate.served)
	}
	invalid := intents.NewCloseAction(intents.ClosePayload{ChannelID: opened.channelID})
	if response := gate.serve(t, opened.challenge, invalid, ""); response.Code != http.StatusPaymentRequired {
		t.Fatalf("close without a voucher: status %d", response.Code)
	}
	closeAction, err := opened.client.CloseAction(100)
	if err != nil {
		t.Fatal(err)
	}
	requireReceiptOnly(t, "close", gate.serve(t, opened.challenge, closeAction, ""))
	requireReceiptOnly(t, "retried close", gate.serve(t, opened.challenge, closeAction, ""))
	state := storedChannel(t, session, opened.channelID)
	if gate.served != 1 || state.CloseRequestedAt == nil || state.Cumulative != 100 {
		t.Fatalf("expected only the open to serve and the final voucher to be recorded: served %d, state %+v", gate.served, state)
	}
}

func TestSessionMiddlewareSettlesCloseWithoutServing(t *testing.T) {
	opened := newOpenedSession(t)
	gate := newSessionGate(opened.session, nil)
	closeAction, err := opened.client.CloseAction(100)
	if err != nil {
		t.Fatal(err)
	}
	requireReceiptOnly(t, "close", gate.serve(t, opened.challenge, closeAction, ""))
	state := storedChannel(t, opened.session, opened.channelID)
	if !state.Sealed || state.SettledSignature == nil {
		t.Fatal("close did not settle the channel")
	}
	retry := gate.serve(t, opened.challenge, closeAction, "")
	if retry.Code != http.StatusPaymentRequired || gate.served != 0 {
		t.Fatalf("sealed close retry: status %d, served %d", retry.Code, gate.served)
	}
}
