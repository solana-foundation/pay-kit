package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// openedSession is a session with one channel of deposit 1000 opened
// through VerifyCredential, and the client session that holds its key.
type openedSession struct {
	session   *Session
	challenge core.PaymentChallenge
	client    *client.ActiveSession
	channelID string
	open      client.PaymentChannelOpen
	payer     solana.PrivateKey
	params    paymentchannels.OpenChannelParams
	fake      *testutil.FakeRPC
	action    intents.SessionAction
}

func newOpenedSession(t *testing.T) openedSession {
	t.Helper()
	opened := newPendingOpen(t)
	if _, err := opened.session.VerifyCredential(context.Background(), credentialFor(t, opened.challenge, opened.action), SessionChallengeOptions{}, ""); err != nil {
		t.Fatalf("verify open: %v", err)
	}
	return opened
}

// newPendingOpen is newOpenedSession before the open credential is
// verified: the client built and signed it and the fake cluster holds the
// channel account it creates.
func newPendingOpen(t *testing.T) openedSession {
	t.Helper()
	return newPendingOpenWith(t, nil, client.PaymentChannelSessionOpenOptions{})
}

// newPendingOpenWith is newPendingOpen with the server and open options
// under test.
func newPendingOpenWith(t *testing.T, mutate func(*SessionOptions), openOptions client.PaymentChannelSessionOpenOptions) openedSession {
	t.Helper()
	ctx := context.Background()
	fake := testutil.NewFakeRPC()
	fake.Slot = sessionTestSlot
	session := newTestSession(t, func(o *SessionOptions) {
		o.Network, o.RPC, o.Signer = "devnet", fake, keySigner{newKey(t)}
		if mutate != nil {
			mutate(o)
		}
	})
	challenge, err := session.Challenge(ctx, SessionChallengeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var request intents.SessionRequest
	if err := challenge.Request.Decode(&request); err != nil {
		t.Fatal(err)
	}
	payer, sessionKey := newKey(t), newKey(t)
	opened, err := client.CreatePaymentChannelSessionOpener(request, keySigner{payer}, keySigner{sessionKey},
		client.OpenBlockhashFromClientCluster(fake.Blockhash), client.ClientSignedOpen(1000), openOptions)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	open := opened.Action.Open
	params := paymentchannels.OpenChannelParams{
		Payer: payer.PublicKey(), RentPayer: payer.PublicKey(), Payee: solana.MustPublicKeyFromBase58(sessionTestRecipient),
		Mint: solana.MustPublicKeyFromBase58(paycore.USDCDevnetMint), AuthorizedSigner: sessionKey.PublicKey(),
		Salt: uint64(open.Salt), OpenSlot: uint64(open.OpenSlot), Deposit: 1000, GracePeriod: open.GracePeriodSeconds,
	}
	fake.Accounts[open.ChannelID] = channelAccount(t, params)
	return openedSession{
		session: session, challenge: challenge, client: opened.Session, channelID: open.ChannelID,
		open: opened.Open, payer: payer, params: params, fake: fake, action: opened.Action,
	}
}

func postJSON(t *testing.T, handler http.HandlerFunc, method string, body string) (int, map[string]any) {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler(recorder, httptest.NewRequest(method, "/", strings.NewReader(body)))
	var decoded map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("response is not JSON: %q", recorder.Body.String())
	}
	return recorder.Code, decoded
}

func TestSessionRoutesReserveAndCommitADelivery(t *testing.T) {
	opened := newOpenedSession(t)
	routes := opened.session.Routes()

	status, directive := postJSON(t, routes.Deliveries, http.MethodPost,
		`{"sessionId":"`+opened.channelID+`","amount":"300","commitUrl":"https://api.test/commit"}`)
	if status != http.StatusOK || directive["amount"] != "300" || directive["commitUrl"] != "https://api.test/commit" {
		t.Fatalf("reserve = %d %v", status, directive)
	}
	deliveryID, _ := directive["deliveryId"].(string)
	if deliveryID != opened.channelID+":1" {
		t.Fatalf("deliveryId = %q", deliveryID)
	}

	voucher, err := opened.client.SignVoucher(300)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"deliveryId": deliveryID, "voucher": voucher})
	if err != nil {
		t.Fatal(err)
	}
	status, receipt := postJSON(t, routes.Commit, http.MethodPost, string(body))
	if status != http.StatusOK || receipt["status"] != string(intents.CommitStatusCommitted) || receipt["cumulative"] != "300" {
		t.Fatalf("commit = %d %v", status, receipt)
	}
}

func TestSessionRoutesRefuseMalformedRequests(t *testing.T) {
	opened := newOpenedSession(t)
	routes := opened.session.Routes()
	cases := []struct {
		name    string
		handler http.HandlerFunc
		method  string
		body    string
		status  int
		want    string
	}{
		{"deliveries GET", routes.Deliveries, http.MethodGet, "", http.StatusMethodNotAllowed, "POST required"},
		{"deliveries bad JSON", routes.Deliveries, http.MethodPost, "{", http.StatusBadRequest, "invalid request body"},
		{"deliveries no session", routes.Deliveries, http.MethodPost, `{"amount":"1"}`, http.StatusBadRequest, "sessionId required"},
		{"deliveries bad amount", routes.Deliveries, http.MethodPost, `{"sessionId":"s","amount":"1.5"}`, http.StatusBadRequest, "amount"},
		{"deliveries zero amount", routes.Deliveries, http.MethodPost, `{"sessionId":"s","amount":"0"}`, http.StatusBadRequest, "must be positive"},
		{"deliveries unknown session", routes.Deliveries, http.MethodPost, `{"sessionId":"s","amount":"1"}`, http.StatusBadRequest, "not found"},
		{"deliveries over deposit", routes.Deliveries, http.MethodPost,
			`{"sessionId":"` + opened.channelID + `","amount":"1001"}`, http.StatusBadRequest, "exceeds available deposit"},
		{"commit GET", routes.Commit, http.MethodGet, "", http.StatusMethodNotAllowed, "POST required"},
		{"commit bad JSON", routes.Commit, http.MethodPost, "[", http.StatusBadRequest, "invalid request body"},
		{"commit no delivery", routes.Commit, http.MethodPost, `{}`, http.StatusBadRequest, "deliveryId required"},
		{"commit no voucher", routes.Commit, http.MethodPost, `{"deliveryId":"d"}`, http.StatusBadRequest, "voucher required"},
	}
	for _, tc := range cases {
		status, body := postJSON(t, tc.handler, tc.method, tc.body)
		message, _ := body["error"].(string)
		if status != tc.status || !strings.Contains(message, tc.want) {
			t.Errorf("%s: %d %q, want %d %q", tc.name, status, message, tc.status, tc.want)
		}
	}

	// A voucher for a delivery that was never reserved is refused.
	voucher, err := opened.client.SignVoucher(1)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"deliveryId": "never", "voucher": voucher})
	if err != nil {
		t.Fatal(err)
	}
	if status, decoded := postJSON(t, routes.Commit, http.MethodPost, string(body)); status != http.StatusBadRequest {
		t.Fatalf("unreserved commit = %d %v", status, decoded)
	}
}

func serveSessionMiddleware(t *testing.T, session *Session, challengeFn SessionChallengeFunc, authorization string) (*httptest.ResponseRecorder, *core.Receipt) {
	t.Helper()
	var seen *core.Receipt
	handler := SessionMiddleware(session, challengeFn)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receipt, ok := ReceiptFromContext(r.Context())
		if !ok {
			t.Error("paid handler ran without a receipt in its context")
		}
		seen = &receipt
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/paid", nil)
	if authorization != "" {
		request.Header.Set(core.AuthorizationHeader, authorization)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder, seen
}

func TestSessionMiddlewareChallengesUnpaidRequests(t *testing.T) {
	session := newTestSession(t, nil)
	recorder, seen := serveSessionMiddleware(t, session, nil, "")
	if recorder.Code != http.StatusPaymentRequired || seen != nil {
		t.Fatalf("unpaid request = %d, handler ran = %v", recorder.Code, seen != nil)
	}
	if recorder.Header().Get(core.WWWAuthenticateHeader) == "" || recorder.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("challenge headers = %v", recorder.Header())
	}
	var problem map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &problem); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(recorder.Body.String(), "Payment required") {
		t.Fatalf("problem body = %s", recorder.Body.String())
	}

	// A malformed Payment credential is refused with the parse failure, not
	// passed through.
	recorder, seen = serveSessionMiddleware(t, session, nil, "Payment not-base64!")
	if recorder.Code != http.StatusPaymentRequired || seen != nil {
		t.Fatalf("malformed credential = %d", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), "parse authorization") {
		t.Fatalf("malformed credential body = %s", recorder.Body.String())
	}
}

func TestSessionMiddlewareFailsClosedWhenTheChallengeCannotBeBuilt(t *testing.T) {
	session := newTestSession(t, nil)
	failing := func(*http.Request) (SessionChallengeOptions, error) {
		return SessionChallengeOptions{}, errors.New("boom")
	}
	recorder, seen := serveSessionMiddleware(t, session, failing, "")
	if recorder.Code != http.StatusInternalServerError || seen != nil {
		t.Fatalf("challenge error = %d", recorder.Code)
	}
	invalid := func(*http.Request) (SessionChallengeOptions, error) {
		return SessionChallengeOptions{Amount: "not-a-number"}, nil
	}
	recorder, seen = serveSessionMiddleware(t, session, invalid, "")
	if recorder.Code != http.StatusInternalServerError || seen != nil {
		t.Fatalf("invalid challenge options = %d", recorder.Code)
	}
}

func TestSessionMiddlewarePassesAPaidVoucherThrough(t *testing.T) {
	opened := newOpenedSession(t)
	voucher, err := opened.client.VoucherAction(100)
	if err != nil {
		t.Fatal(err)
	}
	header, err := core.FormatAuthorization(credentialFor(t, opened.challenge, voucher))
	if err != nil {
		t.Fatal(err)
	}
	recorder, seen := serveSessionMiddleware(t, opened.session, nil, header)
	if recorder.Code != http.StatusOK || seen == nil || seen.Reference != opened.channelID+":100" {
		t.Fatalf("paid voucher = %d %+v", recorder.Code, seen)
	}
	if recorder.Header().Get(core.PaymentReceiptHeader) == "" {
		t.Fatal("no Payment-Receipt header on a paid response")
	}

	// The same voucher again is a replay: the handler does not run and the
	// client gets a fresh challenge.
	recorder, seen = serveSessionMiddleware(t, opened.session, nil, header)
	if recorder.Code != http.StatusPaymentRequired || seen != nil {
		t.Fatalf("replayed voucher = %d", recorder.Code)
	}
}
