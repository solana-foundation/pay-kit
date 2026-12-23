package server

import (
	"context"
	"net/http"
	"testing"
)

func routePrice(amount string) SessionChallengeFunc {
	return func(*http.Request) (SessionChallengeOptions, error) {
		return SessionChallengeOptions{Amount: amount}, nil
	}
}

// Two routes share one session (secret, realm, recipient, currency): a
// credential answering the 100 route's challenge must not pay for the 900
// route, or every request would pay the cheapest route's price.
func TestSessionMiddlewareRefusesAChallengeFromACheaperRoute(t *testing.T) {
	ctx := context.Background()
	opened := newOpenedOperatorSession(t)
	cheap, dear := newSessionGate(opened.session, routePrice("100")), newSessionGate(opened.session, routePrice("900"))
	cheapChallenge, err := opened.session.Challenge(ctx, SessionChallengeOptions{Amount: "100"})
	if err != nil {
		t.Fatal(err)
	}
	refused := dear.serve(t, cheapChallenge, opened.use(), "request-1")
	if refused.Code != http.StatusPaymentRequired || dear.served != 0 {
		t.Fatalf("a 100 challenge on the 900 route: status %d, served %d", refused.Code, dear.served)
	}
	if spent := storedChannel(t, opened.session, opened.channelID).SpentAmount; spent != 0 {
		t.Fatalf("a refused cross-route use charged %d", spent)
	}

	// Positive controls: each route accepts its own challenge at its own price.
	if ok := cheap.serve(t, cheapChallenge, opened.use(), "request-2"); ok.Code != http.StatusOK || cheap.served != 1 {
		t.Fatalf("the 100 route's own challenge: status %d", ok.Code)
	}
	dearChallenge, err := opened.session.Challenge(ctx, SessionChallengeOptions{Amount: "900"})
	if err != nil {
		t.Fatal(err)
	}
	if ok := dear.serve(t, dearChallenge, opened.use(), "request-3"); ok.Code != http.StatusOK || dear.served != 1 {
		t.Fatalf("the 900 route's own challenge: status %d", ok.Code)
	}
	if spent := storedChannel(t, opened.session, opened.channelID).SpentAmount; spent != 1000 {
		t.Fatalf("spent %d, want 100 + 900", spent)
	}
}

// The same binding holds for client-signed vouchers, whose availability
// check is priced from the challenge.
func TestSessionMiddlewareRefusesAVoucherAnsweringACheaperRoute(t *testing.T) {
	opened := newOpenedSession(t)
	dear := newSessionGate(opened.session, routePrice("900"))
	voucher, err := opened.client.PrepareVoucherAction(100)
	if err != nil {
		t.Fatal(err)
	}
	refused := dear.serve(t, opened.challenge, voucher, "")
	if refused.Code != http.StatusPaymentRequired || dear.served != 0 {
		t.Fatalf("a 100 voucher on the 900 route: status %d, served %d", refused.Code, dear.served)
	}
	if state := storedChannel(t, opened.session, opened.channelID); state.SpentAmount != 0 || state.Cumulative != 0 {
		t.Fatalf("a refused cross-route voucher advanced the channel: %+v", state)
	}
	// Positive control: the default route prices at the configured 100.
	if ok := newSessionGate(opened.session, nil).serve(t, opened.challenge, voucher, ""); ok.Code != http.StatusOK {
		t.Fatalf("the voucher on its own route: status %d", ok.Code)
	}
}
