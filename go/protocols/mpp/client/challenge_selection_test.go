package client

import (
	"strings"
	"testing"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

func sessionChallenge(t *testing.T, request intents.SessionRequest) core.PaymentChallenge {
	t.Helper()
	encoded, err := core.NewBase64URLJSONValue(request)
	if err != nil {
		t.Fatalf("encode session request: %v", err)
	}
	return core.PaymentChallenge{
		ID:      "challenge-id",
		Realm:   "example",
		Method:  core.NewMethodName("solana"),
		Intent:  core.NewIntentName("session"),
		Request: encoded,
	}
}

func TestSelectSessionChallengeSkipsNonSessionChallenges(t *testing.T) {
	recipient := testutil.NewPrivateKey().PublicKey()
	charge := sessionChallenge(t, testSessionRequest(testutil.NewPrivateKey().PublicKey()))
	charge.Intent = core.NewIntentName("charge")
	session := sessionChallenge(t, testSessionRequest(recipient))

	selected, err := SelectSessionChallenge([]core.PaymentChallenge{charge, session}, SelectSessionChallengeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if selected == nil || !selected.Challenge.Intent.IsSession() || selected.Request.Recipient != recipient.String() {
		t.Fatalf("selected = %+v, want the session challenge", selected)
	}
}

func TestSelectSessionChallengeFiltersByNetwork(t *testing.T) {
	devnet := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	mainnet := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	mainnet.MethodDetails.Network = "mainnet"
	challenges := []core.PaymentChallenge{sessionChallenge(t, devnet), sessionChallenge(t, mainnet)}

	selected, err := SelectSessionChallenge(challenges, SelectSessionChallengeOptions{Network: "mainnet-beta"})
	if err != nil {
		t.Fatal(err)
	}
	if selected == nil || selected.Request.MethodDetails.Network != "mainnet" {
		t.Fatalf("selected = %+v, want the mainnet challenge for mainnet-beta", selected)
	}
	selected, err = SelectSessionChallenge(challenges, SelectSessionChallengeOptions{Network: paycore.NetworkLocalnet})
	if err != nil {
		t.Fatal(err)
	}
	if selected != nil {
		t.Fatalf("selected = %+v, want none for localnet", selected)
	}
}

func TestSelectSessionChallengeFiltersByCurrencyMint(t *testing.T) {
	usdc := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	pyusd := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	pyusd.Currency = "PYUSD"
	challenges := []core.PaymentChallenge{sessionChallenge(t, usdc), sessionChallenge(t, pyusd)}

	selected, err := SelectSessionChallenge(challenges, SelectSessionChallengeOptions{Currencies: []string{"PYUSD"}})
	if err != nil {
		t.Fatal(err)
	}
	if selected == nil || selected.Request.Currency != "PYUSD" {
		t.Fatalf("selected = %+v, want PYUSD", selected)
	}
	// A mint address matches its symbol through mint resolution.
	selected, err = SelectSessionChallenge(challenges, SelectSessionChallengeOptions{Currencies: []string{paycore.USDCDevnetMint}})
	if err != nil {
		t.Fatal(err)
	}
	if selected == nil || selected.Request.Currency != "USDC" {
		t.Fatalf("selected = %+v, want USDC via its devnet mint", selected)
	}
}

func TestSelectSessionChallengeRejectsUndecodableSessionRequest(t *testing.T) {
	challenge := core.PaymentChallenge{
		ID:      "challenge-id",
		Realm:   "example",
		Method:  core.NewMethodName("solana"),
		Intent:  core.NewIntentName("session"),
		Request: core.NewBase64URLJSONRaw("!!!not-base64url!!!"),
	}
	_, err := SelectSessionChallenge([]core.PaymentChallenge{challenge}, SelectSessionChallengeOptions{})
	if err == nil || !strings.Contains(err.Error(), "invalid Solana session challenge request") {
		t.Fatalf("error = %v, want invalid request", err)
	}
}

func TestSelectSessionChallengeFromHeaders(t *testing.T) {
	recipient := testutil.NewPrivateKey().PublicKey()
	header, err := core.FormatWWWAuthenticate(sessionChallenge(t, testSessionRequest(recipient)))
	if err != nil {
		t.Fatal(err)
	}
	selected, err := SelectSessionChallengeFromHeaders([]string{header}, SelectSessionChallengeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if selected == nil || selected.Request.Recipient != recipient.String() {
		t.Fatalf("selected = %+v, want the parsed session challenge", selected)
	}
	none, err := SelectSessionChallengeFromHeaders([]string{"Basic realm=x"}, SelectSessionChallengeOptions{})
	if err != nil || none != nil {
		t.Fatalf("selected = %+v err %v, want none", none, err)
	}
}
