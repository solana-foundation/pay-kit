package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
)

// A lost open broadcast is recovered when the confirmed channel matches the
// verified open; otherwise both the send failure and the channel read are
// reported, so callers can match the send failure.
func TestOpenVerifierRecoversALandedOpenAfterASendFailure(t *testing.T) {
	ctx := context.Background()
	sendErr := errors.New("connection reset")

	landed := newPendingOpen(t)
	landed.fake.SendErr = sendErr
	if _, err := landed.session.VerifyCredential(ctx, credentialFor(t, landed.challenge, landed.action), SessionChallengeOptions{}, ""); err != nil {
		t.Fatalf("an open that landed despite a lost send: %v", err)
	}

	missing := newPendingOpen(t)
	missing.fake.SendErr = sendErr
	delete(missing.fake.Accounts, missing.channelID)
	// A nil status is the node's "signature not found": the open never landed.
	missing.fake.Statuses[openSignature(t, missing)] = nil
	_, err := missing.session.VerifyCredential(ctx, credentialFor(t, missing.challenge, missing.action), SessionChallengeOptions{}, "")
	if !errors.Is(err, sendErr) || !strings.Contains(err.Error(), "confirmed channel") {
		t.Fatalf("a lost send with no channel: %v", err)
	}
}

// openSignature is the id of the transaction a pending open carries.
func openSignature(t *testing.T, opened openedSession) string {
	t.Helper()
	decoded, err := solanatx.DecodeTransactionBase64(opened.action.Open.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	return decoded.Signatures[0].String()
}

func TestOpenVerifierRefusesAMalformedConfirmedChannel(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(*rpc.Account){
		"wrong size": func(a *rpc.Account) { a.Data = rpc.DataBytesOrJSONFromBytes(a.Data.GetBinary()[:10]) },
		"wrong discriminator": func(a *rpc.Account) {
			data := a.Data.GetBinary()
			data[0]++
			a.Data = rpc.DataBytesOrJSONFromBytes(data)
		},
		"no data": func(a *rpc.Account) { a.Data = nil },
	}
	for name, mutate := range cases {
		opened := newPendingOpen(t)
		account := *opened.fake.Accounts[opened.channelID]
		mutate(&account)
		opened.fake.Accounts[opened.channelID] = &account
		if _, err := opened.session.VerifyCredential(ctx, credentialFor(t, opened.challenge, opened.action), SessionChallengeOptions{}, ""); err == nil {
			t.Errorf("%s: the open was credited", name)
		}
	}
}
