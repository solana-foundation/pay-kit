package client

import (
	"strings"
	"testing"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// An operator-signed open names the challenge's operator as the channel's
// authorized signer only when the caller authorized that operator and
// carries the payer's session proof.
func TestOperatorOpenNeedsTheAuthorizedOperatorAndAProof(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	operatorKey := testutil.NewPrivateKey().PublicKey()
	operatorSigner := intents.SessionVoucherSignerOperator
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	request.MethodDetails.VoucherSigner, request.MethodDetails.Operator = &operatorSigner, ptr(operatorKey.String())
	proof := &intents.SessionAuthentication{Type: intents.SessionAuthenticationProof}
	authorization := OperatorSignedOpen(1000, operatorKey)
	if authorization.DepositBaseUnits() != 1000 || authorization.MaxGracePeriodSeconds() == 0 {
		t.Fatalf("authorization %+v", authorization)
	}

	opened, err := openFor(t, request, payer, session, authorization, PaymentChannelSessionOpenOptions{Authentication: proof})
	if err != nil {
		t.Fatalf("positive control: %v", err)
	}
	if !opened.Open.AuthorizedSigner.Equals(operatorKey) {
		t.Fatalf("authorized signer %s, want the operator", opened.Open.AuthorizedSigner)
	}
	if _, err := openFor(t, request, payer, session, authorization, PaymentChannelSessionOpenOptions{}); err == nil ||
		!strings.Contains(err.Error(), "session authentication") {
		t.Fatalf("operator open without a proof: %v", err)
	}
	other := OperatorSignedOpen(1000, testutil.NewPrivateKey().PublicKey())
	if _, err := openFor(t, request, payer, session, other, PaymentChannelSessionOpenOptions{Authentication: proof}); !isInvalidChallenge(err) {
		t.Fatalf("an operator the caller did not authorize: %v", err)
	}
	malformed := request
	malformed.MethodDetails.Operator = ptr("not-a-key")
	if _, err := openFor(t, malformed, payer, session, authorization, PaymentChannelSessionOpenOptions{Authentication: proof}); err == nil {
		t.Fatal("a malformed operator key was accepted")
	}
}

func TestOpenerResumesAWatermarkAndExpiry(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	cumulative, expiresAt := uint64(300), int64(1_900_000_000)
	opened, err := openFor(t, request, payer, session, ClientSignedOpen(1000),
		PaymentChannelSessionOpenOptions{CumulativeBaseUnits: &cumulative, ExpiresAtUnixSeconds: &expiresAt})
	if err != nil {
		t.Fatal(err)
	}
	if opened.Session.Cumulative() != 300 || opened.Session.ExpiresAt() != expiresAt {
		t.Fatalf("session watermark %d expiry %d", opened.Session.Cumulative(), opened.Session.ExpiresAt())
	}
	request.MinimumDeposit = ptr("not-a-number")
	if _, err := openFor(t, request, payer, session, ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{}); !isInvalidChallenge(err) {
		t.Fatalf("malformed minimumDeposit: %v", err)
	}
	built, err := BuildOpenPaymentChannelTransaction(testSessionRequest(testutil.NewPrivateKey().PublicKey()), payer,
		session.PublicKey(), provenBlockhash(), ClientSignedOpen(1000), PaymentChannelOpenOptions{})
	if err != nil || built.Transaction == "" {
		t.Fatalf("standalone open transaction: %+v %v", built, err)
	}
}
