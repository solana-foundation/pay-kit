package client

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// failingSigner reports a key but always fails to sign.
type failingSigner struct {
	pub solana.PublicKey
}

func (f failingSigner) PublicKey() solana.PublicKey { return f.pub }
func (f failingSigner) Sign([]byte) (solana.Signature, error) {
	return solana.Signature{}, fmt.Errorf("signer unavailable")
}

// newSession builds an ActiveSession over a fresh channel and signer.
func newSession(t *testing.T) (*ActiveSession, solana.PrivateKey) {
	t.Helper()
	signer := testutil.NewPrivateKey()
	return NewActiveSession(testutil.NewPrivateKey().PublicKey(), signer), signer
}

func TestSigningErrorPropagates(t *testing.T) {
	s := NewActiveSession(testutil.NewPrivateKey().PublicKey(), failingSigner{pub: testutil.NewPrivateKey().PublicKey()})
	if _, err := s.PrepareVoucher(10); err == nil {
		t.Fatal("prepare voucher should surface the signing error")
	}
	if _, err := s.VoucherAction(10); err == nil {
		t.Fatal("voucher action should surface the signing error")
	}
	if _, err := s.CloseAction(10); err == nil {
		t.Fatal("close with a final increment should surface the signing error")
	}
	if s.Cumulative() != 0 {
		t.Fatalf("a failed signature advanced the watermark to %d", s.Cumulative())
	}
	if _, err := s.CloseAction(0); err == nil {
		t.Fatal("close before the first voucher should fail")
	}
	s.ReconcileSettled(5)
	if _, err := s.CloseAction(0); err == nil {
		t.Fatal("close at a watermark without a recorded voucher should surface the signing error")
	}
}

func TestNewActiveSessionDefaults(t *testing.T) {
	s, signer := newSession(t)
	if s.Cumulative() != 0 || s.ExpiresAt() != intents.DefaultSessionExpiresAt {
		t.Fatalf("defaults: cumulative %d expiresAt %d", s.Cumulative(), s.ExpiresAt())
	}
	if s.AuthorizedSigner() != signer.PublicKey().String() {
		t.Fatalf("authorized signer = %s", s.AuthorizedSigner())
	}
	s.SetExpiresAt(1_900_000_000)
	voucher, err := s.PrepareVoucher(1)
	if err != nil {
		t.Fatal(err)
	}
	if voucher.Data.ExpiresAt == nil || *voucher.Data.ExpiresAt != 1_900_000_000 {
		t.Fatalf("voucher expiresAt = %v", voucher.Data.ExpiresAt)
	}
}

// TestVoucherWireShape pins the voucher the session signs: the content under
// "voucher", the signer, the ed25519 type, and a signature over the 50-byte
// on-chain preimage.
func TestVoucherWireShape(t *testing.T) {
	s, signer := newSession(t)
	voucher, err := s.SignIncrement(123_456)
	if err != nil {
		t.Fatal(err)
	}
	if voucher.Signer != signer.PublicKey().String() || voucher.SignatureType != intents.VoucherSignatureEd25519 {
		t.Fatalf("signer %s type %s", voucher.Signer, voucher.SignatureType)
	}
	if voucher.Data.ChannelID != s.ChannelIDString() || voucher.Data.CumulativeAmount != "123456" {
		t.Fatalf("voucher data = %+v", voucher.Data)
	}
	preimage, err := paymentchannels.VoucherMessageBytes(s.ChannelID(), 123_456, intents.DefaultSessionExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	signature := solana.MustSignatureFromBase58(voucher.Signature)
	if !signature.Verify(signer.PublicKey(), preimage) {
		t.Fatal("signature does not verify over the voucher preimage")
	}
	raw, err := json.Marshal(voucher)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"voucher":{`) || strings.Contains(string(raw), `"data"`) {
		t.Fatalf("voucher wire = %s", raw)
	}
}

func TestPrepareAndRecordVoucherAreSeparate(t *testing.T) {
	s, _ := newSession(t)
	voucher, err := s.PrepareIncrement(40)
	if err != nil {
		t.Fatal(err)
	}
	if s.Cumulative() != 0 {
		t.Fatalf("prepare advanced the watermark to %d", s.Cumulative())
	}
	if err := s.RecordVoucher(voucher); err != nil {
		t.Fatal(err)
	}
	if s.Cumulative() != 40 {
		t.Fatalf("cumulative = %d, want 40", s.Cumulative())
	}
	if err := s.RecordVoucher(voucher); err == nil {
		t.Fatal("recording the same voucher twice must be refused")
	}
}

func TestRecordVoucherRefusesForeignChannel(t *testing.T) {
	s, _ := newSession(t)
	other, _ := newSession(t)
	voucher, err := other.PrepareIncrement(5)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordVoucher(voucher); err == nil {
		t.Fatal("a voucher for another channel must be refused")
	}
}

func TestWatermarkIsMonotonic(t *testing.T) {
	s := NewActiveSessionWithWatermark(testutil.NewPrivateKey().PublicKey(), testutil.NewPrivateKey(), 100, 0)
	for _, cumulative := range []uint64{0, 99, 100} {
		if _, err := s.SignVoucher(cumulative); err == nil {
			t.Fatalf("cumulative %d at watermark 100 must be refused", cumulative)
		}
	}
	if _, err := s.SignVoucher(101); err != nil {
		t.Fatal(err)
	}
	s.ReconcileSettled(50)
	if s.Cumulative() != 101 {
		t.Fatalf("reconcile regressed the watermark to %d", s.Cumulative())
	}
	s.ReconcileSettled(150)
	if s.Cumulative() != 150 {
		t.Fatalf("reconcile did not advance: %d", s.Cumulative())
	}
	overflow := NewActiveSessionWithWatermark(s.ChannelID(), testutil.NewPrivateKey(), ^uint64(0)-1, 0)
	if _, err := overflow.SignIncrement(2); err == nil {
		t.Fatal("an increment overflowing u64 must be refused")
	}
}

func TestActionsCarryTheChannel(t *testing.T) {
	s, _ := newSession(t)
	prepared, err := s.PrepareVoucherAction(7)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Voucher == nil || prepared.Voucher.ChannelID != s.ChannelIDString() || s.Cumulative() != 0 {
		t.Fatalf("prepared voucher action = %+v (watermark %d)", prepared.Voucher, s.Cumulative())
	}
	action, err := s.VoucherAction(7)
	if err != nil {
		t.Fatal(err)
	}
	if action.Voucher.ChannelID != action.Voucher.Voucher.Data.ChannelID || s.Cumulative() != 7 {
		t.Fatalf("voucher action = %+v", action.Voucher)
	}
	topUp := s.TopUpAction(500, "dHg=")
	if topUp.TopUp == nil || topUp.TopUp.AdditionalAmount != "500" || topUp.TopUp.Transaction != "dHg=" {
		t.Fatalf("topUp = %+v", topUp.TopUp)
	}
	closing, err := s.CloseAction(3)
	if err != nil {
		t.Fatal(err)
	}
	if closing.Close.Voucher == nil || closing.Close.Voucher.Data.CumulativeAmount != "10" || closing.Close.Authentication != nil {
		t.Fatalf("close = %+v", closing.Close)
	}
}

// A watermark moved by a settled receipt leaves the recorded voucher behind,
// so the close signs one at the new watermark.
func TestCloseAfterReconcileSignsAtTheWatermark(t *testing.T) {
	s, _ := newSession(t)
	if _, err := s.SignVoucher(10); err != nil {
		t.Fatal(err)
	}
	s.ReconcileSettled(25)
	closing, err := s.CloseAction(0)
	if err != nil {
		t.Fatal(err)
	}
	if closing.Close.Voucher == nil || closing.Close.Voucher.Data.CumulativeAmount != "25" || s.Cumulative() != 25 {
		t.Fatalf("close = %+v (watermark %d)", closing.Close, s.Cumulative())
	}
}

// TestOperatorActionsCarryProofNotVoucher: an operator-signed channel's use
// and close carry the payer's proof and never a client voucher.
func TestOperatorActionsCarryProofNotVoucher(t *testing.T) {
	s, signer := newSession(t)
	proof, err := intents.SignSessionAuthentication("challenge", s.ChannelIDString(), signer)
	if err != nil {
		t.Fatal(err)
	}
	use := s.UseAction(proof)
	if use.Use == nil || use.Use.Authentication.Signature != proof.Signature || use.Use.ChannelID != s.ChannelIDString() {
		t.Fatalf("use = %+v", use.Use)
	}
	closing := s.OperatorCloseAction(proof)
	if closing.Close.Voucher != nil || closing.Close.Authentication == nil {
		t.Fatalf("operator close = %+v", closing.Close)
	}
}

func newSessionChallenge(t *testing.T) core.PaymentChallenge {
	t.Helper()
	encoded, err := core.NewBase64URLJSONValue(testSessionRequest(testutil.NewPrivateKey().PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	return core.NewChallengeWithSecret("secret", "api", core.NewMethodName("solana"), core.NewIntentName("session"), encoded)
}

func TestSerializeSessionCredentialRoundTrip(t *testing.T) {
	s, _ := newSession(t)
	challenge := newSessionChallenge(t)
	action, err := s.VoucherAction(500)
	if err != nil {
		t.Fatal(err)
	}
	header, err := SerializeSessionCredential(challenge, action)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := core.ParseAuthorization(header)
	if err != nil {
		t.Fatal(err)
	}
	var decoded intents.SessionAction
	if err := credential.PayloadAs(&decoded); err != nil {
		t.Fatal(err)
	}
	if credential.Challenge.ID != challenge.ID || decoded.Voucher == nil ||
		decoded.Voucher.Voucher.Signature != action.Voucher.Voucher.Signature {
		t.Fatalf("round trip lost the voucher: %+v", decoded)
	}
	if _, err := SerializeSessionCredential(challenge, intents.SessionAction{}); err == nil {
		t.Fatal("an empty action must not serialize")
	}
}

func TestParseSessionChallenge(t *testing.T) {
	challenge := newSessionChallenge(t)
	header, err := core.FormatWWWAuthenticate(challenge)
	if err != nil {
		t.Fatal(err)
	}
	parsed, request, err := ParseSessionChallenge(header)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ID != challenge.ID || request.MethodDetails.Network != "devnet" {
		t.Fatalf("parsed %s request %+v", parsed.ID, request.MethodDetails)
	}

	charge := challenge
	charge.Intent = core.NewIntentName("charge")
	header, err = core.FormatWWWAuthenticate(charge)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseSessionChallenge(header); err == nil {
		t.Fatal("a charge challenge must be refused")
	}
	if _, _, err := ParseSessionChallenge(`Basic realm="x"`); err == nil {
		t.Fatal("a non-Payment header must be refused")
	}
}
