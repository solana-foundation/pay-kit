package client

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	x402 "github.com/solana-foundation/pay-kit/go/protocols/x402"
)

func TestSaltForNonce(t *testing.T) {
	s1, err := saltForNonce("")
	if err != nil {
		t.Fatalf("saltForNonce: %v", err)
	}
	s2, err := saltForNonce("")
	if err != nil {
		t.Fatalf("saltForNonce: %v", err)
	}
	if s1 == s2 {
		t.Fatal("expected different random salts")
	}
	// A request nonce derives the same salt every time, so a rebuild for the
	// same request opens the same channel (same derivation as the Rust kit).
	d1, _ := saltForNonce("request-7")
	d2, _ := saltForNonce("request-7")
	if d1 != d2 {
		t.Fatalf("salt for one nonce differs: %d != %d", d1, d2)
	}
}

func uptoRequirements(receiverAuthorizer solana.PublicKey) *x402.UptoRequirements {
	return uptoRequirementsWithRoles(receiverAuthorizer, receiverAuthorizer)
}

func uptoRequirementsWithRoles(feePayer, receiverAuthorizer solana.PublicKey) *x402.UptoRequirements {
	decimals := uint8(6)
	return &x402.UptoRequirements{
		Scheme:            x402.UptoScheme,
		Network:           "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
		Amount:            "1000000",
		Asset:             "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
		PayTo:             "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY",
		MaxTimeoutSeconds: 300,
		Extra: x402.UptoExtra{
			Decimals:           &decimals,
			TokenProgram:       paycore.TokenProgram,
			FeePayer:           feePayer.String(),
			ReceiverAuthorizer: receiverAuthorizer.String(),
			WithdrawDelay:      x402.DefaultUptoWithdrawDelaySeconds,
			RecentBlockhash:    "4vJ9JU1bJJbzZ4aJ8AqGxH9bK5VwY8bGf3sD5QG6h7h",
			RecentSlot:         slotPtr(55_555),
		},
	}
}

func slotPtr(v uint64) *x402.Slot {
	slot := x402.Slot(v)
	return &slot
}

type testSigner struct{ priv solana.PrivateKey }

func (s testSigner) PublicKey() solana.PublicKey { return s.priv.PublicKey() }
func (s testSigner) Sign(msg []byte) (solana.Signature, error) {
	return s.priv.Sign(msg)
}

func TestBuildUptoPayload(t *testing.T) {
	priv := testutil.NewPrivateKey()
	feePayer := testutil.NewPrivateKey().PublicKey()
	receiverAuthorizer := testutil.NewPrivateKey().PublicKey()
	signer := testSigner{priv}
	req := uptoRequirementsWithRoles(feePayer, receiverAuthorizer)
	payload, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err != nil {
		t.Fatalf("BuildUptoPayload: %v", err)
	}
	if payload.MaxAmount != "1000000" {
		t.Fatalf("maxAmount = %q", payload.MaxAmount)
	}
	if payload.Nonce == "" || payload.Nonce == "n-1" {
		t.Fatalf("nonce = %q, want open salt decimal", payload.Nonce)
	}
	if payload.OpenSlot != "55555" {
		t.Fatalf("openSlot = %q, want 55555", payload.OpenSlot)
	}
	if payload.OpenTransaction == "" {
		t.Fatal("openTransaction is empty")
	}
	if payload.From != priv.PublicKey().String() {
		t.Fatalf("from = %s, want payer %s", payload.From, priv.PublicKey())
	}
	if payload.AuthorizedSigner != receiverAuthorizer.String() {
		t.Fatalf("authorizedSigner = %s, want receiverAuthorizer %s", payload.AuthorizedSigner, receiverAuthorizer)
	}
	tx, err := solanatx.DecodeTransactionBase64(payload.OpenTransaction)
	if err != nil {
		t.Fatalf("DecodeTransactionBase64: %v", err)
	}
	if tx.Message.GetVersion() != solana.MessageVersionV0 {
		t.Fatalf("open transaction version = %v, want v0", tx.Message.GetVersion())
	}
	// Clients never build legacy messages: the raw wire must carry the v0
	// prefix (0x80) right after the signature array.
	wire, err := base64.StdEncoding.DecodeString(payload.OpenTransaction)
	if err != nil {
		t.Fatalf("decode wire: %v", err)
	}
	if messageStart := 1 + 64*int(wire[0]); wire[messageStart] != 0x80 {
		t.Fatalf("message prefix = %#x, want 0x80 (v0)", wire[messageStart])
	}
	if !tx.Message.AccountKeys[0].Equals(feePayer) {
		t.Fatalf("fee payer = %s, want %s", tx.Message.AccountKeys[0], feePayer)
	}
	openIx := tx.Message.Instructions[0]
	payerFromOpen := tx.Message.AccountKeys[openIx.Accounts[0]]
	rentPayerFromOpen := tx.Message.AccountKeys[openIx.Accounts[1]]
	payeeFromOpen := tx.Message.AccountKeys[openIx.Accounts[2]]
	authorizedSignerFromOpen := tx.Message.AccountKeys[openIx.Accounts[4]]
	if !payerFromOpen.Equals(priv.PublicKey()) {
		t.Fatalf("open payer = %s, want %s", payerFromOpen, priv.PublicKey())
	}
	if !rentPayerFromOpen.Equals(feePayer) {
		t.Fatalf("open rent_payer = %s, want fee payer %s", rentPayerFromOpen, feePayer)
	}
	if !payeeFromOpen.Equals(feePayer) {
		t.Fatalf("open payee = %s, want feePayer %s", payeeFromOpen, feePayer)
	}
	if !authorizedSignerFromOpen.Equals(receiverAuthorizer) {
		t.Fatalf("open authorized_signer = %s, want receiverAuthorizer %s", authorizedSignerFromOpen, receiverAuthorizer)
	}
}

func TestBuildUptoPayloadUsesCanonicalChannelProgramForChannelID(t *testing.T) {
	priv := testutil.NewPrivateKey()
	feePayer := testutil.NewPrivateKey().PublicKey()
	receiverAuthorizer := testutil.NewPrivateKey().PublicKey()
	signer := testSigner{priv}
	req := uptoRequirementsWithRoles(feePayer, receiverAuthorizer)

	payload, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err != nil {
		t.Fatalf("BuildUptoPayload: %v", err)
	}
	tx, err := solanatx.DecodeTransactionBase64(payload.OpenTransaction)
	if err != nil {
		t.Fatalf("DecodeTransactionBase64: %v", err)
	}
	channelFromPayload := solana.MustPublicKeyFromBase58(payload.ChannelID)
	openIx := tx.Message.Instructions[0]
	channelFromOpen := tx.Message.AccountKeys[openIx.Accounts[5]]
	if !channelFromOpen.Equals(channelFromPayload) {
		t.Fatalf("open channel account = %s, payload channelId = %s", channelFromOpen, channelFromPayload)
	}
	// The payee PDA seed is the fee payer (zero-share seat); the receiver
	// authorizer seeds only the authorized_signer slot.
	want, _, err := paymentchannels.FindChannelPDAForProgram(
		priv.PublicKey(),
		feePayer,
		solana.MustPublicKeyFromBase58(req.Asset),
		receiverAuthorizer,
		mustReadOpenSalt(t, tx),
		55_555,
		paymentchannels.ProgramPubkey(),
	)
	if err != nil {
		t.Fatalf("FindChannelPDAForProgram: %v", err)
	}
	if !channelFromPayload.Equals(want) {
		t.Fatalf("payload channelId = %s, want canonical-program PDA %s", channelFromPayload, want)
	}
}

func mustReadOpenSalt(t *testing.T, tx *solana.Transaction) uint64 {
	t.Helper()
	if len(tx.Message.Instructions) != 2 {
		t.Fatalf("instructions = %d, want open + memo", len(tx.Message.Instructions))
	}
	if len(tx.Message.Instructions[0].Data) < 9 {
		t.Fatalf("open instruction data too short: %d", len(tx.Message.Instructions[0].Data))
	}
	return uint64(tx.Message.Instructions[0].Data[1]) |
		uint64(tx.Message.Instructions[0].Data[2])<<8 |
		uint64(tx.Message.Instructions[0].Data[3])<<16 |
		uint64(tx.Message.Instructions[0].Data[4])<<24 |
		uint64(tx.Message.Instructions[0].Data[5])<<32 |
		uint64(tx.Message.Instructions[0].Data[6])<<40 |
		uint64(tx.Message.Instructions[0].Data[7])<<48 |
		uint64(tx.Message.Instructions[0].Data[8])<<56
}

func TestBuildUptoPayloadRejectsBadAmount(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Amount = "abc"
	_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err == nil {
		t.Fatal("expected error for bad amount")
	}
}

func TestBuildUptoPayloadRejectsBadPayTo(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.PayTo = "not-a-pubkey"
	_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err == nil {
		t.Fatal("expected error for bad payTo")
	}
}

func TestBuildUptoPayloadRejectsBadAsset(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Asset = "not-a-pubkey"
	_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err == nil {
		t.Fatal("expected error for bad asset")
	}
}

func TestBuildUptoPayloadRejectsBadFeePayer(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Extra.FeePayer = "not-a-pubkey"
	_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err == nil {
		t.Fatal("expected error for bad feePayer")
	}
}

func TestBuildUptoPayloadRejectsBadReceiverAuthorizer(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Extra.ReceiverAuthorizer = "not-a-pubkey"
	_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err == nil {
		t.Fatal("expected error for bad receiverAuthorizer")
	}
}

func TestBuildUptoPayloadRejectsMissingRecentBlockhash(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Extra.RecentBlockhash = ""
	_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err == nil {
		t.Fatal("expected error for missing blockhash")
	}
}

func TestBuildUptoPayloadRejectsBadRecentBlockhash(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Extra.RecentBlockhash = "invalid"
	_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err == nil {
		t.Fatal("expected error for bad blockhash")
	}
}

func TestBuildUptoPayloadDefaultsTokenProgram(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Extra.TokenProgram = "" // trigger default
	payload, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err != nil {
		t.Fatalf("BuildUptoPayload: %v", err)
	}
	if payload.OpenTransaction == "" {
		t.Fatal("openTransaction is empty")
	}
}

func TestBuildUptoPayloadRejectsBadTokenProgram(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Extra.TokenProgram = "invalid"
	_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err == nil {
		t.Fatal("expected error for bad token program")
	}
}

func TestBuildUptoPayloadRejectsMissingWithdrawDelay(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	req.Extra.WithdrawDelay = 0
	_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err == nil || !strings.Contains(err.Error(), "withdrawDelay") {
		t.Fatalf("expected missing withdrawDelay error, got %v", err)
	}
}

func TestEncodeUptoHeader(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	payload, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err != nil {
		t.Fatalf("BuildUptoPayload: %v", err)
	}
	encoded, err := EncodeUptoHeader(req, payload)
	if err != nil {
		t.Fatalf("EncodeUptoHeader: %v", err)
	}
	if encoded == "" {
		t.Fatal("empty encoded header")
	}
}

func TestBuildUptoHeader(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	encoded, err := BuildUptoHeader(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err != nil {
		t.Fatalf("BuildUptoHeader: %v", err)
	}
	if encoded == "" {
		t.Fatal("empty encoded header")
	}
}

func TestParseUptoChallengeFromHeader(t *testing.T) {
	env := x402.UptoRequiredEnvelope{
		X402Version: 2,
		Resource:    &x402.ResourceRef{Type: "", URL: ""},
		Accepts: []x402.UptoRequirements{
			{
				Scheme:            x402.UptoScheme,
				Network:           "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
				Amount:            "1000000",
				Asset:             "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
				PayTo:             "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY",
				MaxTimeoutSeconds: 300,
			},
		},
	}
	raw, _ := json.Marshal(env)
	encoded := base64.StdEncoding.EncodeToString(raw)
	h := http.Header{}
	h.Set("payment-required", encoded)
	parsed, ok := ParseUptoChallenge(h, nil)
	if !ok {
		t.Fatal("expected ok")
	}
	if parsed == nil {
		t.Fatal("expected non-nil")
	}
	if parsed.Amount != "1000000" {
		t.Fatalf("amount = %q", parsed.Amount)
	}
}

func TestParseUptoChallengeFromBody(t *testing.T) {
	header := http.Header{}
	parsed, ok := ParseUptoChallenge(header, []byte(`{"x402Version":2,"resource":{"type":"","url":""},"accepts":[{"protocol":"x402","scheme":"upto","amount":"1000000"}]}`))
	if !ok {
		t.Fatal("expected ok")
	}
	if parsed == nil {
		t.Fatal("expected non-nil")
	}
	if parsed.Amount != "1000000" {
		t.Fatalf("amount = %q", parsed.Amount)
	}
	if parsed.Scheme != x402.UptoScheme {
		t.Fatalf("scheme = %q", parsed.Scheme)
	}
}

func TestParseUptoChallengeNoMatch(t *testing.T) {
	header := http.Header{}
	parsed, ok := ParseUptoChallenge(header, []byte(`{"x402Version":2,"resource":{"type":"","url":""},"accepts":[{"scheme":"exact","amount":"1000000"}]}`))
	if ok {
		t.Fatal("expected not ok for exact scheme")
	}
	if parsed != nil {
		t.Fatal("expected nil")
	}
}

func TestParseUptoChallengeInvalidBase64(t *testing.T) {
	h := http.Header{}
	h.Set("payment-required", "!!!invalid-base64")
	parsed, ok := ParseUptoChallenge(h, nil)
	if ok {
		t.Fatal("expected not ok")
	}
	if parsed != nil {
		t.Fatal("expected nil")
	}
}

func TestParseUptoChallengeEmpty(t *testing.T) {
	parsed, ok := ParseUptoChallenge(http.Header{}, nil)
	if ok {
		t.Fatal("expected not ok")
	}
	if parsed != nil {
		t.Fatal("expected nil")
	}
}

func TestParseUptoChallengeValidAfter(t *testing.T) {
	priv := testutil.NewPrivateKey()
	signer := testSigner{priv}
	req := uptoRequirements(priv.PublicKey())
	va := int64(1000)
	req.Extra.ValidAfter = &va
	payload, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err != nil {
		t.Fatalf("BuildUptoPayload: %v", err)
	}
	if payload.ValidAfter != 1000 {
		t.Fatalf("validAfter = %d", payload.ValidAfter)
	}
}

func TestBuildUptoPayloadAppendsDeclaredMemoAfterOpen(t *testing.T) {
	signer := testSigner{testutil.NewPrivateKey()}
	req := uptoRequirementsWithRoles(testutil.NewPrivateKey().PublicKey(), testutil.NewPrivateKey().PublicKey())
	req.Extra.Memo = "x402-upto:route-a"
	payload, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "", UptoBuildOptions{})
	if err != nil {
		t.Fatalf("BuildUptoPayload: %v", err)
	}
	tx, err := solanatx.DecodeTransactionBase64(payload.OpenTransaction)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	ixs := tx.Message.Instructions
	if len(ixs) != 2 {
		t.Fatalf("instructions = %d, want open + memo", len(ixs))
	}
	if got := tx.Message.AccountKeys[ixs[0].ProgramIDIndex]; !got.Equals(paymentchannels.ProgramPubkey()) {
		t.Fatalf("first instruction program = %s, want payment channels", got)
	}
	memo := ixs[1]
	if got := tx.Message.AccountKeys[memo.ProgramIDIndex].String(); got != paycore.MemoProgram {
		t.Fatalf("second instruction program = %s, want memo", got)
	}
	if len(memo.Accounts) != 0 {
		t.Fatalf("memo accounts = %d, want 0", len(memo.Accounts))
	}
	if string(memo.Data) != req.Extra.Memo {
		t.Fatalf("memo data = %q, want %q", memo.Data, req.Extra.Memo)
	}

	// The echoed accepted entry carries the memo the server matches against.
	header, err := EncodeUptoHeader(req, payload)
	if err != nil {
		t.Fatalf("EncodeUptoHeader: %v", err)
	}
	raw, _ := base64.StdEncoding.DecodeString(header)
	if !strings.Contains(string(raw), `"memo":"x402-upto:route-a"`) {
		t.Fatalf("accepted does not echo extra.memo: %s", raw)
	}
}

func TestBuildUptoPayloadWithoutMemoCarriesRandomNonceMemo(t *testing.T) {
	signer := testSigner{testutil.NewPrivateKey()}
	req := uptoRequirementsWithRoles(testutil.NewPrivateKey().PublicKey(), testutil.NewPrivateKey().PublicKey())
	payload, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "", UptoBuildOptions{})
	if err != nil {
		t.Fatalf("BuildUptoPayload: %v", err)
	}
	tx, err := solanatx.DecodeTransactionBase64(payload.OpenTransaction)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	// "Clients MUST include a Memo instruction containing either the value
	// of extra.memo (when present) or a random nonce (at least 16 bytes,
	// hex-encoded)".
	if len(tx.Message.Instructions) != 2 {
		t.Fatalf("instructions = %d, want open + nonce memo", len(tx.Message.Instructions))
	}
	nonce := tx.Message.Instructions[1].Data
	if decoded, err := hex.DecodeString(string(nonce)); err != nil || len(decoded) < 16 {
		t.Fatalf("memo %q is not a hex nonce of at least 16 bytes", nonce)
	}
	raw, _ := json.Marshal(req)
	if strings.Contains(string(raw), `"memo"`) {
		t.Fatalf("unset memo must be omitted: %s", raw)
	}
}

func TestBuildUptoPayloadRejectsOverlongMemo(t *testing.T) {
	signer := testSigner{testutil.NewPrivateKey()}
	req := uptoRequirementsWithRoles(testutil.NewPrivateKey().PublicKey(), testutil.NewPrivateKey().PublicKey())
	req.Extra.Memo = strings.Repeat("x", x402.MaxUptoOpenMemoBytes+1)
	if _, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "", UptoBuildOptions{}); err == nil {
		t.Fatal("expected an over-long memo to be rejected")
	}
}

func TestBuildUptoPayloadNegotiatesTheOpenVersion(t *testing.T) {
	signer := testSigner{testutil.NewPrivateKey()}
	req := uptoRequirementsWithRoles(testutil.NewPrivateKey().PublicKey(), testutil.NewPrivateKey().PublicKey())
	req.Extra.TransactionVersions = json.RawMessage(`[0,1]`)
	payload, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
	if err != nil {
		t.Fatalf("BuildUptoPayload: %v", err)
	}
	wire, _ := base64.StdEncoding.DecodeString(payload.OpenTransaction)
	tx, err := txv1.Decode(wire)
	if err != nil || tx.Message.Form != txv1.FormV1 {
		t.Fatalf("want a version-1 open where [0, 1] is advertised: %v", err)
	}
	if limit := tx.Message.Config.ComputeUnitLimit; limit == nil || *limit != 400_000 {
		t.Fatalf("version-1 open budget = %v, want the runtime default capped at 400000", limit)
	}

	zero := txv1.Version0
	req.Extra.TransactionVersions = json.RawMessage(`[1]`)
	_, err = BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{MaxTransactionVersion: &zero})
	if x402.UptoReasonOf(err) != x402.UptoRejectUnsupportedVersion {
		t.Fatalf("error = %v, want unsupported version", err)
	}
}

func TestBuildUptoPayloadRefusesAnUnusableChallenge(t *testing.T) {
	signer := testSigner{testutil.NewPrivateKey()}
	for name, mutate := range map[string]func(*x402.UptoRequirements){
		"memo over 256 bytes":        func(r *x402.UptoRequirements) { r.Extra.Memo = strings.Repeat("x", 257) },
		"missing feePayer":           func(r *x402.UptoRequirements) { r.Extra.FeePayer = "" },
		"missing receiverAuthorizer": func(r *x402.UptoRequirements) { r.Extra.ReceiverAuthorizer = "" },
		"zero withdrawDelay":         func(r *x402.UptoRequirements) { r.Extra.WithdrawDelay = 0 },
	} {
		req := uptoRequirementsWithRoles(testutil.NewPrivateKey().PublicKey(), testutil.NewPrivateKey().PublicKey())
		mutate(req)
		_, err := BuildUptoPayload(context.Background(), signer, req, 4102444800, "n-1", UptoBuildOptions{})
		if x402.UptoReasonOf(err) != x402.UptoRejectInvalidChallenge {
			t.Fatalf("%s: error = %v, want invalid challenge", name, err)
		}
	}
}
