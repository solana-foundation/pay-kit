package server

import (
	"bytes"
	"context"
	"testing"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

const (
	sessionTestRecipient = "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY"
	sessionMethodSecret  = "session-method-secret"
	sessionTestSlot      = 250_000_000
)

func newTestSession(t *testing.T, mutate func(*SessionOptions)) *Session {
	t.Helper()
	fake := testutil.NewFakeRPC()
	fake.Slot = sessionTestSlot
	options := SessionOptions{
		Recipient: sessionTestRecipient, Amount: 100, Currency: "USDC", Decimals: 6,
		Network: "localnet", SecretKey: sessionMethodSecret, Realm: "api.test", RPC: fake,
	}
	if mutate != nil {
		mutate(&options)
	}
	session, err := NewSession(options)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(session.Shutdown)
	return session
}

func TestNewSessionRequiresFundingVerificationInputs(t *testing.T) {
	base := SessionOptions{
		Recipient: sessionTestRecipient, Amount: 100, Currency: "USDC", Network: "devnet",
		SecretKey: sessionMethodSecret, RPC: testutil.NewFakeRPC(),
	}
	cases := map[string]func(*SessionOptions){
		"no amount":              func(o *SessionOptions) { o.Amount = 0 },
		"no RPC":                 func(o *SessionOptions) { o.RPC = nil },
		"operator without key":   func(o *SessionOptions) { o.VoucherSigner = intents.SessionVoucherSignerOperator },
		"sponsor without signer": func(o *SessionOptions) { o.SponsorFees = true },
		"bad recipient":          func(o *SessionOptions) { o.Recipient = "nope" },
	}
	for name, mutate := range cases {
		options := base
		mutate(&options)
		if _, err := NewSession(options); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewSession(base); err != nil {
		t.Fatalf("positive control: %v", err)
	}
}

func TestSessionChallengeCarriesTheOpenContext(t *testing.T) {
	session := newTestSession(t, func(o *SessionOptions) { o.Network = "devnet" })
	challenge, err := session.Challenge(context.Background(), SessionChallengeOptions{Amount: "250"})
	if err != nil {
		t.Fatal(err)
	}
	var request intents.SessionRequest
	if err := challenge.Request.Decode(&request); err != nil {
		t.Fatal(err)
	}
	details := request.MethodDetails
	if request.Amount != "250" || request.Currency != paycore.USDCDevnetMint ||
		details.RecentBlockhash == nil || details.RecentSlot == nil || uint64(*details.RecentSlot) != sessionTestSlot ||
		details.ChannelProgram != paymentchannels.ProgramID || details.GracePeriodSeconds == nil {
		t.Fatalf("request = %+v details = %+v", request, details)
	}
	if _, err := session.Challenge(context.Background(), SessionChallengeOptions{Amount: "-1"}); err == nil {
		t.Fatal("a non-decimal amount was accepted")
	}
}

// channelAccount is the confirmed account the program writes for params.
func channelAccount(t *testing.T, params paymentchannels.OpenChannelParams) *rpc.Account {
	t.Helper()
	_, bump, err := paymentchannels.FindChannelPDA(params.Payer, params.Payee, params.Mint, params.AuthorizedSigner, params.Salt, params.OpenSlot)
	if err != nil {
		t.Fatal(err)
	}
	channel := pcgen.Channel{
		Discriminator: channelAccountDiscriminator, Version: 1, Bump: bump, Salt: params.Salt,
		Deposit: params.Deposit, GracePeriod: params.GracePeriod, DistributionHash: sessionDistributionHash(nil),
		Payer: params.Payer, Payee: params.Payee, AuthorizedSigner: params.AuthorizedSigner, Mint: params.Mint,
		RentPayer: params.RentPayer, OpenSlot: params.OpenSlot,
	}
	var buf bytes.Buffer
	if err := channel.MarshalWithEncoder(bin.NewBorshEncoder(&buf)); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, channelAccountV1SizeBytes)
	copy(data, buf.Bytes())
	return &rpc.Account{Owner: paymentchannels.ProgramPubkey(), Data: rpc.DataBytesOrJSONFromBytes(data)}
}

func credentialFor(t *testing.T, challenge core.PaymentChallenge, action intents.SessionAction) core.PaymentCredential {
	t.Helper()
	credential, err := core.NewPaymentCredential(challenge.ToEcho(), action)
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

// TestSessionLifecycleEndToEnd drives a client-built open, a voucher and a
// close with settlement through VerifyCredential over the fake RPC.
func TestSessionLifecycleEndToEnd(t *testing.T) {
	ctx := context.Background()
	fake := testutil.NewFakeRPC()
	fake.Slot = sessionTestSlot
	merchant := newKey(t)
	session := newTestSession(t, func(o *SessionOptions) {
		o.Network, o.RPC, o.Signer = "devnet", fake, keySigner{merchant}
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
		client.OpenBlockhashFromClientCluster(fake.Blockhash), client.ClientSignedOpen(1000), client.PaymentChannelSessionOpenOptions{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	open := opened.Action.Open
	channel := solana.MustPublicKeyFromBase58(open.ChannelID)
	fake.Accounts[channel.String()] = channelAccount(t, paymentchannels.OpenChannelParams{
		Payer: payer.PublicKey(), RentPayer: payer.PublicKey(), Payee: solana.MustPublicKeyFromBase58(sessionTestRecipient),
		Mint: solana.MustPublicKeyFromBase58(paycore.USDCDevnetMint), AuthorizedSigner: sessionKey.PublicKey(),
		Salt: uint64(open.Salt), OpenSlot: uint64(open.OpenSlot), Deposit: 1000, GracePeriod: open.GracePeriodSeconds,
	})
	if _, err := session.VerifyCredential(ctx, credentialFor(t, challenge, opened.Action), SessionChallengeOptions{}, ""); err != nil {
		t.Fatalf("verify open: %v", err)
	}
	if len(fake.Sent) != 1 {
		t.Fatalf("broadcast %d transactions, want the open", len(fake.Sent))
	}
	voucher, err := opened.Session.VoucherAction(100)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := session.VerifyCredential(ctx, credentialFor(t, challenge, voucher), SessionChallengeOptions{}, "")
	if err != nil || verified.Receipt.Reference != open.ChannelID+":100" || verified.Outcome != SessionOutcomeApplied {
		t.Fatalf("voucher: %v %+v", err, verified)
	}
	if _, err := session.VerifyCredential(ctx, credentialFor(t, challenge, voucher), SessionChallengeOptions{}, ""); err == nil {
		t.Fatal("a replayed voucher was accepted")
	}
	closing, err := opened.Session.CloseAction(100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.VerifyCredential(ctx, credentialFor(t, challenge, closing), SessionChallengeOptions{}, ""); err != nil {
		t.Fatalf("close: %v", err)
	}
	state, _ := session.Core().Store().GetChannel(ctx, open.ChannelID)
	if state == nil || !state.Sealed || state.SettledSignature == nil || state.Cumulative != 200 || len(fake.Sent) != 2 {
		t.Fatalf("after close: %+v sent=%d", state, len(fake.Sent))
	}
}

func TestVerifyCredentialRefusesForeignChallenges(t *testing.T) {
	ctx := context.Background()
	session := newTestSession(t, nil)
	challenge, err := session.Challenge(ctx, SessionChallengeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	action := intents.NewCloseAction(intents.ClosePayload{ChannelID: sessionTestRecipient})
	forged := credentialFor(t, challenge, action)
	forged.Challenge.ID = "forged"
	if _, err := session.VerifyCredential(ctx, forged, SessionChallengeOptions{}, ""); err == nil {
		t.Fatal("a challenge this server did not issue was accepted")
	}
	other := newTestSession(t, func(o *SessionOptions) { o.Realm = "other.test" })
	otherChallenge, err := other.Challenge(ctx, SessionChallengeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.VerifyCredential(ctx, credentialFor(t, otherChallenge, action), SessionChallengeOptions{}, ""); err == nil {
		t.Fatal("a challenge for another realm was accepted")
	}
}
