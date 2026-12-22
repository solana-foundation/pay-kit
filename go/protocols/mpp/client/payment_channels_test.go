package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

const (
	testBlockhash  = "EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N"
	testRecentSlot = 250_000_000
)

func ptr[T any](value T) *T { return &value }

// testSessionRequest is a valid client-signed devnet USDC challenge.
func testSessionRequest(recipient solana.PublicKey) intents.SessionRequest {
	slot := intents.DecimalU64(testRecentSlot)
	signer := intents.SessionVoucherSignerClient
	return intents.SessionRequest{
		Amount:           "25",
		Currency:         "USDC",
		Recipient:        recipient.String(),
		MinimumDeposit:   ptr("100"),
		SuggestedDeposit: ptr("1000"),
		MethodDetails: intents.SessionMethodDetails{
			Network:            "devnet",
			ChannelProgram:     paymentchannels.ProgramID,
			RecentBlockhash:    ptr(testBlockhash),
			RecentSlot:         &slot,
			Decimals:           ptr(uint8(6)),
			TokenProgram:       ptr(paycore.TokenProgram),
			VoucherSigner:      &signer,
			GracePeriodSeconds: ptr(uint32(900)),
		},
	}
}

// blockhashRPC answers isBlockhashValid with live, or fails with err.
type blockhashRPC struct {
	live bool
	err  error
}

func (r blockhashRPC) IsBlockhashValid(context.Context, solana.Hash, rpc.CommitmentType) (*rpc.IsValidBlockhashResult, error) {
	if r.err != nil {
		return nil, r.err
	}
	return &rpc.IsValidBlockhashResult{Value: r.live}, nil
}

func provenBlockhash() OpenBlockhash {
	return OpenBlockhashFromClientCluster(solana.MustHashFromBase58(testBlockhash))
}

func isInvalidChallenge(err error) bool {
	var sdkErr *core.Error
	return errors.As(err, &sdkErr) && sdkErr.Code == core.ErrCodeInvalidChallenge
}

func openFor(t *testing.T, request intents.SessionRequest, payer, session solana.PrivateKey, authorization SessionOpenAuthorization, options PaymentChannelSessionOpenOptions) (PaymentChannelSessionOpen, error) {
	t.Helper()
	return CreatePaymentChannelSessionOpener(request, payer, session, provenBlockhash(), authorization, options)
}

func TestVerifyOpenBlockhash(t *testing.T) {
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	got, err := VerifyOpenBlockhash(context.Background(), blockhashRPC{live: true}, request)
	if err != nil || got.Hash().String() != testBlockhash {
		t.Fatalf("live blockhash: %v %v", got.Hash(), err)
	}
	if _, err := VerifyOpenBlockhash(context.Background(), blockhashRPC{live: false}, request); !isInvalidChallenge(err) {
		t.Fatalf("a blockhash the cluster does not know must be an invalid challenge: %v", err)
	}
	if _, err := VerifyOpenBlockhash(context.Background(), blockhashRPC{err: errors.New("down")}, request); err == nil {
		t.Fatal("an unreachable RPC must not prove the blockhash")
	}
	missing := request
	missing.MethodDetails.RecentBlockhash = nil
	if _, err := VerifyOpenBlockhash(context.Background(), blockhashRPC{live: true}, missing); !isInvalidChallenge(err) {
		t.Fatalf("a missing recentBlockhash must be an invalid challenge: %v", err)
	}
	malformed := request
	malformed.MethodDetails.RecentBlockhash = ptr("not-a-hash")
	if _, err := VerifyOpenBlockhash(context.Background(), blockhashRPC{live: true}, malformed); !isInvalidChallenge(err) {
		t.Fatalf("a malformed recentBlockhash must be an invalid challenge: %v", err)
	}
}

// TestOpenerNegotiatesTheOpenVersion: the opener builds the highest
// advertised version the payer's signer signs, and refuses with
// unsupported-version when there is none, before signing anything.
func TestOpenerNegotiatesTheOpenVersion(t *testing.T) {
	v0, v1 := paycore.TxVersionV0, paycore.TxVersionV1
	cases := []struct {
		name       string
		advertised *[]paycore.TxVersion
		max        *paycore.TxVersion
		version    txv1.Version
		refused    bool
	}{
		{"absent is version 0", nil, nil, txv1.V0, false},
		{"both builds version 1", &[]paycore.TxVersion{v0, v1}, nil, txv1.V1, false},
		{"version 1 only", &[]paycore.TxVersion{v1}, nil, txv1.V1, false},
		{"signer capped at 0", &[]paycore.TxVersion{v0, v1}, &v0, txv1.V0, false},
		{"empty advertisement", &[]paycore.TxVersion{}, nil, 0, true},
		{"signer cannot sign", &[]paycore.TxVersion{v1}, &v0, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
			request.MethodDetails.TransactionVersions = tc.advertised
			options := PaymentChannelSessionOpenOptions{}
			options.Open.MaxTransactionVersion = tc.max
			opened, err := openFor(t, request, testutil.NewPrivateKey(), testutil.NewPrivateKey(), ClientSignedOpen(1000), options)
			if tc.refused {
				var sdkErr *paycore.Error
				if !errors.As(err, &sdkErr) || sdkErr.Code != paycore.ErrCodeUnsupportedTxVersion {
					t.Fatalf("err = %v, want %s", err, paycore.ErrCodeUnsupportedTxVersion)
				}
				return
			}
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			tx, err := txv1.DecodeBase64(opened.Action.Open.Transaction)
			if err != nil || tx.Message.PolicyVersion() != tc.version {
				t.Fatalf("built %v, want version %d", err, tc.version)
			}
		})
	}
}

// TestOpenerRefusesOutOfSpecChallenges: each challenge edit is refused as an
// invalid challenge before anything is signed; the unedited challenge (the
// positive control) opens.
func TestOpenerRefusesOutOfSpecChallenges(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	operator := ptr(testutil.NewPrivateKey().PublicKey().String())
	operatorSigner := intents.SessionVoucherSignerOperator
	proof := &intents.SessionAuthentication{Type: intents.SessionAuthenticationProof}
	edits := map[string]func(*intents.SessionRequest){
		"unknown network":         func(r *intents.SessionRequest) { r.MethodDetails.Network = "testnet" },
		"missing decimals":        func(r *intents.SessionRequest) { r.MethodDetails.Decimals = nil },
		"decimals over 9":         func(r *intents.SessionRequest) { r.MethodDetails.Decimals = ptr(uint8(10)) },
		"system token program":    func(r *intents.SessionRequest) { r.MethodDetails.TokenProgram = ptr(paycore.SystemProgram) },
		"zero grace period":       func(r *intents.SessionRequest) { r.MethodDetails.GracePeriodSeconds = ptr(uint32(0)) },
		"missing grace period":    func(r *intents.SessionRequest) { r.MethodDetails.GracePeriodSeconds = nil },
		"unknown channel program": func(r *intents.SessionRequest) { r.MethodDetails.ChannelProgram = paycore.SystemProgram },
		"unknown ABI version":     func(r *intents.SessionRequest) { r.MethodDetails.ChannelVersion = ptr(uint8(3)) },
		"hooks without version":   func(r *intents.SessionRequest) { r.MethodDetails.ChannelHooks = &paymentchannels.ChannelHooks{} },
		"V2 on mainnet": func(r *intents.SessionRequest) {
			r.MethodDetails.Network = "mainnet"
			r.MethodDetails.ChannelVersion = ptr(paymentchannels.ChannelVersion2)
		},
		"native SOL":           func(r *intents.SessionRequest) { r.Currency = "sol" },
		"missing recentSlot":   func(r *intents.SessionRequest) { r.MethodDetails.RecentSlot = nil },
		"feePayer without key": func(r *intents.SessionRequest) { r.MethodDetails.FeePayer = ptr(true) },
		"operator without key": func(r *intents.SessionRequest) { r.MethodDetails.VoucherSigner = &operatorSigner },
		"unauthorized operator": func(r *intents.SessionRequest) {
			r.MethodDetails.VoucherSigner, r.MethodDetails.Operator = &operatorSigner, operator
		},
		"malformed recipient": func(r *intents.SessionRequest) { r.Recipient = "nope" },
	}
	base := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	options := PaymentChannelSessionOpenOptions{Authentication: proof}
	if _, err := openFor(t, base, payer, session, ClientSignedOpen(1000), options); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
			edit(&request)
			if _, err := openFor(t, request, payer, session, ClientSignedOpen(1000), options); !isInvalidChallenge(err) {
				t.Fatalf("err = %v, want an invalid challenge", err)
			}
		})
	}
}

func TestOpenerBuildsHookedV2Channels(t *testing.T) {
	hookProgram := testutil.NewPrivateKey().PublicKey().String()
	hooks := paymentchannels.ChannelHooks{PreFund: &paymentchannels.HookDescriptor{
		ProgramID:  hookProgram,
		Entrypoint: [paymentchannels.HookEntrypointSize]byte{1, 2, 3, 4, 5, 6, 7, 8},
		Accounts:   []paymentchannels.HookAccount{{Address: testutil.NewPrivateKey().PublicKey().String(), Writable: true}},
	}}
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	request.MethodDetails.ChannelVersion = ptr(paymentchannels.ChannelVersion2)
	request.MethodDetails.ChannelHooks = &hooks
	opened, err := openFor(t, request, testutil.NewPrivateKey(), testutil.NewPrivateKey(), ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{})
	if err != nil {
		t.Fatalf("hooked open: %v", err)
	}
	tx, open := decodeOpen(t, opened.Action)
	if open.Data[0] != paymentchannels.OpenWithHooksDiscriminator {
		t.Fatalf("discriminator = %d, want openWithHooks", open.Data[0])
	}
	// The V1 accounts, then the preFund bundle: target, callback
	// authority and the one extra account.
	if len(open.Accounts) != 14+3 || tx.Message.AccountKeys[open.Accounts[14]].String() != hookProgram {
		t.Fatalf("accounts = %d, want the 14 V1 accounts and the preFund bundle", len(open.Accounts))
	}

	request.MethodDetails.ChannelVersion = nil
	if _, err := openFor(t, request, testutil.NewPrivateKey(), testutil.NewPrivateKey(), ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{}); !isInvalidChallenge(err) {
		t.Fatalf("hooks without version 2: err = %v, want an invalid challenge", err)
	}
	request.MethodDetails.ChannelVersion = ptr(uint8(3))
	if _, err := openFor(t, request, testutil.NewPrivateKey(), testutil.NewPrivateKey(), ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{}); !isInvalidChallenge(err) {
		t.Fatalf("version 3: err = %v, want an invalid challenge", err)
	}
}

// decodeOpen decodes the open action's transaction and its single
// instruction.
func decodeOpen(t *testing.T, action intents.SessionAction) (*solana.Transaction, solana.CompiledInstruction) {
	t.Helper()
	if action.Open == nil {
		t.Fatal("not an open action")
	}
	tx, err := solanatx.DecodeTransactionBase64(action.Open.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	if len(tx.Message.Instructions) != 1 {
		t.Fatalf("open carries %d instructions, want the bare open", len(tx.Message.Instructions))
	}
	return tx, tx.Message.Instructions[0]
}

func TestOpenerBuildsTheClientPaidOpen(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	recipient, coRecipient := testutil.NewPrivateKey().PublicKey(), testutil.NewPrivateKey().PublicKey()
	request := testSessionRequest(recipient)
	request.MethodDetails.DistributionSplits = []intents.SessionSplit{{Recipient: coRecipient.String(), ShareBps: 250}}
	opened, err := openFor(t, request, payer, session, ClientSignedOpen(1000),
		PaymentChannelSessionOpenOptions{Open: PaymentChannelOpenOptions{Salt: ptr(uint64(7))}})
	if err != nil {
		t.Fatal(err)
	}
	payload := opened.Action.Open
	mint := solana.MustPublicKeyFromBase58(paycore.USDCDevnetMint)
	channel, _, err := paymentchannels.FindChannelPDA(payer.PublicKey(), recipient, mint, session.PublicKey(), 7, testRecentSlot)
	if err != nil {
		t.Fatal(err)
	}
	if payload.ChannelID != channel.String() || opened.Session.ChannelID() != channel {
		t.Fatalf("channel %s, want %s", payload.ChannelID, channel)
	}
	if payload.Payer != payer.PublicKey().String() || payload.Payee != recipient.String() ||
		payload.Mint != mint.String() || payload.AuthorizedSigner != session.PublicKey().String() ||
		payload.DepositAmount != "1000" || payload.Salt != 7 || payload.OpenSlot != testRecentSlot ||
		payload.GracePeriodSeconds != 900 || len(payload.DistributionSplits) != 1 ||
		payload.DistributionSplits[0].ShareBps != 250 {
		t.Fatalf("open payload = %+v", payload)
	}
	tx, ix := decodeOpen(t, opened.Action)
	if tx.Message.AccountKeys[0] != payer.PublicKey() || tx.Message.RecentBlockhash.String() != testBlockhash {
		t.Fatalf("fee payer %s blockhash %s", tx.Message.AccountKeys[0], tx.Message.RecentBlockhash)
	}
	if tx.Message.AccountKeys[ix.ProgramIDIndex].String() != paymentchannels.ProgramID || ix.Data[0] != paymentchannels.OpenDiscriminator {
		t.Fatal("the instruction is not the payment-channels open")
	}
	if err := solanatx.VerifyClientSignatures(tx, nil); err != nil {
		t.Fatalf("the payer's signature does not verify: %v", err)
	}
	// The open action survives the strict wire decoder.
	raw, err := json.Marshal(opened.Action)
	if err != nil {
		t.Fatal(err)
	}
	var decoded intents.SessionAction
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded.Open == nil {
		t.Fatalf("open action does not decode: %v", err)
	}
}

// TestSponsoredOpenLeavesTheFeePayerSlot: feePayer=true makes feePayerKey
// the fee payer and rent payer, its slot left empty for the server.
func TestSponsoredOpenLeavesTheFeePayerSlot(t *testing.T) {
	payer, session, sponsor := testutil.NewPrivateKey(), testutil.NewPrivateKey(), testutil.NewPrivateKey().PublicKey()
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	request.MethodDetails.FeePayer = ptr(true)
	request.MethodDetails.FeePayerKey = ptr(sponsor.String())
	opened, err := openFor(t, request, payer, session, ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tx, ix := decodeOpen(t, opened.Action)
	if tx.Message.AccountKeys[0] != sponsor {
		t.Fatalf("fee payer = %s, want the sponsor", tx.Message.AccountKeys[0])
	}
	if !tx.Signatures[0].IsZero() {
		t.Fatal("the sponsor's slot must be left empty")
	}
	if err := solanatx.VerifyClientSignatures(tx, &sponsor); err != nil {
		t.Fatalf("payer signature: %v", err)
	}
	// Accounts: payer, rentPayer, ...
	if tx.Message.AccountKeys[ix.Accounts[1]] != sponsor {
		t.Fatalf("rent payer = %s, want the sponsor", tx.Message.AccountKeys[ix.Accounts[1]])
	}
}

func TestOpenerUsesTheChallengeTokenProgram(t *testing.T) {
	payer := testutil.NewPrivateKey()
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	request.MethodDetails.TokenProgram = ptr(paycore.Token2022Program)
	opened, err := openFor(t, request, payer, testutil.NewPrivateKey(), ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if opened.Open.TokenProgram.String() != paycore.Token2022Program {
		t.Fatalf("token program = %s", opened.Open.TokenProgram)
	}
	payerToken, err := solanatx.FindAssociatedTokenAddressWithProgram(payer.PublicKey(), opened.Open.Mint, opened.Open.TokenProgram)
	if err != nil {
		t.Fatal(err)
	}
	tx, _ := decodeOpen(t, opened.Action)
	found := false
	for _, key := range tx.Message.AccountKeys {
		found = found || key == payerToken
	}
	if !found {
		t.Fatal("the open does not use the Token-2022 payer account")
	}
}

// TestTheDepositIsTheCallers: the challenge's suggestedDeposit is never
// used; the authorized deposit must be positive and meet minimumDeposit.
func TestTheDepositIsTheCallers(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	opened, err := openFor(t, request, payer, session, ClientSignedOpen(250), PaymentChannelSessionOpenOptions{})
	if err != nil || opened.Action.Open.DepositAmount != "250" {
		t.Fatalf("deposit: %v", err)
	}
	for name, authorization := range map[string]SessionOpenAuthorization{
		"below minimum": ClientSignedOpen(99),
		"zero":          ClientSignedOpen(0),
		"zero value":    {},
	} {
		if _, err := openFor(t, request, payer, session, authorization, PaymentChannelSessionOpenOptions{}); err == nil {
			t.Fatalf("%s deposit must be refused", name)
		}
	}
}

func TestGracePeriodIsBoundedByTheAuthorization(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	bounded, err := ClientSignedOpen(1000).WithMaxGracePeriod(899)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openFor(t, request, payer, session, bounded, PaymentChannelSessionOpenOptions{}); err == nil {
		t.Fatal("a grace period over the authorized maximum must be refused")
	}
	shorter := PaymentChannelSessionOpenOptions{Open: PaymentChannelOpenOptions{GracePeriodSeconds: ptr(uint32(600))}}
	opened, err := openFor(t, request, payer, session, bounded, shorter)
	if err != nil || opened.Action.Open.GracePeriodSeconds != 600 {
		t.Fatalf("override: %v", err)
	}
	if _, err := ClientSignedOpen(1).WithMaxGracePeriod(0); err == nil {
		t.Fatal("a zero ceiling must be refused")
	}
}

func TestOpenSlotOverrideMayOnlyBeEarlier(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	earlier := PaymentChannelSessionOpenOptions{Open: PaymentChannelOpenOptions{OpenSlot: ptr(uint64(testRecentSlot - 10))}}
	opened, err := openFor(t, request, payer, session, ClientSignedOpen(1000), earlier)
	if err != nil || opened.Action.Open.OpenSlot != testRecentSlot-10 {
		t.Fatalf("earlier openSlot: %v", err)
	}
	later := PaymentChannelSessionOpenOptions{Open: PaymentChannelOpenOptions{OpenSlot: ptr(uint64(testRecentSlot + 1))}}
	if _, err := openFor(t, request, payer, session, ClientSignedOpen(1000), later); err == nil {
		t.Fatal("an openSlot ahead of recentSlot must be refused")
	}
}

func TestApprovedPayoutMustMatch(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	approved, err := SessionPayoutFromRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	options := PaymentChannelSessionOpenOptions{Open: PaymentChannelOpenOptions{ApprovedPayout: &approved}}
	if _, err := openFor(t, request, payer, session, ClientSignedOpen(1000), options); err != nil {
		t.Fatalf("approved payout: %v", err)
	}
	request.MethodDetails.DistributionSplits = []intents.SessionSplit{{Recipient: testutil.NewPrivateKey().PublicKey().String(), ShareBps: 1}}
	if _, err := openFor(t, request, payer, session, ClientSignedOpen(1000), options); err == nil {
		t.Fatal("a split nobody approved must be refused")
	}
}

func TestOperatorSignedOpen(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	operator := testutil.NewPrivateKey().PublicKey()
	signer := intents.SessionVoucherSignerOperator
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	request.MethodDetails.VoucherSigner = &signer
	request.MethodDetails.Operator = ptr(operator.String())
	proof := intents.SessionAuthentication{Type: intents.SessionAuthenticationProof, ChallengeID: "c", Payer: payer.PublicKey().String()}

	if _, err := openFor(t, request, payer, session, OperatorSignedOpen(1000, operator), PaymentChannelSessionOpenOptions{}); err == nil {
		t.Fatal("an operator open without the payer's proof must be refused")
	}
	other := OperatorSignedOpen(1000, testutil.NewPrivateKey().PublicKey())
	if _, err := openFor(t, request, payer, session, other, PaymentChannelSessionOpenOptions{Authentication: &proof}); !isInvalidChallenge(err) {
		t.Fatalf("another operator must be refused: %v", err)
	}
	opened, err := openFor(t, request, payer, session, OperatorSignedOpen(1000, operator), PaymentChannelSessionOpenOptions{Authentication: &proof})
	if err != nil {
		t.Fatal(err)
	}
	if opened.Action.Open.AuthorizedSigner != operator.String() || opened.Action.Open.Authentication == nil {
		t.Fatalf("operator open = %+v", opened.Action.Open)
	}
}

func TestIdleTimeoutMustBeOffered(t *testing.T) {
	payer, session := testutil.NewPrivateKey(), testutil.NewPrivateKey()
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	request.MethodDetails.IdleTimeoutOptionsSeconds = []uint32{60, 300}
	opened, err := openFor(t, request, payer, session, ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{IdleTimeoutSeconds: ptr(uint32(300))})
	if err != nil || *opened.Action.Open.IdleTimeoutSeconds != 300 {
		t.Fatalf("offered timeout: %v", err)
	}
	if _, err := openFor(t, request, payer, session, ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{IdleTimeoutSeconds: ptr(uint32(120))}); err == nil {
		t.Fatal("a timeout the server did not offer must be refused")
	}
}

func TestOpenRefusesAnUnprovenBlockhash(t *testing.T) {
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	_, err := CreatePaymentChannelSessionOpener(request, testutil.NewPrivateKey(), testutil.NewPrivateKey(),
		OpenBlockhash{}, ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{})
	if err == nil {
		t.Fatal("a zero blockhash must be refused")
	}
}

func TestBuildTopUpTransaction(t *testing.T) {
	payer := testutil.NewPrivateKey()
	opened, err := openFor(t, testSessionRequest(testutil.NewPrivateKey().PublicKey()), payer, testutil.NewPrivateKey(), ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := opened.Open.BuildTopUpTransaction(payer, payer.PublicKey(), provenBlockhash(), 500)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := solanatx.DecodeTransactionBase64(encoded)
	if err != nil {
		t.Fatal(err)
	}
	ix := tx.Message.Instructions[0]
	if len(tx.Message.Instructions) != 1 || ix.Data[0] != paymentchannels.TopUpDiscriminator {
		t.Fatal("not a bare topUp")
	}
	if err := solanatx.VerifyClientSignatures(tx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := opened.Open.BuildTopUpTransaction(payer, payer.PublicKey(), provenBlockhash(), 0); err == nil {
		t.Fatal("a zero top-up must be refused")
	}
	if _, err := opened.Open.BuildTopUpTransaction(testutil.NewPrivateKey(), payer.PublicKey(), provenBlockhash(), 5); err == nil {
		t.Fatal("a top-up signed by another key must be refused")
	}
}

func TestNewEphemeralSessionSignerGeneratesDistinctKeys(t *testing.T) {
	first, err := NewEphemeralSessionSigner()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewEphemeralSessionSigner()
	if err != nil {
		t.Fatal(err)
	}
	if first.PublicKey() == second.PublicKey() {
		t.Fatal("ephemeral signers must differ")
	}
}

func TestOpenerBuildsVersionOneWhenAdvertised(t *testing.T) {
	request := testSessionRequest(testutil.NewPrivateKey().PublicKey())
	request.MethodDetails.TransactionVersions = &[]paycore.TxVersion{paycore.TxVersionV0, paycore.TxVersionV1}
	payer := testutil.NewPrivateKey()
	opened, err := openFor(t, request, payer, testutil.NewPrivateKey(), ClientSignedOpen(1000), PaymentChannelSessionOpenOptions{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	wire, err := base64.StdEncoding.DecodeString(opened.Action.Open.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := txv1.Decode(wire)
	if err != nil {
		t.Fatalf("not a version 1 transaction: %v", err)
	}
	if tx.Message.Format != txv1.FormatV1 {
		t.Fatalf("format = %d, want version 1", tx.Message.Format)
	}
	config := tx.Message.Config
	if config.ComputeUnitLimit == nil || *config.ComputeUnitLimit != openComputeUnitLimit ||
		config.LoadedAccountsDataSizeLimit == nil || *config.LoadedAccountsDataSizeLimit != txv1.MaxLoadedAccountsDataSizeBytes {
		t.Fatalf("config = %+v", config)
	}
	if len(tx.Message.Instructions) != 1 {
		t.Fatalf("instructions = %d, want the open alone (no ComputeBudget)", len(tx.Message.Instructions))
	}
	if !tx.Signatures[0].Verify(payer.PublicKey(), tx.Message.SignedBytes()) {
		t.Fatal("the payer's signature does not cover the version 1 message")
	}
}
