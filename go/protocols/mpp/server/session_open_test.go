package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/programs/system"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

func TestOpenPreBroadcastAcceptsValidOpens(t *testing.T) {
	setups := map[string]func(*sessionFixture){
		"client-paid": nil,
		"sponsored":   func(fx *sessionFixture) { fx.sponsored() },
		"operator":    func(fx *sessionFixture) { fx.operatorMode() },
		"splits": func(fx *sessionFixture) {
			fx.config.Splits = []Split{{Recipient: newKey(t).PublicKey(), BPS: 250}}
		},
	}
	for name, setup := range setups {
		fx := newSessionFixture(t, setup)
		payload, _ := fx.validOpen(t)
		tx, err := fx.server().VerifyOpenPreBroadcast(&payload, fx.context())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fx.config.FeePayer != nil && tx.Tx.Signatures[0].IsZero() {
			t.Fatalf("%s: the sponsor did not co-sign", name)
		}
	}
}

// openCase mutates one field of a valid open; the server must refuse it
// with an error naming the broken rule.
type openCase struct {
	name   string
	setup  func(*sessionFixture)
	mutate func(t *testing.T, fx *sessionFixture, payload *intents.OpenPayload, params paymentchannels.OpenChannelParams)
	want   string
}

func TestOpenPreBroadcastRefusesCredentialDrift(t *testing.T) {
	cases := []openCase{
		{name: "zero deposit", want: "deposit must be greater than zero",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.DepositAmount = "0"
			}},
		{name: "below minimum", want: "below minimumDeposit",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.DepositAmount = "999"
			}},
		{name: "payee", want: "payee does not match",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.Payee = solana.SystemProgramID.String()
			}},
		{name: "mint", want: "mint does not match",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.Mint = solana.SystemProgramID.String()
			}},
		{name: "grace period", want: "gracePeriodSeconds does not match",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.GracePeriodSeconds = 60
			}},
		{name: "splits", want: "distributionSplits do not match",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.DistributionSplits = []intents.SessionSplit{{Recipient: solana.SystemProgramID.String(), ShareBps: 1}}
			}},
		{name: "channel not derived", want: "derived channel PDA",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.ChannelID = solana.SystemProgramID.String()
			}},
		{name: "off-curve signer", want: "on-curve",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.AuthorizedSigner = p.ChannelID
			}},
		{name: "open slot ahead", want: "ahead of the challenged recentSlot",
			mutate: func(_ *testing.T, fx *sessionFixture, _ *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				fx.recentSlot--
			}},
		{name: "open slot outside window", want: "freshness window",
			mutate: func(_ *testing.T, fx *sessionFixture, _ *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				fx.recentSlot += paymentchannels.OpenSlotWindow + 1
			}},
		{name: "idle timeout without options", want: "no options were advertised",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				seconds := uint32(60)
				p.IdleTimeoutSeconds = &seconds
			}},
		{name: "proof in client mode", want: "only valid when voucherSigner is operator",
			mutate: func(t *testing.T, fx *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				proof, _ := intents.SignSessionAuthentication(fixtureChallengeID, p.ChannelID, keySigner{fx.payer})
				p.Authentication = &proof
			}},
		{name: "sponsor as payer", want: "payer must differ from the sponsored fee payer",
			setup: func(fx *sessionFixture) { fx.sponsored(); fx.payer = fx.sponsor },
			mutate: func(*testing.T, *sessionFixture, *intents.OpenPayload, paymentchannels.OpenChannelParams) {
			}},
	}
	runOpenCases(t, cases)
}

func TestOpenPreBroadcastRefusesOperatorProofDrift(t *testing.T) {
	operator := func(fx *sessionFixture) { fx.operatorMode() }
	cases := []openCase{
		{name: "missing proof", setup: operator, want: "requires authentication",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.Authentication = nil
			}},
		{name: "other challenge", setup: operator, want: "challengeId does not match",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.Authentication.ChallengeID = "challenge-2"
			}},
		{name: "tampered proof", setup: operator, want: "invalid session authentication signature",
			mutate: func(_ *testing.T, _ *sessionFixture, p *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				p.Authentication.Signature = solana.Signature{}.String()
			}},
		{name: "signer not operator", setup: operator, want: "authorizedSigner to match the operator",
			mutate: func(_ *testing.T, fx *sessionFixture, _ *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				fx.config.Operator = newKey(t).PublicKey().String()
			}},
	}
	runOpenCases(t, cases)
}

func TestOpenPreBroadcastRefusesTransactionDrift(t *testing.T) {
	replace := func(build func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction) func(*testing.T, *sessionFixture, *intents.OpenPayload, paymentchannels.OpenChannelParams) {
		return func(t *testing.T, fx *sessionFixture, p *intents.OpenPayload, params paymentchannels.OpenChannelParams) {
			p.Transaction = encodeTx(t, build(t, fx, params))
		}
	}
	open := func(t *testing.T, params paymentchannels.OpenChannelParams) solana.Instruction {
		instruction, err := paymentchannels.BuildOpenInstruction(params)
		if err != nil {
			t.Fatal(err)
		}
		return instruction
	}
	cases := []openCase{
		{name: "wrong blockhash", want: "challenged recentBlockhash",
			mutate: func(_ *testing.T, fx *sessionFixture, _ *intents.OpenPayload, _ paymentchannels.OpenChannelParams) {
				fx.blockhash = solana.Hash{1}
			}},
		{name: "fee payer", want: "fee payer does not match",
			mutate: replace(func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction {
				stranger := newKey(t)
				return fx.signedTx(t, stranger.PublicKey(), []solana.Instruction{open(t, params)}, fx.payer, stranger)
			})},
		{name: "foreign instruction", want: "unexpected instruction",
			mutate: replace(func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction {
				drain := system.NewTransferInstruction(1, fx.payer.PublicKey(), newKey(t).PublicKey()).Build()
				return fx.signedTx(t, params.RentPayer, []solana.Instruction{open(t, params), drain}, fx.payer)
			})},
		{name: "duplicate open", want: "unexpected instruction",
			mutate: replace(func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction {
				return fx.signedTx(t, params.RentPayer, []solana.Instruction{open(t, params), open(t, params)}, fx.payer)
			})},
		{name: "deposit argument", want: "deposit does not match depositAmount",
			mutate: replace(func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction {
				params.Deposit = 2000
				return fx.signedTx(t, params.RentPayer, []solana.Instruction{open(t, params)}, fx.payer)
			})},
		{name: "escrow account swapped", want: "does not exactly match",
			mutate: replace(func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction {
				instruction := open(t, params)
				accounts := instruction.Accounts()
				accounts[7] = solana.Meta(newKey(t).PublicKey()).WRITE()
				data, _ := instruction.Data()
				return fx.signedTx(t, params.RentPayer, []solana.Instruction{solana.NewInstruction(params.ProgramID, accounts, data)}, fx.payer)
			})},
		{name: "writable mint", want: "privileges",
			mutate: replace(func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction {
				instruction := open(t, params)
				accounts := instruction.Accounts()
				accounts[3] = solana.Meta(params.Mint).WRITE()
				data, _ := instruction.Data()
				return fx.signedTx(t, params.RentPayer, []solana.Instruction{solana.NewInstruction(params.ProgramID, accounts, data)}, fx.payer)
			})},
		{name: "payer signature missing", want: "channel payer signature is missing",
			mutate: replace(func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction {
				return fx.signedTx(t, params.RentPayer, []solana.Instruction{open(t, params)})
			})},
		{name: "payer signature forged", want: "signature verification failed",
			mutate: replace(func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction {
				tx := fx.signedTx(t, params.RentPayer, []solana.Instruction{open(t, params)}, fx.payer)
				tx.Signatures[0][0] ^= 1
				return tx
			})},
		{name: "legacy message", want: "legacy transaction version is not accepted",
			mutate: replace(func(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams) *solana.Transaction {
				tx := fx.signedTx(t, params.RentPayer, []solana.Instruction{open(t, params)}, fx.payer)
				tx.Message.SetVersion(solana.MessageVersionLegacy)
				return tx
			})},
	}
	runOpenCases(t, cases)
}

// A well-formed version-1 open the server does not advertise is refused by
// version in TestOpenAdmitsVersionOneOnlyWhenAdvertised; here a version-0
// wire relabelled with the version-1 prefix does not decode at all.
func TestOpenRefusesVersionOneAndUndecodableTransactions(t *testing.T) {
	fx := newSessionFixture(t, nil)
	payload, _ := fx.validOpen(t)
	wire, _ := base64.StdEncoding.DecodeString(payload.Transaction)
	wire[0] = 0x81
	payload.Transaction = base64.StdEncoding.EncodeToString(wire)
	_, err := fx.server().VerifyOpenPreBroadcast(&payload, fx.context())
	requireRejected(t, "relabelled version 1", err, "invalid payload: decode open transaction")

	payload.Transaction = "not base64!"
	_, err = fx.server().VerifyOpenPreBroadcast(&payload, fx.context())
	requireRejected(t, "not base64", err, "invalid payload")
}

func runOpenCases(t *testing.T, cases []openCase) {
	t.Helper()
	for _, tc := range cases {
		fx := newSessionFixture(t, tc.setup)
		payload, params := fx.validOpen(t)
		tc.mutate(t, fx, &payload, params)
		_, err := fx.server().VerifyOpenPreBroadcast(&payload, fx.context())
		requireRejected(t, tc.name, err, tc.want)
	}
}

func TestProcessOpenFailsClosedAndReplaysIdempotently(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, nil)
	payload, _ := fx.validOpen(t)
	_, err := fx.server().ProcessOpen(ctx, &payload, fx.context())
	requireRejected(t, "no current-slot source", err, "current-slot source")

	fx.config.CurrentSlot = func(context.Context) (uint64, error) { return fx.recentSlot, nil }
	_, err = fx.server().ProcessOpen(ctx, &payload, fx.context())
	requireRejected(t, "no verifier", err, "requires a configured RPC verifier")

	verified := 0
	fx.config.VerifyOpenTx = func(context.Context, *intents.OpenPayload, SessionOpenContext) error {
		verified++
		return nil
	}
	server := fx.server()
	state, err := server.ProcessOpen(ctx, &payload, fx.context())
	if err != nil {
		t.Fatal(err)
	}
	if state.Deposit != 1000 || state.Payer != payload.Payer || state.OpeningChallengeID != fixtureChallengeID {
		t.Fatalf("state = %+v", state)
	}
	if _, err := server.ProcessOpen(ctx, &payload, fx.context()); err != nil || verified != 1 {
		t.Fatalf("replay: err=%v verified=%d (a replay must not re-broadcast)", err, verified)
	}
	other := fx.context()
	other.ChallengeID = "challenge-2"
	_, err = server.ProcessOpen(ctx, &payload, other)
	requireRejected(t, "replay for another challenge", err, "open replay does not match")

	fx.config.VerifyOpenTx = func(context.Context, *intents.OpenPayload, SessionOpenContext) error {
		return errors.New("boom")
	}
	fresh := newSessionFixture(t, func(f *sessionFixture) { f.config, f.recipient = fx.config, fx.recipient })
	freshPayload, _ := fresh.validOpen(t)
	_, err = fresh.server().ProcessOpen(ctx, &freshPayload, fresh.context())
	requireRejected(t, "verifier failure", err, "open tx verification failed")
}

// v1Open is a version-1 open of params with config, signed by the payer.
// With budgetInstruction it also carries a SetComputeUnitLimit instruction,
// which txv1's builder refuses to emit: the open is built with a stand-in
// program in its place, whose key is then swapped for ComputeBudget in the
// message bytes before the payer signs them.
func v1Open(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams, config txv1.Config, budgetInstruction bool) string {
	t.Helper()
	open, err := paymentchannels.BuildOpenInstruction(params)
	if err != nil {
		t.Fatal(err)
	}
	standIn := newKey(t).PublicKey()
	instructions := []solana.Instruction{open}
	if budgetInstruction {
		budget := solana.NewInstruction(standIn, nil, []byte{2, 0x40, 0x0d, 0x03, 0x00})
		instructions = []solana.Instruction{budget, open}
	}
	tx, err := txv1.BuildPartiallySigned(txv1.V1, params.RentPayer, instructions, fx.blockhash, config, fx.payer)
	if err != nil {
		t.Fatal(err)
	}
	if !budgetInstruction {
		return base64.StdEncoding.EncodeToString(tx.Bytes())
	}
	signatureBytes := 64 * len(tx.Signatures)
	message := append([]byte(nil), tx.Bytes()[:len(tx.Bytes())-signatureBytes]...)
	at := bytes.Index(message, standIn[:])
	if at < 0 {
		t.Fatal("stand-in program key not found in the message")
	}
	copy(message[at:], computeBudgetProgramID[:])
	wire := append([]byte(nil), message...)
	for _, key := range tx.Message.AccountKeys[:len(tx.Signatures)] {
		var signature solana.Signature
		if key.Equals(fx.payer.PublicKey()) {
			if signature, err = fx.payer.Sign(message); err != nil {
				t.Fatal(err)
			}
		}
		wire = append(wire, signature[:]...)
	}
	return base64.StdEncoding.EncodeToString(wire)
}

func TestOpenAdmitsVersionOneOnlyWhenAdvertised(t *testing.T) {
	limit, loaded := uint32(200_000), txv1.MaxLoadedAccountsDataSizeBytes
	fee := uint64(0)
	valid := txv1.V1ConfigFor(limit, 0)
	both := func(fx *sessionFixture) {
		fx.config.TransactionVersions = []paycore.TxVersion{paycore.TxVersionV0, paycore.TxVersionV1}
	}
	fx := newSessionFixture(t, both)
	payload, params := fx.validOpen(t)
	payload.Transaction = v1Open(t, fx, params, valid, false)
	session, err := fx.server().VerifyOpenPreBroadcast(&payload, fx.context())
	if err != nil || session.Version() != txv1.V1 {
		t.Fatalf("version 1 open: %v", err)
	}

	overFee := uint64(2_000_000)
	cases := map[string]struct {
		setup             func(*sessionFixture)
		config            txv1.Config
		budgetInstruction bool
		want              string
	}{
		"not advertised":      {nil, valid, false, "transaction version 1 is not accepted"},
		"budget instruction":  {both, valid, true, "unexpected instruction: open transaction: version 1 transactions must not contain ComputeBudget"},
		"missing unit limit":  {both, txv1.Config{PriorityFeeLamports: &fee, LoadedAccountsDataSizeLimit: &loaded}, false, "invalid payload: open transaction: version 1 transaction config must set computeUnitLimit"},
		"priority over cap":   {both, txv1.Config{PriorityFeeLamports: &overFee, ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimit: &loaded}, false, "compute unit price"},
		"loaded data not max": {both, txv1.Config{PriorityFeeLamports: &fee, ComputeUnitLimit: &limit}, false, "invalid payload: open transaction: version 1 loaded accounts data size"},
	}
	for name, tc := range cases {
		fx := newSessionFixture(t, tc.setup)
		payload, params := fx.validOpen(t)
		payload.Transaction = v1Open(t, fx, params, tc.config, tc.budgetInstruction)
		_, err := fx.server().VerifyOpenPreBroadcast(&payload, fx.context())
		requireRejected(t, name, err, tc.want)
	}
}
