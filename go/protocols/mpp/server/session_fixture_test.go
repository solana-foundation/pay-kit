package server

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// sessionFixture is one session server and the parties of a channel it
// accepts; every test mutates one field from a valid baseline.
type sessionFixture struct {
	payer, signer, sponsor, operator solana.PrivateKey
	recipient                        solana.PublicKey
	blockhash                        solana.Hash
	recentSlot                       uint64
	config                           SessionConfig
	store                            *MemoryChannelStore
}

const fixtureChallengeID = "challenge-1"

func newSessionFixture(t *testing.T, mutate func(*sessionFixture)) *sessionFixture {
	t.Helper()
	fx := &sessionFixture{
		payer: newKey(t), signer: newKey(t), sponsor: newKey(t), operator: newKey(t),
		recipient:  newKey(t).PublicKey(),
		blockhash:  solana.MustHashFromBase58("EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N"),
		recentSlot: 250_000_000,
		store:      NewMemoryChannelStore(),
	}
	minimum := uint64(1000)
	fx.config = SessionConfig{
		Recipient: fx.recipient.String(), Amount: 100, Currency: paycore.USDCDevnetMint, Decimals: 6,
		Network: "devnet", GracePeriodSeconds: 900, MinimumDeposit: &minimum,
	}
	if mutate != nil {
		mutate(fx)
	}
	return fx
}

func newKey(t *testing.T) solana.PrivateKey {
	t.Helper()
	key, err := solana.NewRandomPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (fx *sessionFixture) server() *SessionServer { return NewSessionServer(fx.config, fx.store) }

func (fx *sessionFixture) sponsored() {
	fx.config.FeePayer = keySigner{fx.sponsor}
}

func (fx *sessionFixture) operatorMode() {
	fx.config.VoucherSigner = intents.SessionVoucherSignerOperator
	fx.config.Operator = fx.operator.PublicKey().String()
	fx.config.OperatorSigner = keySigner{fx.operator}
}

func (fx *sessionFixture) context() SessionOpenContext {
	return SessionOpenContext{ChallengeID: fixtureChallengeID, RecentBlockhash: fx.blockhash.String(), RecentSlot: fx.recentSlot}
}

// keySigner adapts a private key to solanatx.Signer.
type keySigner struct{ key solana.PrivateKey }

func (s keySigner) PublicKey() solana.PublicKey                   { return s.key.PublicKey() }
func (s keySigner) Sign(payload []byte) (solana.Signature, error) { return s.key.Sign(payload) }

// openParams are the open the fixture's server accepts.
func (fx *sessionFixture) openParams(t *testing.T, deposit uint64) paymentchannels.OpenChannelParams {
	t.Helper()
	rentPayer := fx.payer.PublicKey()
	if fx.config.FeePayer != nil {
		rentPayer = fx.sponsor.PublicKey()
	}
	authorized := fx.signer.PublicKey()
	if fx.config.VoucherSigner == intents.SessionVoucherSignerOperator {
		authorized = fx.operator.PublicKey()
	}
	recipients := make([]paymentchannels.Distribution, 0, len(fx.config.Splits))
	for _, split := range fx.config.Splits {
		recipients = append(recipients, paymentchannels.Distribution{Recipient: split.Recipient, Bps: split.BPS})
	}
	return paymentchannels.OpenChannelParams{
		Payer: fx.payer.PublicKey(), RentPayer: rentPayer, Payee: fx.recipient,
		Mint: solana.MustPublicKeyFromBase58(paycore.USDCDevnetMint), AuthorizedSigner: authorized,
		Salt: 7, OpenSlot: fx.recentSlot, Deposit: deposit, GracePeriod: 900, Recipients: recipients,
		TokenProgram: solana.TokenProgramID, ProgramID: paymentchannels.ProgramPubkey(),
	}
}

// signedTx compiles instructions for feePayer and signs with the keys
// given; the slots of absent keys stay empty.
func (fx *sessionFixture) signedTx(t *testing.T, feePayer solana.PublicKey, instructions []solana.Instruction, keys ...solana.PrivateKey) *solana.Transaction {
	t.Helper()
	tx, err := solana.NewTransaction(instructions, fx.blockhash, solana.TransactionPayer(feePayer))
	if err != nil {
		t.Fatal(err)
	}
	tx.Message.SetVersion(solana.MessageVersionV0)
	message, err := tx.Message.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	tx.Signatures = make([]solana.Signature, tx.Message.Header.NumRequiredSignatures)
	for _, key := range keys {
		for index := range tx.Signatures {
			if tx.Message.AccountKeys[index].Equals(key.PublicKey()) {
				signature, err := key.Sign(message)
				if err != nil {
					t.Fatal(err)
				}
				tx.Signatures[index] = signature
			}
		}
	}
	return tx
}

func encodeTx(t *testing.T, tx *solana.Transaction) string {
	t.Helper()
	wire, err := tx.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(wire)
}

// openPayload is a valid open credential for params, carrying tx.
func (fx *sessionFixture) openPayload(t *testing.T, params paymentchannels.OpenChannelParams, tx *solana.Transaction) intents.OpenPayload {
	t.Helper()
	channel, _, err := paymentchannels.FindChannelPDA(params.Payer, params.Payee, params.Mint, params.AuthorizedSigner, params.Salt, params.OpenSlot)
	if err != nil {
		t.Fatal(err)
	}
	payload := intents.OpenPayload{
		ChannelID: channel.String(), Payer: params.Payer.String(), Payee: params.Payee.String(),
		Mint: params.Mint.String(), AuthorizedSigner: params.AuthorizedSigner.String(),
		Salt: intents.DecimalU64(params.Salt), DepositAmount: "1000", GracePeriodSeconds: params.GracePeriod,
		OpenSlot: intents.DecimalU64(params.OpenSlot), Transaction: encodeTx(t, tx),
	}
	for _, split := range params.Recipients {
		payload.DistributionSplits = append(payload.DistributionSplits,
			intents.SessionSplit{Recipient: split.Recipient.String(), ShareBps: split.Bps})
	}
	if fx.config.VoucherSigner == intents.SessionVoucherSignerOperator {
		proof, err := intents.SignSessionAuthentication(fixtureChallengeID, payload.ChannelID, keySigner{fx.payer})
		if err != nil {
			t.Fatal(err)
		}
		payload.Authentication = &proof
	}
	return payload
}

// validOpen is the baseline open: the accepted instruction, signed by the
// payer (and left for the sponsor to co-sign when sponsored).
func (fx *sessionFixture) validOpen(t *testing.T) (intents.OpenPayload, paymentchannels.OpenChannelParams) {
	t.Helper()
	params := fx.openParams(t, 1000)
	instruction, err := paymentchannels.BuildOpenInstruction(params)
	if err != nil {
		t.Fatal(err)
	}
	tx := fx.signedTx(t, params.RentPayer, []solana.Instruction{instruction}, fx.payer)
	return fx.openPayload(t, params, tx), params
}

// seedChannel stores an open channel for the fixture's parties.
func (fx *sessionFixture) seedChannel(t *testing.T, mutate func(*ChannelState)) ChannelState {
	t.Helper()
	payload, _ := fx.validOpen(t)
	idle := uint32(300)
	state := ChannelState{
		ChannelID: payload.ChannelID, AuthorizedSigner: payload.AuthorizedSigner, Deposit: 1000,
		OpenSlot: uint64(payload.OpenSlot), Payer: payload.Payer, RentPayer: fx.openParams(t, 1000).RentPayer.String(),
		OpeningChallengeID: fixtureChallengeID, Authentication: payload.Authentication,
		VoucherSigner: fx.config.VoucherSigner, IdleTimeoutSeconds: &idle,
	}
	if state.VoucherSigner == "" {
		state.VoucherSigner = intents.SessionVoucherSignerClient
	}
	if mutate != nil {
		mutate(&state)
	}
	if _, err := fx.store.UpdateChannel(context.Background(), state.ChannelID, func(*ChannelState) (ChannelState, error) {
		return state, nil
	}); err != nil {
		t.Fatal(err)
	}
	return state
}

// signVoucher signs a voucher for the stored channel.
func (fx *sessionFixture) signVoucher(t *testing.T, channelID string, cumulative string, key solana.PrivateKey) intents.SignedVoucher {
	t.Helper()
	voucher, err := intents.SignVoucher(intents.VoucherData{ChannelID: channelID, CumulativeAmount: cumulative}, keySigner{key})
	if err != nil {
		t.Fatal(err)
	}
	return voucher
}

// requireRejected fails unless err mentions want.
func requireRejected(t *testing.T, name string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want an error mentioning %q", name, want)
		return
	}
	if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(want)) {
		t.Errorf("%s: error %q does not mention %q", name, err, want)
	}
}
