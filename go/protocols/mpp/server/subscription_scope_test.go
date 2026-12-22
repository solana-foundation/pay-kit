package server

// §Authorization Scope Verification: every case decodes the activation the
// real client built and changes one instruction, so a refusal is for that
// instruction.

import (
	"encoding/binary"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
)

// scopeKit is one decoded activation and the request it answers.
type scopeKit struct {
	scenario *subscriptionScenario
	server   *SubscriptionServer
	request  intents.SubscriptionRequest
	wire     string
}

func newScopeKit(t *testing.T) scopeKit {
	t.Helper()
	s := newSubscriptionScenario(t)
	srv := s.server(t, s.config())
	credential := s.activate(t, srv)
	payload, err := intents.DecodeActivatePayload(*credential.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return scopeKit{scenario: s, server: srv, request: payloadRequest(t, credential), wire: *payload.Transaction}
}

// tx is a fresh decoded copy of the activation.
func (k scopeKit) tx(t *testing.T) *solana.Transaction {
	t.Helper()
	tx, err := solanatx.DecodeTransactionBase64(k.wire)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

// indexOf is the position of the first instruction on program whose data
// starts with tag (any tag when tag < 0).
func indexOf(t *testing.T, tx *solana.Transaction, program string, tag int) int {
	t.Helper()
	for i, ix := range tx.Message.Instructions {
		if tx.Message.AccountKeys[ix.ProgramIDIndex].String() == program && (tag < 0 || (len(ix.Data) > 0 && int(ix.Data[0]) == tag)) {
			return i
		}
	}
	t.Fatalf("no instruction on %s with tag %d", program, tag)
	return -1
}

func (k scopeKit) validate(tx *solana.Transaction) error {
	return k.server.validateActivationScope(tx, k.request, k.scenario.subscriber.PublicKey())
}

func TestSubscriptionScopeRefusesEachDeviation(t *testing.T) {
	k := newScopeKit(t)
	if err := k.validate(k.tx(t)); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	program := k.server.route.program.String()
	subscribe := func(tx *solana.Transaction) int {
		return indexOf(t, tx, program, int(subscriptions.InstructionSubscribe))
	}
	transfer := func(tx *solana.Transaction) int {
		return indexOf(t, tx, program, int(subscriptions.InstructionTransferSubscription))
	}
	duplicate := func(index func(*solana.Transaction) int) func(*solana.Transaction) {
		return func(tx *solana.Transaction) {
			tx.Message.Instructions = append(tx.Message.Instructions, tx.Message.Instructions[index(tx)])
		}
	}
	remove := func(index func(*solana.Transaction) int) func(*solana.Transaction) {
		return func(tx *solana.Transaction) {
			i := index(tx)
			tx.Message.Instructions = append(tx.Message.Instructions[:i:i], tx.Message.Instructions[i+1:]...)
		}
	}
	setData := func(index func(*solana.Transaction) int, edit func([]byte) []byte) func(*solana.Transaction) {
		return func(tx *solana.Transaction) {
			ix := &tx.Message.Instructions[index(tx)]
			ix.Data = edit(append([]byte(nil), ix.Data...))
		}
	}
	cases := map[string]struct {
		mutate func(*solana.Transaction)
		want   string
	}{
		"two subscribes":     {duplicate(subscribe), "multiple subscribe"},
		"two transfers":      {duplicate(transfer), "multiple transfer_subscription"},
		"no subscribe":       {remove(subscribe), "missing subscribe"},
		"no transfer":        {remove(transfer), "missing transfer_subscription"},
		"empty program data": {setData(subscribe, func([]byte) []byte { return nil }), "empty subscriptions-program"},
		"initialize authority": {setData(subscribe, func(d []byte) []byte {
			d[0] = subscriptions.InstructionInitializeSubscriptionAuthority
			return d
		}), "initialize_subscription_authority"},
		"unknown instruction": {setData(subscribe, func(d []byte) []byte { d[0] = 99; return d }), "Unsupported subscriptions instruction"},
		"transfer amount": {setData(transfer, func(d []byte) []byte {
			d[len(d)-8]++
			return d
		}), "transfer_subscription"},
		"transfer schema": {setData(transfer, func(d []byte) []byte { return d[:len(d)-1] }), "Codama"},
		"transfer before subscribe": {func(tx *solana.Transaction) {
			i, j := subscribe(tx), transfer(tx)
			tx.Message.Instructions[i], tx.Message.Instructions[j] = tx.Message.Instructions[j], tx.Message.Instructions[i]
		}, "must precede"},
		"subscribe accounts": {func(tx *solana.Transaction) {
			ix := &tx.Message.Instructions[subscribe(tx)]
			ix.Accounts = append([]uint16(nil), ix.Accounts...)
			ix.Accounts[0], ix.Accounts[1] = ix.Accounts[1], ix.Accounts[0]
		}, "subscribe accounts do not match"},
		"transfer accounts": {func(tx *solana.Transaction) {
			ix := &tx.Message.Instructions[transfer(tx)]
			ix.Accounts = append([]uint16(nil), ix.Accounts...)
			ix.Accounts[0], ix.Accounts[1] = ix.Accounts[1], ix.Accounts[0]
		}, "transfer_subscription accounts"},
		"bad program index": {func(tx *solana.Transaction) {
			tx.Message.Instructions[0].ProgramIDIndex = uint16(len(tx.Message.AccountKeys))
		}, "invalid program index"},
		"no keys": {func(tx *solana.Transaction) { tx.Message.AccountKeys = nil }, "no account keys"},
		"memo without externalId": {func(tx *solana.Transaction) {
			*tx = *withInstructions(t, tx, []solana.Instruction{solana.NewInstruction(
				solana.MustPublicKeyFromBase58(subscriptions.MemoProgramID), solana.AccountMetaSlice{}, []byte("x"))})
		}, "memo does not match"},
	}
	for name, tc := range cases {
		tx := k.tx(t)
		tc.mutate(tx)
		if err := k.validate(tx); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestSubscriptionScopeBoundsTheComputeBudget(t *testing.T) {
	k := newScopeKit(t)
	program := solana.MustPublicKeyFromBase58(subscriptions.ComputeBudgetProgramID)
	limit := func(units uint32) solana.Instruction {
		data := []byte{2, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(data[1:], units)
		return solana.NewInstruction(program, solana.AccountMetaSlice{}, data)
	}
	price := func(micro uint64) solana.Instruction {
		data := make([]byte, 9)
		data[0] = 3
		binary.LittleEndian.PutUint64(data[1:], micro)
		return solana.NewInstruction(program, solana.AccountMetaSlice{}, data)
	}
	// prepend puts the budget instructions ahead of the activation.
	prepend := func(tx *solana.Transaction, extra ...solana.Instruction) *solana.Transaction {
		count := len(tx.Message.Instructions)
		tx = withInstructions(t, tx, extra)
		appended := append([]solana.CompiledInstruction(nil), tx.Message.Instructions[count:]...)
		tx.Message.Instructions = append(appended, tx.Message.Instructions[:count]...)
		return tx
	}
	cases := map[string]struct {
		extra []solana.Instruction
		want  string
	}{
		"limit over cap": {[]solana.Instruction{limit(MaxActivationComputeUnits + 1)}, "compute unit limit exceeds"},
		"two limits":     {[]solana.Instruction{limit(1), limit(1)}, "multiple compute-unit-limit"},
		"two prices":     {[]solana.Instruction{price(1), price(1)}, "multiple compute-unit-price"},
		"price over cap": {[]solana.Instruction{price(^uint64(0))}, "price exceeds cap"},
		"heap request":   {[]solana.Instruction{solana.NewInstruction(program, solana.AccountMetaSlice{}, []byte{1, 0, 0, 1, 0})}, "Unsupported compute-budget"},
	}
	for name, tc := range cases {
		tx := prepend(k.tx(t), tc.extra...)
		if err := k.validate(tx); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// The client already sets a unit limit: raising it to the cap is accepted.
	tx := k.tx(t)
	existing := &tx.Message.Instructions[indexOf(t, tx, subscriptions.ComputeBudgetProgramID, 2)]
	existing.Data = append([]byte(nil), existing.Data...)
	binary.LittleEndian.PutUint32(existing.Data[1:], MaxActivationComputeUnits)
	if err := k.validate(tx); err != nil {
		t.Errorf("limit at the cap: %v", err)
	}
}

func TestSubscriptionScopePinsTheSigners(t *testing.T) {
	k := newScopeKit(t)
	tx := k.tx(t)
	tx.Signatures = tx.Signatures[:len(tx.Signatures)-1]
	if err := k.validate(tx); err == nil || !strings.Contains(err.Error(), "signers must be exactly") {
		t.Errorf("missing signature slot: %v", err)
	}
	tx = k.tx(t)
	stranger := solana.NewWallet().PublicKey()
	tx.Message.AccountKeys[0] = stranger
	if err := k.server.checkActivationSigners(tx, k.scenario.subscriber.PublicKey()); err == nil || !strings.Contains(err.Error(), "fee payer must be the subscriber") {
		t.Errorf("foreign fee payer: %v", err)
	}

	sponsored := k.scenario.config()
	sponsor := subscriptionKeySigner{key: solana.NewWallet().PrivateKey}
	sponsored.FeePayerSigner = sponsor
	srv := k.scenario.server(t, sponsored)
	if err := srv.validateActivationScope(k.tx(t), k.request, k.scenario.subscriber.PublicKey()); err == nil || !strings.Contains(err.Error(), "fee payer must be") {
		t.Errorf("unsponsored activation on a sponsored route: %v", err)
	}
}
