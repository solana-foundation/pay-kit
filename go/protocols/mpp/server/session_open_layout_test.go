package server

import (
	"bytes"
	"encoding/binary"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

func budget(tag byte, value uint64) solana.Instruction {
	data := []byte{tag}
	if tag == computeUnitPriceTag {
		data = binary.LittleEndian.AppendUint64(data, value)
	} else {
		data = binary.LittleEndian.AppendUint32(data, uint32(value))
	}
	return solana.NewInstruction(computeBudgetProgramID, solana.AccountMetaSlice{}, data)
}

// withOpen signs prefix, the (edited) open and suffix for the payer.
func withOpen(prefix []solana.Instruction, edit func([]byte) []byte, suffix ...solana.Instruction) func(*testing.T, *sessionFixture, *intents.OpenPayload, paymentchannels.OpenChannelParams) {
	return func(t *testing.T, fx *sessionFixture, p *intents.OpenPayload, params paymentchannels.OpenChannelParams) {
		open, err := paymentchannels.BuildOpenInstruction(params)
		if err != nil {
			t.Fatal(err)
		}
		if edit != nil {
			data, _ := open.Data()
			open = solana.NewInstruction(open.ProgramID(), open.Accounts(), edit(bytes.Clone(data)))
		}
		instructions := append(append(append([]solana.Instruction{}, prefix...), open), suffix...)
		p.Transaction = encodeTx(t, fx.signedTx(t, params.RentPayer, instructions, fx.payer))
	}
}

// The open may lead with a bounded ComputeBudget prefix and must otherwise
// be exactly the declared open: each argument mismatch is named.
func TestOpenPreBroadcastPinsTheBudgetPrefixAndArguments(t *testing.T) {
	limit, price := budget(computeUnitLimitTag, 200_000), budget(computeUnitPriceTag, 1)
	bump := func(offset int) func([]byte) []byte {
		return func(d []byte) []byte { d[offset]++; return d }
	}
	cases := []openCase{
		{name: "budget after open", want: "must lead", mutate: withOpen(nil, nil, limit)},
		{name: "duplicate limit", want: "duplicate ComputeBudget", mutate: withOpen([]solana.Instruction{limit, limit}, nil)},
		{name: "zero limit", want: "must be positive", mutate: withOpen([]solana.Instruction{budget(computeUnitLimitTag, 0)}, nil)},
		{name: "price before limit", want: "must precede", mutate: withOpen([]solana.Instruction{price, limit}, nil)},
		{name: "salt argument", want: "salt does not match", mutate: withOpen(nil, bump(1))},
		{name: "grace argument", want: "gracePeriod does not match", mutate: withOpen(nil, bump(17))},
		{name: "open slot argument", want: "openSlot does not match", mutate: withOpen(nil, bump(21))},
		{name: "truncated data", want: "truncated", mutate: withOpen(nil, func(d []byte) []byte { return d[:10] })},
		{name: "declared mint", want: "mint", mutate: func(t *testing.T, fx *sessionFixture, p *intents.OpenPayload, params paymentchannels.OpenChannelParams) {
			params.Mint = newKey(t).PublicKey()
			withOpen(nil, nil)(t, fx, p, params)
		}},
		{name: "payload channel id", want: "derived channel PDA", mutate: func(t *testing.T, fx *sessionFixture, p *intents.OpenPayload, params paymentchannels.OpenChannelParams) {
			withOpen(nil, nil)(t, fx, p, params)
			p.ChannelID = newKey(t).PublicKey().String()
		}},
	}
	runOpenCases(t, cases)

	fx := newSessionFixture(t, nil)
	payload, params := fx.validOpen(t)
	withOpen([]solana.Instruction{limit, price}, nil)(t, fx, &payload, params)
	if _, err := fx.server().VerifyOpenPreBroadcast(&payload, fx.context()); err != nil {
		t.Fatalf("limit then price: %v", err)
	}
}
