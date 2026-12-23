package server

// Funding checks carried over from contributor PRs #381 and #383 when the
// session stack moved to draft-solana-session-00: the co-signing policy on
// a version-0 open's ComputeBudget prefix, and the open verifier crediting
// a channel only once the confirmed channel account matches the open it
// verified.

import (
	"bytes"
	"context"
	"errors"
	"testing"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

// budgetOpen re-signs the fixture's open with budget instructions placed
// before (or after) the open instruction.
func budgetOpen(t *testing.T, fx *sessionFixture, params paymentchannels.OpenChannelParams, before, after []solana.Instruction) string {
	t.Helper()
	open, err := paymentchannels.BuildOpenInstruction(params)
	if err != nil {
		t.Fatal(err)
	}
	instructions := append(append(append([]solana.Instruction(nil), before...), open), after...)
	return encodeTx(t, fx.signedTx(t, params.RentPayer, instructions, fx.payer))
}

func unitLimit(t *testing.T, units uint32) solana.Instruction {
	t.Helper()
	instruction, err := solanatx.BuildComputeUnitLimit(units)
	if err != nil {
		t.Fatal(err)
	}
	return instruction
}

func unitPrice(t *testing.T, microLamports uint64) solana.Instruction {
	t.Helper()
	instruction, err := solanatx.BuildComputeUnitPrice(microLamports)
	if err != nil {
		t.Fatal(err)
	}
	return instruction
}

// TestOpenComputeBudgetPolicy: a version-0 open may lead with at most one
// SetComputeUnitLimit then one SetComputeUnitPrice, within the caps; the
// price cap is the tight sponsored one when the server signs as fee payer
// (#381 18ce928b, 0ad1b88e). Each accepted shape is the positive control
// for the refusals beside it.
func TestOpenComputeBudgetPolicy(t *testing.T) {
	sponsored := func(fx *sessionFixture) { fx.sponsored() }
	cases := []struct {
		name          string
		setup         func(*sessionFixture)
		before, after func(t *testing.T) []solana.Instruction
		want          string // "" accepts
	}{
		{name: "client-paid at the price cap", before: func(t *testing.T) []solana.Instruction {
			return []solana.Instruction{unitLimit(t, 200_000), unitPrice(t, maxComputeUnitPriceMicroLamports)}
		}},
		{name: "client-paid over the price cap", want: "compute unit price", before: func(t *testing.T) []solana.Instruction {
			return []solana.Instruction{unitLimit(t, 200_000), unitPrice(t, maxComputeUnitPriceMicroLamports+1)}
		}},
		{name: "sponsored at the sponsored cap", setup: sponsored, before: func(t *testing.T) []solana.Instruction {
			return []solana.Instruction{unitLimit(t, 200_000), unitPrice(t, maxComputeUnitPriceMicroLamportsFeeSponsored)}
		}},
		{name: "sponsored over the sponsored cap", setup: sponsored, want: "compute unit price", before: func(t *testing.T) []solana.Instruction {
			return []solana.Instruction{unitLimit(t, 200_000), unitPrice(t, maxComputeUnitPriceMicroLamportsFeeSponsored+1)}
		}},
		{name: "unit limit over the cap", want: "compute unit limit", before: func(t *testing.T) []solana.Instruction {
			return []solana.Instruction{unitLimit(t, maxComputeUnitLimit+1)}
		}},
		{name: "duplicate unit limit", want: "duplicate ComputeBudget operation", before: func(t *testing.T) []solana.Instruction {
			return []solana.Instruction{unitLimit(t, 100_000), unitLimit(t, 100_000)}
		}},
		{name: "duplicate unit price", want: "duplicate ComputeBudget operation", before: func(t *testing.T) []solana.Instruction {
			return []solana.Instruction{unitPrice(t, 1), unitPrice(t, 1)}
		}},
		{name: "price before limit", want: "must precede", before: func(t *testing.T) []solana.Instruction {
			return []solana.Instruction{unitPrice(t, 1), unitLimit(t, 100_000)}
		}},
		{name: "trailing budget", want: "must lead", after: func(t *testing.T) []solana.Instruction {
			return []solana.Instruction{unitLimit(t, 100_000)}
		}},
	}
	for _, tc := range cases {
		fx := newSessionFixture(t, tc.setup)
		payload, params := fx.validOpen(t)
		var before, after []solana.Instruction
		if tc.before != nil {
			before = tc.before(t)
		}
		if tc.after != nil {
			after = tc.after(t)
		}
		payload.Transaction = budgetOpen(t, fx, params, before, after)
		_, err := fx.server().VerifyOpenPreBroadcast(&payload, fx.context())
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		requireRejected(t, tc.name, err, tc.want)
	}
}

// confirmedChannel is the channel account the program writes for params,
// with mutate applied.
func confirmedChannel(t *testing.T, params paymentchannels.OpenChannelParams, distribution [32]byte, mutate func(*pcgen.Channel, *rpc.Account)) *rpc.Account {
	t.Helper()
	_, bump, err := paymentchannels.FindChannelPDA(params.Payer, params.Payee, params.Mint, params.AuthorizedSigner, params.Salt, params.OpenSlot)
	if err != nil {
		t.Fatal(err)
	}
	channel := pcgen.Channel{
		Discriminator: channelAccountDiscriminator, Version: 1, Bump: bump, Status: uint8(pcgen.ChannelStatus_Open),
		Salt: params.Salt, Deposit: params.Deposit, GracePeriod: params.GracePeriod, DistributionHash: distribution,
		Payer: params.Payer, Payee: params.Payee, AuthorizedSigner: params.AuthorizedSigner, Mint: params.Mint,
		RentPayer: params.RentPayer, OpenSlot: params.OpenSlot,
	}
	account := &rpc.Account{Owner: params.ProgramID}
	if mutate != nil {
		mutate(&channel, account)
	}
	var buf bytes.Buffer
	if err := channel.MarshalWithEncoder(bin.NewBorshEncoder(&buf)); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, channelAccountV1SizeBytes)
	copy(data, buf.Bytes())
	account.Data = rpc.DataBytesOrJSONFromBytes(data)
	return account
}

// TestOpenVerifierRequiresTheConfirmedChannel: after broadcasting, the
// open verifier credits the channel only when the confirmed account is the
// open it verified (#381 8f73763f): a missing, foreign, closing or
// mismatched account is refused. A failed broadcast whose channel is
// nevertheless funded as verified is accepted, so a lost send response does
// not strand a paid open.
func TestOpenVerifierRequiresTheConfirmedChannel(t *testing.T) {
	type mutation = func(*pcgen.Channel, *rpc.Account)
	cases := []struct {
		name    string
		missing bool
		sendErr error
		mutate  mutation
		want    string // "" accepts
	}{
		{name: "matching account"},
		{name: "missing account", missing: true, want: "read confirmed channel"},
		{name: "foreign owner", want: "invalid program ownership",
			mutate: func(_ *pcgen.Channel, a *rpc.Account) { a.Owner = solana.SystemProgramID }},
		{name: "closing channel", want: "not open",
			mutate: func(c *pcgen.Channel, _ *rpc.Account) { c.ClosureStartedAt = 1 }},
		{name: "short deposit", want: "does not match the verified open",
			mutate: func(c *pcgen.Channel, _ *rpc.Account) { c.Deposit-- }},
		{name: "other rent payer", want: "does not match the verified open",
			mutate: func(c *pcgen.Channel, _ *rpc.Account) { c.RentPayer = solana.SystemProgramID }},
		{name: "other distribution", want: "does not match the verified open",
			mutate: func(c *pcgen.Channel, _ *rpc.Account) { c.DistributionHash[0] ^= 1 }},
		{name: "lost send, channel funded", sendErr: errors.New("connection reset")},
		{name: "failed send, no channel", sendErr: errors.New("connection reset"), missing: true,
			want: "broadcast open transaction"},
	}
	for _, tc := range cases {
		fx := newSessionFixture(t, nil)
		payload, params := fx.validOpen(t)
		server := fx.server()
		fake := testutil.NewFakeRPC()
		fake.SendErr = tc.sendErr
		if !tc.missing {
			fake.Accounts[payload.ChannelID] = confirmedChannel(t, params, server.distributionHash(), tc.mutate)
		}
		if tc.missing && tc.sendErr != nil {
			// A nil status is the node's "signature not found": the open never landed.
			decoded, err := solanatx.DecodeTransactionBase64(payload.Transaction)
			if err != nil {
				t.Fatal(err)
			}
			fake.Statuses[decoded.Signatures[0].String()] = nil
		}
		err := NewOpenTxVerifier(server, fake)(context.Background(), &payload, fx.context())
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		requireRejected(t, tc.name, err, tc.want)
	}
}

// TestProcessOpenStoresNothingWhenTheChannelIsUnconfirmed: a refused
// confirmation leaves no channel state, so no voucher can draw on an
// unfunded channel (#381 8f73763f).
func TestProcessOpenStoresNothingWhenTheChannelIsUnconfirmed(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, nil)
	fx.config.CurrentSlot = func(context.Context) (uint64, error) { return fx.recentSlot, nil }
	payload, _ := fx.validOpen(t)
	server := fx.server()
	fake := testutil.NewFakeRPC()
	server.config.VerifyOpenTx = NewOpenTxVerifier(server, fake)
	_, err := server.ProcessOpen(ctx, &payload, fx.context())
	requireRejected(t, "unconfirmed channel", err, "read confirmed channel")
	if state, err := fx.store.GetChannel(ctx, payload.ChannelID); err != nil || state != nil {
		t.Fatalf("an unconfirmed open stored state: %+v %v", state, err)
	}
	voucher := fx.signVoucher(t, payload.ChannelID, "100", fx.signer)
	if _, err := server.VerifyVoucher(ctx, &intents.VoucherPayload{ChannelID: payload.ChannelID, Voucher: voucher}, 100); err == nil {
		t.Fatal("a voucher drew on an unconfirmed channel")
	}
}
