package x402

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"
	"github.com/gagliardetto/solana-go/rpc/jsonrpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
)

// settleRPC scripts the answers to the settlement's sends, and what the
// cluster knows about its signature.
type settleRPC struct {
	*testutil.FakeRPC
	sendErrs []error // one per send; the last one repeats
	status   *rpc.SignatureStatusesResult
	statusOn int // the status is known from this send on
	sent     []solana.Signature
}

func (r *settleRPC) SendTransactionWithOpts(_ context.Context, tx *solana.Transaction, _ rpc.TransactionOpts) (solana.Signature, error) {
	err := r.sendErrs[min(len(r.sent), len(r.sendErrs)-1)]
	r.sent = append(r.sent, tx.Signatures[0])
	if err != nil {
		return solana.Signature{}, err
	}
	return tx.Signatures[0], nil
}

func (r *settleRPC) GetSignatureStatuses(context.Context, bool, ...solana.Signature) (*rpc.GetSignatureStatusesResult, error) {
	out := &rpc.GetSignatureStatusesResult{Value: []*rpc.SignatureStatusesResult{nil}}
	if len(r.sent) >= r.statusOn {
		out.Value[0] = r.status
	}
	return out, nil
}

func shortenSettleWindow(t *testing.T) {
	window, resend := uptoSettleWindow, uptoSettleResendEvery
	uptoSettleWindow, uptoSettleResendEvery = 100*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { uptoSettleWindow, uptoSettleResendEvery = window, resend })
}

// The payer is charged by the settlement transaction, not by the node's answer
// to it, so only the transaction's outcome may withhold the response.
func TestUptoSettleActualFollowsTheTransactionNotTheAnswer(t *testing.T) {
	shortenSettleWindow(t)

	lost := errors.New("i/o timeout")
	refused := &jsonrpc.RPCError{Code: -32002, Message: "Transaction simulation failed"}
	repeated := &jsonrpc.RPCError{Code: -32002, Message: "This transaction has already been processed"}
	badSignature := &jsonrpc.RPCError{Code: -32003, Message: "Transaction signature verification failure"}
	limited := jsonrpc.NewHTTPError(429, errors.New("too many requests"))
	confirmed := &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusConfirmed}
	failed := &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusConfirmed, Err: "InstructionError"}

	cases := []struct {
		name        string
		sendErrs    []error
		status      *rpc.SignatureStatusesResult
		statusOn    int
		wantSends   int // exact; zero means more than one
		wantErr     string
		wantPending bool
	}{
		{name: "answered and landed", sendErrs: []error{nil}, status: confirmed, wantSends: 1},
		{name: "answer lost, landed", sendErrs: []error{lost}, status: confirmed, wantSends: 1},
		{name: "request lost, later send lands", sendErrs: []error{lost, nil}, status: confirmed, statusOn: 2, wantSends: 2},
		{name: "rate limited, later send lands", sendErrs: []error{limited, nil}, status: confirmed, statusOn: 2, wantSends: 2},
		{name: "retrying proxy relays the answer to its repeat, status is late", sendErrs: []error{repeated}, status: confirmed, statusOn: 2, wantSends: 2},
		{name: "answer lost, no status", sendErrs: []error{lost}, wantPending: true},
		{name: "answer lost, repeats refused, no status", sendErrs: []error{lost, refused}, wantPending: true},
		{name: "answered, no status", sendErrs: []error{nil}, wantPending: true},
		{name: "refused by preflight", sendErrs: []error{refused}, wantSends: 1, wantErr: "settle broadcast failed"},
		{name: "refusal of a proxy's repeat, landed", sendErrs: []error{refused}, status: confirmed, wantSends: 1},
		{name: "refused for its signature", sendErrs: []error{badSignature}, wantSends: 1, wantErr: "settle broadcast failed"},
		{name: "never got past the rate limit", sendErrs: []error{limited}, wantErr: "settle broadcast failed"},
		{name: "answer lost, failed on chain", sendErrs: []error{lost}, status: failed, wantSends: 1, wantErr: "failed on-chain"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			operatorKey := testutil.NewPrivateKey()
			fake := &settleRPC{FakeRPC: testutil.NewFakeRPC(), sendErrs: tc.sendErrs, status: tc.status, statusOn: tc.statusOn}
			engine := newCoverageUptoEngine(t, &operatorKey)
			engine.SetRPCForTests(fake)

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			settlement, err := engine.SettleActual(ctx, &UptoVerifiedOpen{
				ChannelID: testutil.NewPrivateKey().PublicKey(), Payer: testutil.NewPrivateKey().PublicKey(),
				Payee: operatorKey.PublicKey(), RentPayer: operatorKey.PublicKey(),
				Mint: solana.MustPublicKeyFromBase58(paycore.USDCMainnetMint), TokenProgram: solana.TokenProgramID,
				ProgramID: paymentchannels.ProgramPubkey(), Deposit: 1_000_000, MaxAmount: 1_000_000,
				ExpiresAt: time.Now().Add(time.Minute).Unix(), Network: "solana:mainnet",
			}, 300_000)

			if sends := len(fake.sent); sends != tc.wantSends && (tc.wantSends != 0 || sends < 2) {
				t.Fatalf("sends = %d, want %d", sends, tc.wantSends)
			}
			var pending *UptoSettlementPendingError
			switch {
			case tc.wantPending:
				if !errors.As(err, &pending) {
					t.Fatalf("error = %v, want a pending settlement", err)
				}
				got := pending.Settlement
				if got.Success || got.ErrorReason != "settlement_pending" || got.Amount != "300000" ||
					got.Network != "solana:mainnet" || got.Transaction != fake.sent[0].String() {
					t.Fatalf("pending receipt = %+v", got)
				}
			case tc.wantErr != "":
				if err == nil || errors.As(err, &pending) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
			default:
				if err != nil {
					t.Fatalf("SettleActual: %v", err)
				}
				if !settlement.Success || settlement.Transaction != fake.sent[0].String() {
					t.Fatalf("receipt = %+v", settlement)
				}
			}
		})
	}
}

// A send the end of the window cuts off would look like one that may have
// reached a node, although every node answered that it did not take it.
func TestUptoSubmitSettlementStartsNoLateSend(t *testing.T) {
	shortenSettleWindow(t)
	uptoSettleResendEvery = 30 * time.Millisecond

	operatorKey := testutil.NewPrivateKey()
	engine := newCoverageUptoEngine(t, &operatorKey)
	fake := &lateSendRPC{settleRPC: settleRPC{
		FakeRPC:  testutil.NewFakeRPC(),
		sendErrs: []error{jsonrpc.NewHTTPError(429, errors.New("too many requests"))},
	}}
	engine.SetRPCForTests(fake)
	landed, err := engine.submitSettlement(context.Background(), &solana.Transaction{Signatures: []solana.Signature{{1}}})
	if landed || err == nil || !strings.Contains(err.Error(), "too many requests") {
		t.Fatalf("landed = %v, error = %v, want the rate limit", landed, err)
	}
	if len(fake.left) < 2 {
		t.Fatalf("sends = %d, want more than one", len(fake.left))
	}
	for i, left := range fake.left {
		if left < uptoSettleResendEvery/2 {
			t.Fatalf("send %d started %v before the end of the window", i+1, left)
		}
	}
}

// lateSendRPC records how much time each send had.
type lateSendRPC struct {
	settleRPC
	left []time.Duration
}

func (r *lateSendRPC) SendTransactionWithOpts(ctx context.Context, tx *solana.Transaction, opts rpc.TransactionOpts) (solana.Signature, error) {
	deadline, _ := ctx.Deadline()
	r.left = append(r.left, time.Until(deadline))
	return r.settleRPC.SendTransactionWithOpts(ctx, tx, opts)
}

// A caller that gives up while the outcome is open must not read that as a
// failed settlement.
func TestUptoSettleActualCancelledIsPending(t *testing.T) {
	operatorKey := testutil.NewPrivateKey()
	engine := newCoverageUptoEngine(t, &operatorKey)
	engine.SetRPCForTests(&settleRPC{FakeRPC: testutil.NewFakeRPC(), sendErrs: []error{nil}})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := engine.SettleActual(ctx, &UptoVerifiedOpen{
		ChannelID: testutil.NewPrivateKey().PublicKey(), Payer: testutil.NewPrivateKey().PublicKey(),
		Payee: operatorKey.PublicKey(), RentPayer: operatorKey.PublicKey(),
		Mint: solana.MustPublicKeyFromBase58(paycore.USDCMainnetMint), TokenProgram: solana.TokenProgramID,
		ProgramID: paymentchannels.ProgramPubkey(), Deposit: 1, MaxAmount: 1,
		ExpiresAt: time.Now().Add(time.Minute).Unix(), Network: "solana:mainnet",
	}, 1)
	var pending *UptoSettlementPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("error = %v, want a pending settlement", err)
	}
}
