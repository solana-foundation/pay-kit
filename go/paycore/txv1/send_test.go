package txv1

import (
	"bytes"
	"context"
	"errors"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
)

// typedRPC records typed sends; every other RPC method is unused here.
type typedRPC struct {
	solanatx.RPCClient
	typed []*solana.Transaction
}

func (r *typedRPC) SendTransactionWithOpts(_ context.Context, tx *solana.Transaction, _ rpc.TransactionOpts) (solana.Signature, error) {
	r.typed = append(r.typed, tx)
	return tx.Signatures[0], nil
}

// rawRPC also submits wire bytes.
type rawRPC struct {
	typedRPC
	raw [][]byte
}

func (r *rawRPC) SendRawTransactionWithOpts(_ context.Context, wire []byte, opts rpc.TransactionOpts) (solana.Signature, error) {
	if opts.SkipPreflight || opts.PreflightCommitment != rpc.CommitmentConfirmed {
		return solana.Signature{}, errors.New("raw send must run a confirmed preflight")
	}
	r.raw = append(r.raw, append([]byte(nil), wire...))
	return solana.Signature{9}, nil
}

func TestSendRoutesEachVersion(t *testing.T) {
	signer := newSigner(3)
	instructions := []solana.Instruction{payerMemo(signer.PublicKey())}
	v0, err := BuildPartiallySigned(V0, signer.PublicKey(), instructions, solana.Hash{2}, Config{}, signer)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := BuildPartiallySigned(V1, signer.PublicKey(), instructions, solana.Hash{2}, V1ConfigFor(200_000, 0), signer)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	client := &rawRPC{}
	if _, err := Send(ctx, client, v0); err != nil || len(client.typed) != 1 || len(client.raw) != 0 {
		t.Fatalf("version 0: typed=%d raw=%d err=%v", len(client.typed), len(client.raw), err)
	}
	if !client.typed[0].Signatures[0].Equals(v0.Signatures[0]) {
		t.Fatal("version 0 sent a different transaction")
	}
	if _, err := Send(ctx, client, v1); err != nil || len(client.typed) != 1 || len(client.raw) != 1 {
		t.Fatalf("version 1: typed=%d raw=%d err=%v", len(client.typed), len(client.raw), err)
	}
	if !bytes.Equal(client.raw[0], v1.Bytes()) {
		t.Fatal("version 1 raw send must carry the exact wire bytes")
	}

	typedOnly := &typedRPC{}
	if _, err := Send(ctx, typedOnly, v1); !errors.Is(err, ErrNoRawSender) || len(typedOnly.typed) != 0 {
		t.Fatalf("version 1 over a typed-only client: sends=%d err=%v", len(typedOnly.typed), err)
	}
}
