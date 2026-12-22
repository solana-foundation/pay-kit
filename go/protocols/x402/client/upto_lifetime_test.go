package client

import (
	"context"
	"errors"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/protocols/x402"
)

// lifetimeRPC answers blockhash liveness and the latest blockhash.
type lifetimeRPC struct {
	live      bool
	liveErr   error
	latest    solana.Hash
	slot      uint64
	latestErr error
}

func (r lifetimeRPC) IsBlockhashValid(context.Context, solana.Hash, rpc.CommitmentType) (*rpc.IsValidBlockhashResult, error) {
	if r.liveErr != nil {
		return nil, r.liveErr
	}
	return &rpc.IsValidBlockhashResult{Value: r.live}, nil
}

func (r lifetimeRPC) GetLatestBlockhash(context.Context, rpc.CommitmentType) (*rpc.GetLatestBlockhashResult, error) {
	if r.latestErr != nil {
		return nil, r.latestErr
	}
	return &rpc.GetLatestBlockhashResult{
		RPCContext: rpc.RPCContext{Context: rpc.Context{Slot: r.slot}},
		Value:      &rpc.LatestBlockhashResult{Blockhash: r.latest},
	}, nil
}

// A challenged blockhash is signed only once the client's own cluster
// confirms it is live; missing hints come from one latest-blockhash read.
func TestResolveLifetimeTrustsOnlyALiveChallengeBlockhash(t *testing.T) {
	ctx := context.Background()
	hint, latest := solana.Hash{1}, solana.Hash{2}
	both := x402.UptoExtra{RecentBlockhash: hint.String(), RecentSlot: slotPtr(500)}
	onlyHash := x402.UptoExtra{RecentBlockhash: hint.String()}
	onlySlot := x402.UptoExtra{RecentSlot: slotPtr(500)}

	if hash, slot, err := resolveLifetime(ctx, both, lifetimeRPC{live: true}); err != nil || hash != hint || slot != 500 {
		t.Fatalf("live hint: %s %d %v", hash, slot, err)
	}
	if _, _, err := resolveLifetime(ctx, both, lifetimeRPC{live: false}); err == nil || !strings.Contains(err.Error(), "not a live blockhash") {
		t.Fatalf("hint from another cluster: %v", err)
	}
	if _, _, err := resolveLifetime(ctx, both, lifetimeRPC{liveErr: errors.New("rpc down")}); err == nil {
		t.Fatal("an unverifiable hint was signed")
	}
	if hash, slot, err := resolveLifetime(ctx, onlyHash, lifetimeRPC{latest: latest, slot: 900}); err != nil || hash != hint || slot != 900 {
		t.Fatalf("hash hint without slot: %s %d %v", hash, slot, err)
	}
	if hash, slot, err := resolveLifetime(ctx, onlySlot, lifetimeRPC{latest: latest, slot: 900}); err != nil || hash != latest || slot != 500 {
		t.Fatalf("slot hint without hash: %s %d %v", hash, slot, err)
	}
	if _, _, err := resolveLifetime(ctx, onlySlot, lifetimeRPC{latestErr: errors.New("rpc down")}); err == nil {
		t.Fatal("a failed latest-blockhash read was ignored")
	}
	if _, _, err := resolveLifetime(ctx, x402.UptoExtra{RecentBlockhash: "not-base58!"}, nil); err == nil {
		t.Fatal("a malformed blockhash hint was accepted")
	}
}
