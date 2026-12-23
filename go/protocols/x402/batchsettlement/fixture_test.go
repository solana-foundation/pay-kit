package batchsettlement

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"sync"
	"testing"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

// keySigner is a test Signer over an ed25519 seed.
type keySigner struct{ key solana.PrivateKey }

func newKeySigner(seed byte) keySigner {
	return keySigner{key: solana.PrivateKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)))}
}

func (k keySigner) PublicKey() solana.PublicKey { return k.key.PublicKey() }
func (k keySigner) Sign(payload []byte) (solana.Signature, error) {
	return k.key.Sign(payload)
}

type fakeAccount struct {
	owner solana.PublicKey
	data  []byte
}

// fakeRPC serves accounts from memory and records sent transactions.
type fakeRPC struct {
	mu       sync.Mutex
	accounts map[solana.PublicKey]fakeAccount
	slot     uint64
	sent     [][]byte
	landed   map[solana.Signature]bool
	onSend   func(wire []byte)
	// simulation, when set, is the simulation result every call returns.
	simulation *rpc.SimulateTransactionResult
	// failed marks landed signatures whose transaction failed onchain.
	failed map[solana.Signature]bool
	// staleBlockhash makes every blockhash read as no longer live.
	staleBlockhash bool
}

func (f *fakeRPC) GetAccountInfoWithOpts(_ context.Context, key solana.PublicKey, _ *rpc.GetAccountInfoOpts) (*rpc.GetAccountInfoResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	acc, ok := f.accounts[key]
	if !ok {
		return nil, rpc.ErrNotFound
	}
	return &rpc.GetAccountInfoResult{
		RPCContext: rpc.RPCContext{Context: rpc.Context{Slot: f.slot}},
		Value:      &rpc.Account{Owner: acc.owner, Data: rpc.DataBytesOrJSONFromBytes(acc.data)},
	}, nil
}

func (f *fakeRPC) GetLatestBlockhash(context.Context, rpc.CommitmentType) (*rpc.GetLatestBlockhashResult, error) {
	return &rpc.GetLatestBlockhashResult{
		RPCContext: rpc.RPCContext{Context: rpc.Context{Slot: f.slot}},
		Value:      &rpc.LatestBlockhashResult{Blockhash: solana.Hash{}},
	}, nil
}

func (f *fakeRPC) IsBlockhashValid(context.Context, solana.Hash, rpc.CommitmentType) (*rpc.IsValidBlockhashResult, error) {
	return &rpc.IsValidBlockhashResult{Value: !f.staleBlockhash}, nil
}

func (f *fakeRPC) GetSignatureStatuses(_ context.Context, _ bool, signatures ...solana.Signature) (*rpc.GetSignatureStatusesResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &rpc.GetSignatureStatusesResult{Value: make([]*rpc.SignatureStatusesResult, len(signatures))}
	for i, signature := range signatures {
		if f.landed[signature] {
			out.Value[i] = &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusConfirmed}
			if f.failed[signature] {
				out.Value[i].Err = map[string]any{"InstructionError": []any{0, "Custom"}}
			}
		}
	}
	return out, nil
}

func (f *fakeRPC) SimulateRawTransactionWithOpts(context.Context, []byte, *rpc.SimulateTransactionOpts) (*rpc.SimulateTransactionResponse, error) {
	if f.simulation != nil {
		return &rpc.SimulateTransactionResponse{Value: f.simulation}, nil
	}
	return &rpc.SimulateTransactionResponse{Value: &rpc.SimulateTransactionResult{}}, nil
}

func (f *fakeRPC) SendRawTransactionWithOpts(_ context.Context, wire []byte, _ rpc.TransactionOpts) (solana.Signature, error) {
	tx, err := txv1.Decode(wire)
	if err != nil {
		return solana.Signature{}, err
	}
	if f.onSend != nil {
		f.onSend(wire)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, wire)
	f.landed[tx.Signatures[0]] = true
	return tx.Signatures[0], nil
}

func (f *fakeRPC) put(key, owner solana.PublicKey, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accounts[key] = fakeAccount{owner: owner, data: data}
}

// world is one server, one client and the chain state they share.
type world struct {
	t        *testing.T
	rpc      *fakeRPC
	server   *Server
	store    *MemoryStore
	sponsor  keySigner
	payer    keySigner
	mint     solana.PublicKey
	payTo    solana.PublicKey
	tokenPgm solana.PublicKey
	openSlot uint64
}

const testWithdrawDelay uint32 = 3600

func tokenAccount(mint, owner solana.PublicKey, amount uint64) []byte {
	data := make([]byte, tokenAccountBytes)
	copy(data[0:32], mint[:])
	copy(data[32:64], owner[:])
	binary.LittleEndian.PutUint64(data[64:72], amount)
	data[tokenAccountStateOffset] = tokenAccountInitialized
	return data
}

func newWorld(t *testing.T, versions []txv1.Version) *world {
	t.Helper()
	w := &world{
		t: t, rpc: &fakeRPC{accounts: map[solana.PublicKey]fakeAccount{}, slot: 341_000_100, landed: map[solana.Signature]bool{}},
		sponsor: newKeySigner(1), payer: newKeySigner(2), mint: newKeySigner(3).PublicKey(), payTo: newKeySigner(4).PublicKey(),
		tokenPgm: solana.MustPublicKeyFromBase58(paycore.TokenProgram), openSlot: 341_000_000,
		store: NewMemoryStore(),
	}
	memo := "invoice-42"
	server, err := NewServer(Config{
		PayTo: w.payTo.String(), Cluster: "devnet", FeePayerSigner: w.sponsor, Currency: w.mint.String(), Decimals: 6,
		RPC: w.rpc, MaxTimeoutSeconds: 300, WithdrawDelay: testWithdrawDelay, Memo: &memo, TransactionVersions: versions,
	}, w.store)
	if err != nil {
		t.Fatal(err)
	}
	w.server = server
	w.rpc.put(w.mint, w.tokenPgm, make([]byte, 82))
	for owner, amount := range map[solana.PublicKey]uint64{
		w.sponsor.PublicKey(): 0, devnetTreasuryOwner: 0, w.payTo: 0, w.payer.PublicKey(): 1_000_000,
	} {
		address, err := ata(owner, w.mint, w.tokenPgm)
		if err != nil {
			t.Fatal(err)
		}
		w.rpc.put(address, w.tokenPgm, tokenAccount(w.mint, owner, amount))
	}
	return w
}

func (w *world) requirements() Requirements {
	w.t.Helper()
	requirements, err := w.server.Requirements("0.001")
	if err != nil {
		w.t.Fatal(err)
	}
	return requirements
}

func (w *world) terms(requirements Requirements) Terms {
	w.t.Helper()
	terms, err := ResolveTermsWithTokenProgram(requirements, w.tokenPgm, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	return terms
}

func (w *world) header(requirements Requirements, payload Payload) string {
	w.t.Helper()
	header, err := EncodePaymentHeader(requirements, payload)
	if err != nil {
		w.t.Fatal(err)
	}
	return header
}

// openOnChain writes the channel account an open of channel would create.
func (w *world) openOnChain(channel *Channel, deposit uint64) {
	w.t.Helper()
	salt, err := channel.Config.SaltValue()
	if err != nil {
		w.t.Fatal(err)
	}
	account := pcgen.Channel{
		Discriminator: channelAccountDiscriminator, Status: channelStatusOpen, Salt: salt, Deposit: deposit,
		GracePeriod: channel.Config.WithdrawDelay, DistributionHash: distributionHash(w.payTo),
		Payer: w.payer.PublicKey(), Payee: w.sponsor.PublicKey(), AuthorizedSigner: w.payer.PublicKey(),
		Mint: w.mint, RentPayer: w.sponsor.PublicKey(), OpenSlot: channel.Config.OpenSlot,
	}
	var buf bytes.Buffer
	if err := account.MarshalWithEncoder(bin.NewBorshEncoder(&buf)); err != nil {
		w.t.Fatal(err)
	}
	w.rpc.put(channel.ID, paymentchannels.ProgramPubkey(), buf.Bytes())
}

func codeOf(t *testing.T, err error) Code {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	code, ok := CodeOf(err)
	if !ok {
		t.Fatalf("uncoded error: %v", err)
	}
	return code
}
