package x402

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"
	"github.com/gagliardetto/solana-go/rpc/jsonrpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

var testUSDC = solana.MustPublicKeyFromBase58(paycore.USDCMainnetMint)

// sealedRPC adds the sealed-channel lookups and per-account failures to
// uptoTestRPC. The open slot is skipped: only the block after it has a time.
type sealedRPC struct {
	*uptoTestRPC
	unreadable  map[solana.PublicKey]bool
	unsendable  solana.PublicKey // sends naming this account fail with sendErr
	sendErr     error
	failed      []*solana.Transaction // they have no status
	listed      rpc.GetProgramAccountsResult
	listErr     error
	filters     []rpc.RPCFilter
	openedAt    int64
	timeLookups int
}

func (r *sealedRPC) GetProgramAccountsWithOpts(_ context.Context, _ solana.PublicKey, opts *rpc.GetProgramAccountsOpts) (rpc.GetProgramAccountsResult, error) {
	r.filters = opts.Filters
	return r.listed, r.listErr
}

func (r *sealedRPC) GetBlocksWithLimit(_ context.Context, slot, _ uint64, _ rpc.CommitmentType) (*rpc.BlocksResult, error) {
	return &rpc.BlocksResult{slot + 1}, nil
}

func (r *sealedRPC) GetBlockTime(_ context.Context, slot uint64) (*solana.UnixTimeSeconds, error) {
	r.timeLookups++
	if slot != 43 {
		return nil, errors.New("slot was skipped")
	}
	at := solana.UnixTimeSeconds(r.openedAt)
	return &at, nil
}

func (r *sealedRPC) SendTransactionWithOpts(ctx context.Context, tx *solana.Transaction, opts rpc.TransactionOpts) (solana.Signature, error) {
	if !r.unsendable.IsZero() && tx.Message.AccountKeys.Contains(r.unsendable) {
		r.failed = append(r.failed, tx)
		return solana.Signature{}, r.sendErr
	}
	return r.uptoTestRPC.SendTransactionWithOpts(ctx, tx, opts)
}

func (r *sealedRPC) GetSignatureStatuses(ctx context.Context, search bool, signatures ...solana.Signature) (*rpc.GetSignatureStatusesResult, error) {
	for _, tx := range r.failed {
		if tx.Signatures[0] == signatures[0] {
			return &rpc.GetSignatureStatusesResult{Value: []*rpc.SignatureStatusesResult{nil}}, nil
		}
	}
	return r.uptoTestRPC.GetSignatureStatuses(ctx, search, signatures...)
}

// sealedFixture is an engine whose chain is empty and opened its channels an
// instant ago.
func sealedFixture(t *testing.T) (*X402Upto, *sealedRPC) {
	t.Helper()
	fake := &sealedRPC{uptoTestRPC: newUptoTestRPC(), unreadable: map[solana.PublicKey]bool{}, sendErr: errors.New("answer lost"), openedAt: time.Now().Unix()}
	engine := newUptoEngineWithSigner(t, testutil.NewPrivateKey())
	engine.SetRPCForTests(fake)
	return engine, fake
}

// list adds a channel of engine sealed at 0.30 of 1.00 and returns its payer.
func (r *sealedRPC) list(t *testing.T, engine *X402Upto, mutate func(*pcgen.Channel)) solana.PublicKey {
	t.Helper()
	channel := &pcgen.Channel{
		Discriminator: uint8(pcgen.AccountDiscriminator_Channel), Status: uint8(pcgen.ChannelStatus_Sealed),
		Salt: 7, Deposit: 1_000_000, Settlement: pcgen.SettlementWatermarks{Settled: 300_000}, GracePeriod: 900,
		DistributionHash: DistributionHash(singleSplitTo(engine.feePayer)), Payer: testutil.NewPrivateKey().PublicKey(),
		Payee: engine.feePayer, AuthorizedSigner: engine.receiverAuthorizer, Mint: testUSDC, RentPayer: engine.feePayer, OpenSlot: 42,
	}
	if mutate != nil {
		mutate(channel)
	}
	address, _, err := paymentchannels.FindChannelPDA(channel.Payer, channel.Payee, channel.Mint, channel.AuthorizedSigner, channel.Salt, channel.OpenSlot)
	if err != nil {
		t.Fatal(err)
	}
	r.addChannel(address, channel)
	r.listed = append(r.listed, &rpc.KeyedAccount{Pubkey: address, Account: &rpc.Account{
		Owner: paymentchannels.ProgramPubkey(), Data: rpc.DataBytesOrJSONFromBytes(r.channels[address.String()]),
	}})
	return channel.Payer
}

func (r *sealedRPC) GetAccountInfoWithOpts(ctx context.Context, account solana.PublicKey, opts *rpc.GetAccountInfoOpts) (*rpc.GetAccountInfoResult, error) {
	if r.unreadable[account] {
		return nil, errors.New("read boom")
	}
	return r.uptoTestRPC.GetAccountInfoWithOpts(ctx, account, opts)
}

// opcodes lists the first data byte of each instruction: 1 is the Ed25519
// verify and the idempotent ATA create, 4 settle_and_seal, 7 distribute.
func opcodes(tx *solana.Transaction) []byte {
	var out []byte
	for _, ix := range tx.Message.Instructions {
		out = append(out, ix.Data[0])
	}
	return out
}

// The program sends a refund it cannot pay to the treasury, so an unusable
// payer account leaves only the seal; otherwise settlement still distributes.
func TestUptoSettleActualDefersAnUnpayableRefund(t *testing.T) {
	sealOnly, full := []byte{1, 4}, []byte{1, 4, 1, 1, 7}
	stranger := testutil.NewPrivateKey().PublicKey()
	for name, tc := range map[string]struct {
		actual  uint64
		account func(r *sealedRPC, payer, ata solana.PublicKey)
		want    []byte
	}{
		"missing":         {300_000, func(*sealedRPC, solana.PublicKey, solana.PublicKey) {}, sealOnly},
		"missing, unused": {0, func(*sealedRPC, solana.PublicKey, solana.PublicKey) {}, sealOnly[1:]},
		"frozen":          {300_000, func(r *sealedRPC, p, _ solana.PublicKey) { r.addTokenAccount(p, testUSDC, 2) }, sealOnly},
		"wrong program":   {300_000, func(r *sealedRPC, p, _ solana.PublicKey) { r.addTokenAccount(p, testUSDC, 1).Owner = stranger }, sealOnly},
		"reassigned owner": {300_000, func(r *sealedRPC, p, ata solana.PublicKey) {
			r.Accounts[ata.String()] = r.addTokenAccount(stranger, testUSDC, 1)
		}, sealOnly},
		"unreadable":  {300_000, func(r *sealedRPC, _, ata solana.PublicKey) { r.unreadable[ata] = true }, sealOnly},
		"usable":      {300_000, func(r *sealedRPC, p, _ solana.PublicKey) { r.addTokenAccount(p, testUSDC, 1) }, full},
		"nothing due": {1_000_000, func(r *sealedRPC, _, ata solana.PublicKey) { r.unreadable[ata] = true }, full},
	} {
		t.Run(name, func(t *testing.T) {
			engine, fake := sealedFixture(t)
			payer := testutil.NewPrivateKey().PublicKey()
			ata, _, _ := solana.FindAssociatedTokenAddress(payer, testUSDC)
			tc.account(fake, payer, ata)
			settlement, err := engine.SettleActual(context.Background(), &UptoVerifiedOpen{
				ChannelID: testutil.NewPrivateKey().PublicKey(), Payer: payer, Payee: engine.feePayer, RentPayer: engine.feePayer,
				Mint: testUSDC, TokenProgram: solana.TokenProgramID, ProgramID: paymentchannels.ProgramPubkey(),
				Distribution: singleSplitTo(engine.feePayer), Deposit: 1_000_000, MaxAmount: 1_000_000,
				ExpiresAt: time.Now().Add(time.Minute).Unix(),
			}, tc.actual)
			if err != nil || !settlement.Success {
				t.Fatalf("SettleActual = %+v, %v", settlement, err)
			}
			if got := opcodes(fake.Sent[0]); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("instructions = %v, want %v", got, tc.want)
			}
		})
	}
}

// A seal without a payout is a settlement like any other: with its outcome
// unknown, the receipt names its own transaction as pending.
func TestUptoSettleActualSealOnlyCanBePending(t *testing.T) {
	shortenSettleWindow(t)
	engine, fake := sealedFixture(t)
	fake.unsendable = testutil.NewPrivateKey().PublicKey()
	_, err := engine.SettleActual(context.Background(), &UptoVerifiedOpen{
		ChannelID: fake.unsendable, Payer: testutil.NewPrivateKey().PublicKey(), Payee: engine.feePayer, RentPayer: engine.feePayer,
		Mint: testUSDC, TokenProgram: solana.TokenProgramID, ProgramID: paymentchannels.ProgramPubkey(),
		Distribution: singleSplitTo(engine.feePayer), Deposit: 1_000_000, MaxAmount: 1_000_000,
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
	}, 300_000)
	var pending *UptoSettlementPendingError
	if !errors.As(err, &pending) || len(fake.failed) < 2 {
		t.Fatalf("error = %v after %d sends, want a pending settlement that was resent", err, len(fake.failed))
	}
	for _, tx := range fake.failed {
		if !reflect.DeepEqual(opcodes(tx), []byte{1, 4}) || tx.Signatures[0].String() != pending.Settlement.Transaction {
			t.Fatalf("sent %v as %s, receipt %+v", opcodes(tx), tx.Signatures[0], pending.Settlement)
		}
	}
}

// A distribute with an unknown outcome is not reported as paid. The next pass
// pays if it never landed; if it did, the program refuses the second one.
func TestUptoDistributeSealedRetriesAnUnknownOutcome(t *testing.T) {
	shortenSettleWindow(t)
	for name, landed := range map[string]bool{"never landed": false, "landed, listed by a stale node": true} {
		t.Run(name, func(t *testing.T) {
			engine, fake := sealedFixture(t)
			fake.unsendable = fake.list(t, engine, nil)
			fake.addTokenAccount(fake.unsendable, testUSDC, 1)
			pass := func(want int) {
				t.Helper()
				if signatures, err := engine.DistributeSealed(context.Background()); err != nil || len(signatures) != want {
					t.Fatalf("signatures = %v, err %v, want %d", signatures, err, want)
				}
			}
			pass(0)
			if len(fake.failed) < 2 {
				t.Fatalf("sends = %d, want a resend", len(fake.failed))
			}
			if landed {
				fake.sendErr = &jsonrpc.RPCError{Code: -32002, Message: "Transaction simulation failed"}
				pass(0)
				return
			}
			fake.unsendable, fake.failed = solana.PublicKey{}, nil
			pass(1)
		})
	}
}

func TestUptoDistributeSealedWaitsForTheRefundAccount(t *testing.T) {
	now := time.Now().Unix()
	for name, tc := range map[string]struct {
		openedAt int64
		usable   bool
		mutate   func(*pcgen.Channel)
		want     int
	}{
		"before the deadline": {openedAt: now - 890},
		"after the deadline":  {openedAt: now - 900, want: 1},
		"the channel's delay": {openedAt: now - 900, mutate: func(c *pcgen.Channel) { c.GracePeriod = 1_800 }},
		"account is back":     {openedAt: now, usable: true, want: 1},
		"payer withdrew":      {openedAt: now, mutate: func(c *pcgen.Channel) { c.PayerWithdrawnAt = 1 }, want: 1},
		"nothing due":         {openedAt: now, mutate: func(c *pcgen.Channel) { c.Settlement.Settled = c.Deposit }, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			engine, fake := sealedFixture(t)
			fake.openedAt = tc.openedAt
			payer := fake.list(t, engine, tc.mutate)
			if tc.usable {
				fake.addTokenAccount(payer, testUSDC, 1)
			}
			signatures, err := engine.DistributeSealed(context.Background())
			if err != nil || len(signatures) != tc.want || len(fake.Sent) != tc.want {
				t.Fatalf("signatures = %v, sent %d, err %v, want %d", signatures, len(fake.Sent), err, tc.want)
			}
			if tc.want == 1 {
				if got := opcodes(fake.Sent[0]); !reflect.DeepEqual(got, []byte{1, 1, 7}) {
					t.Fatalf("instructions = %v, want the two ATA creates and distribute", got)
				}
			}
			if tc.openedAt == now && fake.timeLookups != 0 {
				t.Fatal("a payout that need not wait must not depend on the block time")
			}
		})
	}
}

// On a node that pruned the open's blocks the first block it still has keeps
// moving; the time this engine first saw the channel waiting ends the wait.
func TestUptoDistributeSealedEndsTheWaitOnAPrunedNode(t *testing.T) {
	engine, fake := sealedFixture(t)
	fake.list(t, engine, nil)
	channel := fake.listed[0].Pubkey
	pass := func(want int) {
		t.Helper()
		fake.openedAt = time.Now().Unix()
		if signatures, err := engine.DistributeSealed(context.Background()); err != nil || len(signatures) != want {
			t.Fatalf("signatures = %v, err %v, want %d", signatures, err, want)
		}
	}
	pass(0)
	engine.waiting[channel] = engine.waiting[channel].Add(-890 * time.Second)
	pass(0)
	engine.waiting[channel] = engine.waiting[channel].Add(-10 * time.Second)
	pass(1)
	if len(engine.waiting) != 0 {
		t.Fatal("a distributed channel is no longer waiting")
	}
}

func TestUptoDistributeSealedForgetsChannelsPaidOutElsewhere(t *testing.T) {
	engine, fake := sealedFixture(t)
	fake.list(t, engine, nil)
	fake.openedAt = time.Now().Unix()
	pass := func(want int) {
		t.Helper()
		_, err := engine.DistributeSealed(context.Background())
		if (err != nil) != (fake.listErr != nil) || len(engine.waiting) != want {
			t.Fatalf("waiting = %d, err %v, want %d", len(engine.waiting), err, want)
		}
	}
	pass(1)
	fake.listErr = errors.New("node unavailable")
	pass(1)
	fake.listed, fake.listErr = nil, nil
	pass(0)
}

// The program would send the recipient's share to the treasury too, so an
// unusable recipient account holds the payout back, whatever the deadline.
func TestUptoDistributeSealedWaitsForTheRecipientAccount(t *testing.T) {
	publisher := testutil.NewPrivateKey().PublicKey()
	for name, tc := range map[string]struct {
		recipient solana.PublicKey // zero: the fee payer
		state     byte             // zero: no account
		settled   uint64
		want      int
	}{
		"missing":                 {publisher, 0, 300_000, 0},
		"frozen":                  {publisher, 2, 300_000, 0},
		"usable":                  {publisher, 1, 300_000, 1},
		"missing, nothing earned": {publisher, 0, 0, 1},
		"fee payer, missing":      {solana.PublicKey{}, 0, 300_000, 1},
		"fee payer, frozen":       {solana.PublicKey{}, 2, 300_000, 0},
	} {
		t.Run(name, func(t *testing.T) {
			engine, fake := sealedFixture(t)
			fake.openedAt -= 10_000
			recipient := tc.recipient
			if recipient.IsZero() {
				recipient = engine.feePayer
			}
			engine.cfg.Recipient = recipient.String()
			if tc.state != 0 {
				fake.addTokenAccount(recipient, testUSDC, tc.state)
			}
			fake.list(t, engine, func(c *pcgen.Channel) {
				c.DistributionHash = DistributionHash(singleSplitTo(recipient))
				c.Settlement.Settled = tc.settled
			})
			signatures, err := engine.DistributeSealed(context.Background())
			if err != nil || len(signatures) != tc.want {
				t.Fatalf("signatures = %v, err %v, want %d", signatures, err, tc.want)
			}
		})
	}
}

func TestUptoDistributeSealedSkipsForeignChannels(t *testing.T) {
	engine, fake := sealedFixture(t)
	stranger := testutil.NewPrivateKey().PublicKey()
	for _, mutate := range []func(*pcgen.Channel){
		func(c *pcgen.Channel) { c.Status = uint8(pcgen.ChannelStatus_Open) },
		func(c *pcgen.Channel) { c.Status = uint8(pcgen.ChannelStatus_Distributed) },
		func(c *pcgen.Channel) { c.Payee = stranger },
		func(c *pcgen.Channel) { c.RentPayer = stranger },
		func(c *pcgen.Channel) { c.Mint = stranger },
		// A batch-settlement channel differs only in its signer, the payer.
		func(c *pcgen.Channel) { c.AuthorizedSigner = c.Payer },
		func(c *pcgen.Channel) { c.DistributionHash = DistributionHash(singleSplitTo(stranger)) },
	} {
		fake.addTokenAccount(fake.list(t, engine, mutate), testUSDC, 1)
	}
	fake.addTokenAccount(fake.list(t, engine, nil), testUSDC, 1)
	fake.listed[len(fake.listed)-1].Pubkey = stranger
	fake.listed = append(fake.listed, nil, &rpc.KeyedAccount{Account: &rpc.Account{Data: rpc.DataBytesOrJSONFromBytes([]byte{1, 2})}})
	if signatures, err := engine.DistributeSealed(context.Background()); err != nil || len(signatures)+len(fake.Sent) != 0 {
		t.Fatalf("signatures = %v, sent %d, err %v, want none", signatures, len(fake.Sent), err)
	}

	// The node-side filters match a channel that is ours.
	fake.listed = nil
	fake.list(t, engine, nil)
	data := fake.listed[0].Account.Data.GetBinary()
	for _, filter := range fake.filters {
		if filter.Memcmp == nil {
			if int(filter.DataSize) != len(data) {
				t.Fatalf("dataSize filter %d, channel account is %d bytes", filter.DataSize, len(data))
			}
		} else if !bytes.HasPrefix(data[filter.Memcmp.Offset:], filter.Memcmp.Bytes) {
			t.Fatalf("filter at offset %d does not match our channel", filter.Memcmp.Offset)
		}
	}
}

func TestUptoDistributeSealedContinuesPastAFailingChannel(t *testing.T) {
	shortenSettleWindow(t)
	engine, fake := sealedFixture(t)
	unreadable, _, _ := solana.FindAssociatedTokenAddress(fake.list(t, engine, nil), testUSDC)
	fake.unreadable[unreadable] = true
	fake.unsendable = fake.list(t, engine, nil)
	fake.addTokenAccount(fake.unsendable, testUSDC, 1)
	// An open slot without a block time fails only the channel that must wait.
	fake.list(t, engine, func(c *pcgen.Channel) { c.OpenSlot = 99 })
	fake.addTokenAccount(fake.list(t, engine, nil), testUSDC, 1)
	signatures, err := engine.DistributeSealed(context.Background())
	if err != nil || len(signatures) != 1 {
		t.Fatalf("signatures = %v, err %v, want the healthy channel's", signatures, err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := engine.DistributeSealed(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the cancellation", err)
	}
	fake.listErr = errors.New("list boom")
	if _, err := engine.DistributeSealed(context.Background()); err == nil {
		t.Fatal("a failed lookup must be reported")
	}
	engine.SetRPCForTests(testutil.NewFakeRPC())
	if _, err := engine.DistributeSealed(context.Background()); err == nil {
		t.Fatal("an RPC client without the lookups must be reported")
	}
}
