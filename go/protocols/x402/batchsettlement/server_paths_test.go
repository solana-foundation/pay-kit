package batchsettlement

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

// opened is a world whose channel was opened by a committed deposit of
// 5000 at a price of 1000, so the store holds cumulative 1000.
type opened struct {
	w            *world
	requirements Requirements
	terms        Terms
	channel      *Channel
}

func newOpened(t *testing.T) opened {
	t.Helper()
	w := newWorld(t, nil)
	ctx := context.Background()
	requirements := w.requirements()
	terms := w.terms(requirements)
	channel, payload, err := BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	access, err := w.server.VerifyAndReservePayment(ctx, w.header(requirements, payload), "0.001")
	if err != nil {
		t.Fatal(err)
	}
	w.rpc.onSend = func([]byte) { w.openOnChain(channel, 5000) }
	if err := w.server.MarkHandlerSucceeded(ctx, access.Outcome); err != nil {
		t.Fatal(err)
	}
	response, err := w.server.FinishCommit(ctx, access.Outcome)
	if err != nil {
		t.Fatal(err)
	}
	if err := channel.ApplyPaymentResponse(response, requirements, *payload.Voucher); err != nil {
		t.Fatal(err)
	}
	w.rpc.onSend = nil
	return opened{w: w, requirements: requirements, terms: terms, channel: channel}
}

func (o opened) verify(t *testing.T, payload Payload) error {
	t.Helper()
	outcome, err := o.w.server.VerifyPayment(context.Background(), o.w.header(o.requirements, payload), "0.001")
	if err == nil {
		outcome.Release() // An accepted verify holds the channel's in-flight slot.
	}
	return err
}

func (o opened) record(t *testing.T, mutate func(*ChannelRecord)) {
	t.Helper()
	ctx := context.Background()
	record, err := o.w.store.Get(ctx, o.channel.ID.String())
	if err != nil || record == nil {
		t.Fatalf("record: %v", err)
	}
	mutate(record)
	if err := o.w.store.Put(ctx, record); err != nil {
		t.Fatal(err)
	}
}

func TestServerRefusesVouchersOnUnusableChannels(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ChannelRecord)
		code   Code
	}{
		{"sealed", func(r *ChannelRecord) { r.Sealed = true }, CodeCloseState},
		{"closing", func(r *ChannelRecord) { r.CloseRequestedAtSeconds = new(int64) }, CodeChannelClosing},
	}
	for _, tc := range cases {
		o := newOpened(t)
		o.record(t, tc.mutate)
		payload, err := o.channel.VoucherPayload(o.w.payer, o.terms.Amount)
		if err != nil {
			t.Fatal(err)
		}
		if got := codeOf(t, o.verify(t, payload)); got != tc.code {
			t.Errorf("%s: code %s, want %s", tc.name, got, tc.code)
		}
	}

	o := newOpened(t)
	stranger := &Channel{ID: o.channel.ID, Config: o.channel.Config, Charged: 0, Deposit: 5000}
	stranger.Config.Salt = "1"
	id, err := DeriveChannelID(stranger.Config, o.requirements.Extra.FeePayer, paymentchannels.ProgramPubkey())
	if err != nil {
		t.Fatal(err)
	}
	stranger.ID = id
	payload, err := stranger.VoucherPayload(o.w.payer, o.terms.Amount)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.verify(t, payload); codeOf(t, err) != CodeChannelState || !strings.Contains(err.Error(), "open one with a deposit") {
		t.Errorf("voucher for an unknown channel: %v", err)
	}
}

func TestServerTopsUpAnOpenChannel(t *testing.T) {
	o := newOpened(t)
	payload, err := BuildTopUp(o.w.payer, o.channel, o.terms, 3000, solana.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := o.w.server.VerifyPayment(context.Background(), o.w.header(o.requirements, payload), "0.001")
	if err != nil {
		t.Fatalf("top up: %v", err)
	}
	if outcome.OpensChannel || outcome.MaxClaimable != 2000 {
		t.Fatalf("top up outcome %+v", outcome)
	}
	outcome.Release()
	// A top up the payer cannot fund is refused before the sponsor signs.
	payload, err = BuildTopUp(o.w.payer, o.channel, o.terms, 2_000_000, solana.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.verify(t, payload); codeOf(t, err) != CodeSettlementSimulation {
		t.Fatalf("unfunded top up: %v", err)
	}
}

func TestServerRefundAcceptsOnlyTheAcceptedCumulative(t *testing.T) {
	o := newOpened(t)
	refund, err := BuildRefund(o.w.payer, o.channel)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := o.w.server.VerifyPayment(context.Background(), o.w.header(o.requirements, refund), "0.001")
	if err != nil || outcome.MaxClaimable != 1000 {
		t.Fatalf("refund at the accepted cumulative: %+v %v", outcome, err)
	}
	outcome.Release()

	behind := *o.channel
	behind.Charged = 0
	stale, err := BuildRefund(o.w.payer, &behind)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.verify(t, stale); codeOf(t, err) != CodeCloseState {
		t.Errorf("refund below the accepted cumulative: %v", err)
	}

	withAmount := refund
	withAmount.Amount = ptr("1")
	if err := o.verify(t, withAmount); codeOf(t, err) != CodeCloseAmountUnsupported {
		t.Errorf("refund naming an amount: %v", err)
	}
	withClose := refund
	withClose.CloseAuthorization = &CloseAuthorization{ValidBefore: 1, Signature: "s"}
	if err := o.verify(t, withClose); codeOf(t, err) != CodeCloseAuthorization {
		t.Errorf("client-authored close authorization: %v", err)
	}

	o.record(t, func(r *ChannelRecord) { r.ReceiverBinding = nil })
	if err := o.verify(t, refund); codeOf(t, err) != CodeReceiverBindingUnavailable {
		t.Errorf("refund without a recorded binding: %v", err)
	}
	o.record(t, func(r *ChannelRecord) { r.ReceiverBinding = ptr(o.w.payer.PublicKey().String()) })
	if err := o.verify(t, refund); codeOf(t, err) != CodeReceiverAuthorizerMismatch {
		t.Errorf("refund bound to another authorizer: %v", err)
	}

	// A payer-signed request_close carries its own binding.
	closeTx := func(edit func([]solana.Instruction) []solana.Instruction) string {
		instructions := []solana.Instruction{
			solana.NewInstruction(paymentchannels.ProgramPubkey(), solana.AccountMetaSlice{
				{PublicKey: o.w.payer.PublicKey(), IsSigner: true, IsWritable: true}, {PublicKey: o.channel.ID, IsWritable: true},
			}, []byte{requestCloseDiscriminator}),
			memoIx(o.terms.Memo),
		}
		if edit != nil {
			instructions = edit(instructions)
		}
		k := &setupKit{w: o.w}
		return k.sign(t, o.terms.FeePayer, instructions)
	}
	signed := refund
	signed.Transaction = ptr(closeTx(nil))
	if err := o.verify(t, signed); err != nil {
		t.Errorf("refund with a request_close: %v", err)
	}
	signed.Transaction = ptr(closeTx(func(ix []solana.Instruction) []solana.Instruction { return ix[:1] }))
	if err := o.verify(t, signed); codeOf(t, err) != CodeRefundTransaction {
		t.Errorf("request_close without the memo: %v", err)
	}
}

func TestServerRefusesRefundsForUnknownChannels(t *testing.T) {
	w := newWorld(t, nil)
	requirements := w.requirements()
	terms := w.terms(requirements)
	channel, _, err := BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	refund, err := BuildRefund(w.payer, channel)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.server.VerifyPayment(context.Background(), w.header(requirements, refund), "0.001"); codeOf(t, err) != CodeChannelState {
		t.Errorf("refund for a channel never opened: %v", err)
	}
	server := refund
	server.Voucher = nil
	server.Authorization = &Authorization{Type: "refund"}
	if _, err := w.server.VerifyPayment(context.Background(), w.header(requirements, server), "0.001"); codeOf(t, err) != CodePayloadType {
		t.Errorf("server-mode refund: %v", err)
	}
}

func TestServerRefusesEnvelopeDrift(t *testing.T) {
	o := newOpened(t)
	payload, err := o.channel.VoucherPayload(o.w.payer, o.terms.Amount)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(version uint64, body Payload) string {
		raw, err := json.Marshal(PaymentPayload{X402Version: version, Accepted: o.requirements, Payload: body})
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	ctx := context.Background()
	if _, err := o.w.server.VerifyPayment(ctx, encode(1, payload), "0.001"); codeOf(t, err) != CodeX402Version {
		t.Errorf("x402Version 1: %v", err)
	}
	authorization := Payload{Type: PayloadAuthorization, ChannelConfig: payload.ChannelConfig, Authorization: &Authorization{Type: "voucher"}}
	if _, err := o.w.server.VerifyPayment(ctx, encode(X402Version, authorization), "0.001"); codeOf(t, err) != CodePayloadType {
		t.Errorf("authorization payload: %v", err)
	}
	for name, header := range map[string]string{"not base64": "%%", "not JSON": base64.StdEncoding.EncodeToString([]byte("{"))} {
		if _, err := o.w.server.VerifyPayment(ctx, header, "0.001"); !errors.Is(err, ErrInvalidPayment) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestServerRefusesDepositsThatCannotLand(t *testing.T) {
	ctx := context.Background()
	deposit := func(w *world, amount uint64, mutate func(*Channel, *Payload)) error {
		t.Helper()
		requirements := w.requirements()
		channel, payload, err := BuildDeposit(w.payer, requirements, w.terms(requirements), amount, solana.Hash{}, w.openSlot)
		if err != nil {
			t.Fatal(err)
		}
		if mutate != nil {
			mutate(channel, &payload)
		}
		_, err = w.server.VerifyPayment(ctx, w.header(requirements, payload), "0.001")
		return err
	}

	w := newWorld(t, nil)
	if err := deposit(w, 2_000_000, nil); codeOf(t, err) != CodeSettlementSimulation {
		t.Errorf("deposit above the payer balance: %v", err)
	}

	w = newWorld(t, nil)
	payToToken, err := ata(w.payTo, w.mint, w.tokenPgm)
	if err != nil {
		t.Fatal(err)
	}
	frozen := tokenAccount(w.mint, w.payTo, 0)
	frozen[tokenAccountStateOffset] = tokenAccountFrozen
	w.rpc.put(payToToken, w.tokenPgm, frozen)
	if err := deposit(w, 5000, nil); codeOf(t, err) != CodeSettlementSimulation || !strings.Contains(err.Error(), "frozen") {
		t.Errorf("frozen payTo account: %v", err)
	}
	delete(w.rpc.accounts, payToToken)
	if err := deposit(w, 5000, nil); codeOf(t, err) != CodeSettlementSimulation || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing payTo account: %v", err)
	}

	w = newWorld(t, nil)
	w.rpc.put(w.mint, solana.SystemProgramID, make([]byte, 82))
	if err := deposit(w, 5000, nil); codeOf(t, err) != CodeTokenProgram {
		t.Errorf("mint owned by another program: %v", err)
	}

	w = newWorld(t, nil)
	if err := deposit(w, 5000, func(c *Channel, p *Payload) { w.openOnChain(c, 5000) }); codeOf(t, err) != CodeChannelState {
		t.Errorf("channel already open onchain without a record: %v", err)
	}

	w = newWorld(t, nil)
	if err := deposit(w, 5000, func(c *Channel, p *Payload) {
		c.Charged = 1000
		voucher, err := c.nextVoucher(w.payer, 1000)
		if err != nil {
			t.Fatal(err)
		}
		p.Voucher = &voucher
	}); codeOf(t, err) != CodeCumulativeAmountMismatch {
		t.Errorf("first voucher above the price: %v", err)
	}

	w = newWorld(t, nil)
	if err := deposit(w, 5000, func(_ *Channel, p *Payload) { p.Deposit.Amount = "x" }); err == nil {
		t.Error("a malformed deposit amount was accepted")
	}
	w = newWorld(t, nil)
	if err := deposit(w, 5000, func(_ *Channel, p *Payload) { p.Deposit.Transaction = "!!" }); codeOf(t, err) != CodeSetupTransaction {
		t.Errorf("undecodable setup: %v", err)
	}
}

func TestUnusableSettlementAccount(t *testing.T) {
	mint, owner, program := newKeySigner(3).PublicKey(), newKeySigner(4).PublicKey(), solana.TokenProgramID
	extended := func(tail ...byte) []byte {
		data := tokenAccount(mint, owner, 0)
		data = append(data, tokenAccountTypeByte)
		return append(data, tail...)
	}
	immutable := []byte{extensionImmutableOwner, 0, 0, 0}
	cases := []struct {
		name  string
		owner solana.PublicKey
		data  []byte
		want  string
	}{
		{"initialized", program, tokenAccount(mint, owner, 0), ""},
		{"immutable owner extension", program, extended(immutable...), ""},
		{"zero padding after extensions", program, extended(append(immutable, 0, 0, 0)...), ""},
		{"foreign program", solana.SystemProgramID, tokenAccount(mint, owner, 0), "declared token program"},
		{"short", program, make([]byte, 10), "not an initialized token account"},
		{"other mint", program, tokenAccount(owner, owner, 0), "holds mint"},
		{"other owner", program, tokenAccount(mint, mint, 0), "is owned by"},
		{"uninitialized", program, func() []byte { d := tokenAccount(mint, owner, 0); d[tokenAccountStateOffset] = 0; return d }(), "account state 0"},
		{"not an account type", program, append(tokenAccount(mint, owner, 0), 1), "extension 1"},
		{"transfer hook extension", program, extended(14, 0, 0, 0), "extension 14"},
		{"truncated header", program, extended(7, 0), "extension 65535"},
		{"overlong extension", program, extended(7, 0, 9, 0), "extension 65535"},
		{"trailing garbage", program, extended(append(immutable, 0, 1)...), "extension 65535"},
	}
	for _, tc := range cases {
		got := unusableSettlementAccount(&account{owner: tc.owner, data: tc.data}, owner, mint, program)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDecodeChannelAccountRefusesForeignAccounts(t *testing.T) {
	o := newOpened(t)
	server := o.w.server
	if _, err := server.fetchChannel(context.Background(), o.channel.ID); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	good, ok := o.w.rpc.accounts[o.channel.ID]
	if !ok {
		t.Fatal("no channel account")
	}
	cases := []struct {
		name string
		acc  account
		want string
	}{
		{"foreign owner", account{owner: solana.SystemProgramID, data: good.data}, "not the configured program"},
		{"empty", account{owner: server.programID}, "empty account data"},
		{"other discriminator", account{owner: server.programID, data: []byte{channelAccountDiscriminator + 1}}, "discriminator"},
		{"truncated", account{owner: server.programID, data: good.data[:8]}, "decode failed"},
	}
	for _, tc := range cases {
		acc := tc.acc
		if _, err := server.decodeChannelAccount(o.channel.ID, &acc); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	missing := newKeySigner(9).PublicKey()
	if _, err := server.fetchChannel(context.Background(), missing); codeOf(t, err) != CodeChannelState {
		t.Errorf("missing channel: %v", err)
	}
	if observed, err := server.observeChannel(context.Background(), missing, 0); err != nil || observed.channel != nil {
		t.Errorf("observing a missing channel: %+v %v", observed, err)
	}
	if _, err := server.observeChannel(context.Background(), o.channel.ID, o.w.rpc.slot+1); err == nil {
		t.Error("a read behind the recorded slot was accepted")
	}
}

func TestDepositCeilingRefusesOverflow(t *testing.T) {
	o := newOpened(t)
	o.record(t, func(r *ChannelRecord) { r.Deposit = ^uint64(0) - 10 })
	payload, err := BuildTopUp(o.w.payer, o.channel, o.terms, 11, solana.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.verify(t, payload); codeOf(t, err) != CodeChannelState {
		t.Errorf("deposit overflow: %v", err)
	}
}

// One voucher has one outcome across retries: in progress while its lease
// is held, resumable once its handler succeeded, replayed once committed.
func TestVoucherRetriesFollowTheReservationStages(t *testing.T) {
	o := newOpened(t)
	ctx := context.Background()
	payload, err := o.channel.VoucherPayload(o.w.payer, o.terms.Amount)
	if err != nil {
		t.Fatal(err)
	}
	header := o.w.header(o.requirements, payload)
	first, err := o.w.server.VerifyAndReservePayment(ctx, header, "0.001")
	if err != nil || first.Kind != AccessServe {
		t.Fatalf("first: %+v %v", first, err)
	}
	first.Outcome.Release() // a crash before the handler finished: the lease stays durable
	retry, err := o.w.server.VerifyAndReservePayment(ctx, header, "0.001")
	if err != nil || retry.Kind != AccessInProgress {
		t.Fatalf("retry while the lease is held: %+v %v", retry, err)
	}
	if err := o.w.server.MarkHandlerSucceeded(ctx, first.Outcome); err != nil {
		t.Fatal(err)
	}
	resumed, err := o.w.server.VerifyAndReservePayment(ctx, header, "0.001")
	if err != nil || resumed.Kind != AccessResume {
		t.Fatalf("retry after the handler succeeded: %+v %v", resumed, err)
	}
	response, err := o.w.server.FinishCommit(ctx, resumed.Outcome)
	if err != nil || response.Extra == nil || *response.Extra.ChargedAmount != "1000" {
		t.Fatalf("finish: %+v %v", response, err)
	}
	replay, err := o.w.server.VerifyAndReservePayment(ctx, header, "0.001")
	if err != nil || replay.Kind != AccessReplay || replay.Response == nil {
		t.Fatalf("retry after commit: %+v %v", replay, err)
	}
	if err := o.w.server.MarkHandlerSucceeded(ctx, &Outcome{ChannelID: o.channel.ID.String()}); codeOf(t, err) != CodePayloadType {
		t.Fatalf("marking an unreserved outcome: %v", err)
	}
}

func TestReservationFollowsTheOnchainChannel(t *testing.T) {
	ctx := context.Background()
	voucher := func(o opened) string {
		payload, err := o.channel.VoucherPayload(o.w.payer, o.terms.Amount)
		if err != nil {
			t.Fatal(err)
		}
		return o.w.header(o.requirements, payload)
	}

	// An aged snapshot is refreshed from chain before anything is reserved.
	stale := func(r *ChannelRecord) { r.ObservedAtSeconds = 0 }
	o := newOpened(t)
	o.record(t, stale)
	delete(o.w.rpc.accounts, o.channel.ID)
	if _, err := o.w.server.VerifyAndReservePayment(ctx, voucher(o), "0.001"); err == nil {
		t.Fatal("a voucher on a channel gone from chain was reserved")
	}

	o = newOpened(t)
	o.record(t, stale)
	o.putChannel(t, func(c *pcgen.Channel) { c.ClosureStartedAt = 77 })
	if _, err := o.w.server.VerifyAndReservePayment(ctx, voucher(o), "0.001"); codeOf(t, err) != CodeChannelClosing {
		t.Fatalf("a channel closing onchain: %v", err)
	}
	record, err := o.w.store.Get(ctx, o.channel.ID.String())
	if err != nil || record.CloseRequestedAtSeconds == nil || *record.CloseRequestedAtSeconds != 77 {
		t.Fatalf("the onchain close was not fenced into the record: %+v %v", record, err)
	}

	o = newOpened(t)
	o.record(t, func(r *ChannelRecord) { r.ObservedAtSeconds, r.ObservedSlot = 0, o.w.rpc.slot+5 })
	if _, err := o.w.server.VerifyAndReservePayment(ctx, voucher(o), "0.001"); err == nil {
		t.Fatal("a read behind the recorded slot authorized a voucher")
	}

	o = newOpened(t)
	o.record(t, func(r *ChannelRecord) { r.GracePeriodSeconds = new(uint32) })
	if _, err := o.w.server.VerifyAndReservePayment(ctx, voucher(o), "0.001"); err == nil {
		t.Fatal("a channel with another grace period was reserved")
	}

	o = newOpened(t)
	o.record(t, func(r *ChannelRecord) { r.Binding = &ChannelBinding{Scheme: Scheme} })
	if _, err := o.w.server.VerifyAndReservePayment(ctx, voucher(o), "0.001"); err != nil {
		t.Fatalf("a partial binding completed from chain: %v", err)
	}
	record, err = o.w.store.Get(ctx, o.channel.ID.String())
	if err != nil || record.Binding == nil || !record.Binding.IsComplete() {
		t.Fatalf("binding after completion: %+v %v", record, err)
	}
}

// putChannel rewrites the channel account the open created.
func (o opened) putChannel(t *testing.T, mutate func(*pcgen.Channel)) {
	t.Helper()
	acc := o.w.rpc.accounts[o.channel.ID]
	var channel pcgen.Channel
	if err := channel.UnmarshalWithDecoder(bin.NewBorshDecoder(acc.data)); err != nil {
		t.Fatal(err)
	}
	mutate(&channel)
	var buf bytes.Buffer
	if err := channel.MarshalWithEncoder(bin.NewBorshEncoder(&buf)); err != nil {
		t.Fatal(err)
	}
	o.w.rpc.put(o.channel.ID, acc.owner, buf.Bytes())
}

func TestNewServerRefusesUnsafeConfigs(t *testing.T) {
	w := newWorld(t, nil)
	base := func() Config {
		return Config{
			PayTo: w.payTo.String(), Cluster: "devnet", FeePayerSigner: w.sponsor, Currency: w.mint.String(), Decimals: 6,
			RPC: w.rpc, MaxTimeoutSeconds: 300, WithdrawDelay: testWithdrawDelay,
		}
	}
	negative, huge := int64(-1), int64(testWithdrawDelay)
	for name, mutate := range map[string]func(*Config){
		"no signer":             func(c *Config) { c.FeePayerSigner = nil },
		"bad payTo":             func(c *Config) { c.PayTo = "x" },
		"bad receiver":          func(c *Config) { bad := "x"; c.ReceiverAuthorizer = &bad },
		"bad program":           func(c *Config) { bad := "x"; c.ProgramID = &bad },
		"native SOL":            func(c *Config) { c.Currency = "SOL" },
		"bad currency":          func(c *Config) { c.Currency = "not-a-mint" },
		"short delay":           func(c *Config) { c.WithdrawDelay = 10 },
		"negative snapshot age": func(c *Config) { c.ChannelSnapshotMaxAgeSeconds = &negative },
		"snapshot past delay":   func(c *Config) { c.ChannelSnapshotMaxAgeSeconds = &huge },
		"no versions":           func(c *Config) { c.TransactionVersions = []txv1.Version{} },
		"version two":           func(c *Config) { c.TransactionVersions = []txv1.Version{2} },
	} {
		config := base()
		mutate(&config)
		if _, err := NewServer(config, NewMemoryStore()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewServer(base(), nil); err == nil {
		t.Error("a server without a store was built")
	}
	server, err := NewServer(base(), NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	if !server.FeePayer().Equals(w.sponsor.PublicKey()) {
		t.Fatalf("fee payer %s", server.FeePayer())
	}
}

func TestFinishCommitRefusesUnreservedOutcomes(t *testing.T) {
	o := newOpened(t)
	if _, err := o.w.server.FinishCommit(context.Background(), &Outcome{ChannelID: o.channel.ID.String()}); codeOf(t, err) != CodePayloadType {
		t.Fatalf("an unreserved outcome committed: %v", err)
	}
}

// The sponsor broadcasts a co-signed deposit only after a clean
// simulation; a deposit that lands but fails onchain is reported as such.
func TestDepositCommitRefusesFailingTransactions(t *testing.T) {
	ctx := context.Background()
	commit := func(w *world) error {
		t.Helper()
		requirements := w.requirements()
		channel, payload, err := BuildDeposit(w.payer, requirements, w.terms(requirements), 5000, solana.Hash{}, w.openSlot)
		if err != nil {
			t.Fatal(err)
		}
		access, err := w.server.VerifyAndReservePayment(ctx, w.header(requirements, payload), "0.001")
		if err != nil {
			t.Fatal(err)
		}
		w.rpc.onSend = func([]byte) { w.openOnChain(channel, 5000) }
		if err := w.server.MarkHandlerSucceeded(ctx, access.Outcome); err != nil {
			t.Fatal(err)
		}
		_, err = w.server.FinishCommit(ctx, access.Outcome)
		return err
	}
	w := newWorld(t, nil)
	w.rpc.simulation = &rpc.SimulateTransactionResult{Err: "InstructionError", Logs: []string{"insufficient funds"}}
	if err := commit(w); codeOf(t, err) != CodeSettlementSimulation || len(w.rpc.sent) != 0 {
		t.Fatalf("failed simulation: %v, sent %d", err, len(w.rpc.sent))
	}
	w = newWorld(t, nil)
	w.rpc.failed = map[solana.Signature]bool{}
	w.rpc.onSend = nil
	sendHook := func(wire []byte) {
		tx, err := txv1.Decode(wire)
		if err != nil {
			t.Fatal(err)
		}
		w.rpc.failed[tx.Signatures[0]] = true
	}
	requirements := w.requirements()
	channel, payload, err := BuildDeposit(w.payer, requirements, w.terms(requirements), 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	access, err := w.server.VerifyAndReservePayment(ctx, w.header(requirements, payload), "0.001")
	if err != nil {
		t.Fatal(err)
	}
	w.rpc.onSend = func(wire []byte) { sendHook(wire); w.openOnChain(channel, 5000) }
	if err := w.server.MarkHandlerSucceeded(ctx, access.Outcome); err != nil {
		t.Fatal(err)
	}
	if _, err := w.server.FinishCommit(ctx, access.Outcome); codeOf(t, err) != CodeSettlementSimulation {
		t.Fatalf("a deposit that landed and failed: %v", err)
	}
}

// A refund closes at the accepted cumulative only while the channel can
// still be closed onchain and has not settled past it.
func TestRefundFollowsTheOnchainChannel(t *testing.T) {
	cases := map[string]func(*pcgen.Channel){
		"finalized onchain":      func(c *pcgen.Channel) { c.Status = 9 },
		"settled past the close": func(c *pcgen.Channel) { c.Settlement.Settled = 5000 },
	}
	for name, mutate := range cases {
		o := newOpened(t)
		o.putChannel(t, mutate)
		refund, err := BuildRefund(o.w.payer, o.channel)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.verify(t, refund); codeOf(t, err) != CodeCloseState {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDepositRefusesAStaleBlockhashOrMissingAccounts(t *testing.T) {
	ctx := context.Background()
	deposit := func(w *world) error {
		requirements := w.requirements()
		_, payload, err := BuildDeposit(w.payer, requirements, w.terms(requirements), 5000, solana.Hash{}, w.openSlot)
		if err != nil {
			t.Fatal(err)
		}
		_, err = w.server.VerifyPayment(ctx, w.header(requirements, payload), "0.001")
		return err
	}
	w := newWorld(t, nil)
	w.rpc.staleBlockhash = true
	if err := deposit(w); codeOf(t, err) != CodeSettlementSimulation {
		t.Errorf("stale blockhash: %v", err)
	}
	w = newWorld(t, nil)
	payerToken, err := ata(w.payer.PublicKey(), w.mint, w.tokenPgm)
	if err != nil {
		t.Fatal(err)
	}
	delete(w.rpc.accounts, payerToken)
	if err := deposit(w); codeOf(t, err) != CodeSettlementSimulation {
		t.Errorf("payer token account missing: %v", err)
	}
	w = newWorld(t, nil)
	delete(w.rpc.accounts, w.mint)
	if err := deposit(w); err == nil {
		t.Error("a deposit for a missing mint was accepted")
	}
}

// A record without its complete deployment binding is completed only from
// a confirmed channel that matches the payload's channel config.
func TestBindingCompletionRefusesADriftedOnchainChannel(t *testing.T) {
	o := newOpened(t)
	o.record(t, func(r *ChannelRecord) { r.Binding = &ChannelBinding{Scheme: Scheme} })
	o.putChannel(t, func(c *pcgen.Channel) { c.GracePeriod++ })
	payload, err := o.channel.VoucherPayload(o.w.payer, o.terms.Amount)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.w.server.VerifyAndReservePayment(context.Background(), o.w.header(o.requirements, payload), "0.001"); codeOf(t, err) != CodeChannelState {
		t.Fatalf("binding completed from a drifted channel: %v", err)
	}
}
