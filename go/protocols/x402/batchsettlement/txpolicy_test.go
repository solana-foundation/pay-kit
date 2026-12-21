package batchsettlement

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	"github.com/solana-foundation/pay-kit/go/protocols/x402"
)

const (
	setupSalt    uint64 = 77
	setupDeposit uint64 = 5000
)

// setupKit builds the open and top_up transactions a client would, with a
// fixed salt, so each test can change one instruction and re-sign.
type setupKit struct {
	w       *world
	terms   Terms
	config  ChannelConfig
	channel solana.PublicKey
	slot    uint64
}

func newSetupKit(t *testing.T) *setupKit {
	t.Helper()
	w := newWorld(t, nil)
	requirements := w.requirements()
	terms := w.terms(requirements)
	payer := w.payer.PublicKey()
	channel, _, err := paymentchannels.FindChannelPDAForProgram(payer, terms.FeePayer, terms.Mint, payer, setupSalt, w.openSlot, paymentchannels.ProgramPubkey())
	if err != nil {
		t.Fatal(err)
	}
	config := ChannelConfig{
		Payer: payer.String(), PayerAuthorizer: payer.String(), Receiver: requirements.PayTo,
		ReceiverAuthorizer: requirements.Extra.ReceiverAuthorizer, Token: requirements.Asset,
		WithdrawDelay: terms.WithdrawDelay, Salt: strconv.FormatUint(setupSalt, 10), OpenSlot: w.openSlot,
	}
	return &setupKit{w: w, terms: terms, config: config, channel: channel, slot: w.rpc.slot}
}

func (k *setupKit) open(t *testing.T, mutate func(*paymentchannels.OpenChannelParams)) solana.Instruction {
	t.Helper()
	params := paymentchannels.OpenChannelParams{
		Payer: k.w.payer.PublicKey(), RentPayer: k.terms.FeePayer, Payee: k.terms.FeePayer, Mint: k.terms.Mint,
		AuthorizedSigner: k.w.payer.PublicKey(), Salt: setupSalt, OpenSlot: k.w.openSlot, Deposit: setupDeposit,
		GracePeriod: k.terms.WithdrawDelay, Recipients: []paymentchannels.Distribution{{Recipient: k.terms.Receiver, Bps: fullShareBps}},
		TokenProgram: k.terms.TokenProgram, ProgramID: paymentchannels.ProgramPubkey(),
	}
	if mutate != nil {
		mutate(&params)
	}
	ix, err := paymentchannels.BuildOpenInstruction(params)
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func (k *setupKit) topUp(t *testing.T, amount uint64) solana.Instruction {
	t.Helper()
	ix, err := paymentchannels.BuildTopUpInstruction(paymentchannels.TopUpParams{
		Payer: k.w.payer.PublicKey(), Channel: k.channel, Mint: k.terms.Mint, Amount: amount,
		TokenProgram: k.terms.TokenProgram, ProgramID: paymentchannels.ProgramPubkey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func memoIx(data string) solana.Instruction {
	return solana.NewInstruction(memoProgram, solana.AccountMetaSlice{}, []byte(data))
}

func budgetIx(tag byte, value uint64, size int) solana.Instruction {
	data := make([]byte, size)
	data[0] = tag
	if size == 5 {
		binary.LittleEndian.PutUint32(data[1:], uint32(value))
	} else if size == 9 {
		binary.LittleEndian.PutUint64(data[1:], value)
	}
	return solana.NewInstruction(txv1.ComputeBudgetProgram, solana.AccountMetaSlice{}, data)
}

func lighthouseIx(accounts ...*solana.AccountMeta) solana.Instruction {
	return solana.NewInstruction(solana.MustPublicKeyFromBase58(x402.LighthouseProgram), accounts, []byte{1})
}

// withData is ix with its data replaced.
func withData(t *testing.T, ix solana.Instruction, edit func([]byte) []byte) solana.Instruction {
	t.Helper()
	data, err := ix.Data()
	if err != nil {
		t.Fatal(err)
	}
	return solana.NewInstruction(ix.ProgramID(), ix.Accounts(), edit(bytes.Clone(data)))
}

func (k *setupKit) openSet(t *testing.T) []solana.Instruction {
	return []solana.Instruction{k.open(t, nil), memoIx(k.terms.Memo), memoIx(k.terms.BindingMemo)}
}

// sign compiles instructions with feePayer, signs the payer slot and
// returns the base64 wire transaction.
func (k *setupKit) sign(t *testing.T, feePayer solana.PublicKey, instructions []solana.Instruction) string {
	t.Helper()
	tx, err := txv1.BuildPartiallySigned(txv1.V0, feePayer, instructions, solana.Hash{}, txv1.Config{}, k.w.payer)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(tx.Bytes())
}

func (k *setupKit) expectations() TransactionExpectations {
	return k.w.server.expectations(k.config, k.channel)
}

func (k *setupKit) validateOpen(t *testing.T, instructions []solana.Instruction, edit func(*TransactionExpectations)) error {
	t.Helper()
	expected := k.expectations()
	if edit != nil {
		edit(&expected)
	}
	_, err := ValidateSetupTransaction(k.sign(t, k.terms.FeePayer, instructions), SetupOpen, expected, setupDeposit, &k.slot)
	return err
}

// requireSetupRefusal fails unless err carries code and mentions want.
func requireSetupRefusal(t *testing.T, name string, err error, code Code, want string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted", name)
		return
	}
	got, ok := CodeOf(err)
	if !ok || got != code || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v (code %s), want %s mentioning %q", name, err, got, code, want)
	}
}

func TestOpenPolicyAcceptsTheClientLayout(t *testing.T) {
	k := newSetupKit(t)
	limit, price := budgetIx(txv1.SetUnitLimitTag, 200_000, 5), budgetIx(txv1.SetUnitPriceTag, 1, 9)
	layouts := map[string][]solana.Instruction{
		"bare":             k.openSet(t),
		"budget prefix":    append([]solana.Instruction{limit, price}, k.openSet(t)...),
		"lighthouse":       append(k.openSet(t), lighthouseIx(), lighthouseIx()),
		"limit only":       append([]solana.Instruction{limit}, k.openSet(t)...),
		"suffix up to cap": append(k.openSet(t), lighthouseIx(), lighthouseIx()),
	}
	for name, instructions := range layouts {
		if err := k.validateOpen(t, instructions, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without a known slot the freshness window is not applied.
	expected := k.expectations()
	if _, err := ValidateSetupTransaction(k.sign(t, k.terms.FeePayer, k.openSet(t)), SetupOpen, expected, setupDeposit, nil); err != nil {
		t.Fatalf("no recent slot: %v", err)
	}
}

func TestOpenPolicyBoundsTheComputeBudgetPrefix(t *testing.T) {
	k := newSetupKit(t)
	sponsor := &solana.AccountMeta{PublicKey: k.terms.FeePayer, IsWritable: true}
	cases := []struct {
		name   string
		prefix []solana.Instruction
		want   string
	}{
		{"duplicate limit", []solana.Instruction{budgetIx(2, 1, 5), budgetIx(2, 1, 5)}, "duplicate SetComputeUnitLimit"},
		{"price before limit", []solana.Instruction{budgetIx(3, 1, 9), budgetIx(2, 1, 5)}, "must precede"},
		{"duplicate price", []solana.Instruction{budgetIx(3, 1, 9), budgetIx(3, 1, 9)}, "duplicate SetComputeUnitPrice"},
		{"limit over cap", []solana.Instruction{budgetIx(2, uint64(OpenMaxComputeUnitLimit)+1, 5)}, "compute unit limit"},
		{"price over cap", []solana.Instruction{budgetIx(3, x402.MaxComputeUnitPriceMicroLamports+1, 9)}, "compute unit price"},
		{"heap request", []solana.Instruction{budgetIx(1, 32*1024, 5)}, "unsupported ComputeBudget"},
		{"short limit", []solana.Instruction{budgetIx(2, 1, 4)}, "unsupported ComputeBudget"},
		{"names the sponsor", []solana.Instruction{solana.NewInstruction(txv1.ComputeBudgetProgram,
			solana.AccountMetaSlice{sponsor}, []byte{2, 1, 0, 0, 0})}, "must not reference the fee payer"},
	}
	for _, tc := range cases {
		err := k.validateOpen(t, append(tc.prefix, k.openSet(t)...), nil)
		requireSetupRefusal(t, tc.name, err, CodeSetupTransaction, tc.want)
	}
}

func TestOpenPolicyPinsTheSuffix(t *testing.T) {
	k := newSetupKit(t)
	sponsor := &solana.AccountMeta{PublicKey: k.terms.FeePayer}
	stranger := solana.NewInstruction(solana.SystemProgramID, solana.AccountMetaSlice{}, []byte{0})
	cases := []struct {
		name         string
		instructions []solana.Instruction
		want         string
	}{
		{"only budget", []solana.Instruction{solana.NewInstruction(txv1.ComputeBudgetProgram,
			solana.AccountMetaSlice{{PublicKey: k.w.payer.PublicKey(), IsSigner: true}}, []byte{2, 1, 0, 0, 0})}, "contains no payment-channels instruction"},
		{"foreign primary", append([]solana.Instruction{stranger}, k.openSet(t)...), "unexpected program"},
		{"top_up as open", []solana.Instruction{k.topUp(t, setupDeposit), memoIx(k.terms.Memo), memoIx(k.terms.BindingMemo)}, "not a payment-channels open"},
		{"foreign suffix", append(k.openSet(t), stranger), "must be Lighthouse or Memo"},
		{"too many lighthouse", []solana.Instruction{k.open(t, nil), lighthouseIx(), lighthouseIx(), lighthouseIx(), lighthouseIx()}, "Lighthouse instructions"},
		{"suffix over cap", append(k.openSet(t), lighthouseIx(), lighthouseIx(), lighthouseIx(), memoIx("x")), "at most"},
		{"lighthouse names the sponsor", append(k.openSet(t), lighthouseIx(sponsor)), "must not reference the fee payer"},
		{"extra memo", append(k.openSet(t), memoIx(k.terms.Memo)), "Memo"},
		{"no seller memo", []solana.Instruction{k.open(t, nil), memoIx(k.terms.BindingMemo)}, "Memo"},
		{"no binding memo", []solana.Instruction{k.open(t, nil), memoIx(k.terms.Memo)}, "binding Memo"},
		{"two binding memos", append(k.openSet(t), memoIx(k.terms.BindingMemo)), "binding Memo"},
		{"no memo at all", []solana.Instruction{k.open(t, nil)}, "Memo"},
		{"memo too long", []solana.Instruction{k.open(t, nil), memoIx(strings.Repeat("a", OpenMaxMemoBytes+1)), memoIx(k.terms.BindingMemo)}, "maximum"},
		{"memo not UTF-8", []solana.Instruction{k.open(t, nil), memoIx("\xff"), memoIx(k.terms.BindingMemo)}, "UTF-8"},
		{"foreign memo", []solana.Instruction{k.open(t, nil), memoIx("other"), memoIx(k.terms.BindingMemo)}, "does not match"},
	}
	for _, tc := range cases {
		err := k.validateOpen(t, tc.instructions, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a refusal mentioning %q", tc.name, err, tc.want)
		}
	}
}

func TestOpenPolicyRequiresAHexNonceWithoutADeclaredMemo(t *testing.T) {
	k := newSetupKit(t)
	noMemo := func(e *TransactionExpectations) { e.Memo = nil }
	nonce := strings.Repeat("aB", MinMemoNonceBytes)
	for name, tc := range map[string]struct {
		memo string
		ok   bool
	}{
		"hex nonce":     {nonce, true},
		"short nonce":   {nonce[:2*MinMemoNonceBytes-2], false},
		"not hex":       {strings.Repeat("zz", MinMemoNonceBytes), false},
		"declared memo": {k.terms.Memo, false},
	} {
		err := k.validateOpen(t, []solana.Instruction{k.open(t, nil), memoIx(tc.memo), memoIx(k.terms.BindingMemo)}, noMemo)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok=%v", name, err, tc.ok)
		}
	}
}

func TestOpenPolicyPinsTheSignerEnvelope(t *testing.T) {
	k := newSetupKit(t)
	stranger := newKeySigner(9).PublicKey()

	_, err := ValidateSetupTransaction(k.sign(t, stranger, k.openSet(t)), SetupOpen, k.expectations(), setupDeposit, &k.slot)
	requireSetupRefusal(t, "foreign fee payer", err, CodeSetupTransaction, "fee payer must be")

	thirdSigner := append(k.openSet(t), lighthouseIx(&solana.AccountMeta{PublicKey: stranger, IsSigner: true}))
	err = k.validateOpen(t, thirdSigner, nil)
	requireSetupRefusal(t, "third signer", err, CodeSetupTransaction, "exactly 2 signatures")

	err = k.validateOpen(t, k.openSet(t), func(e *TransactionExpectations) { e.Config.Payer = k.terms.FeePayer.String() })
	requireSetupRefusal(t, "payer is the sponsor", err, CodeFeePayerMismatch, "must not equal")

	err = k.validateOpen(t, k.openSet(t), func(e *TransactionExpectations) { e.Config.Payer = stranger.String() })
	requireSetupRefusal(t, "another payer", err, CodeSetupTransaction, "second signer must be the channel payer")

	err = k.validateOpen(t, k.openSet(t), func(e *TransactionExpectations) { e.Config.Payer = "not-a-key" })
	requireSetupRefusal(t, "malformed payer", err, CodeSetupTransaction, "channelConfig.payer")

	wire, err := base64.StdEncoding.DecodeString(k.sign(t, k.terms.FeePayer, k.openSet(t)))
	if err != nil {
		t.Fatal(err)
	}
	wire[1+64] ^= 0xff // First byte of the payer's signature slot.
	_, err = ValidateSetupTransaction(base64.StdEncoding.EncodeToString(wire), SetupOpen, k.expectations(), setupDeposit, &k.slot)
	requireSetupRefusal(t, "forged payer signature", err, CodeSetupTransaction, "valid channel-payer signature")

	_, err = ValidateSetupTransaction("!!", SetupOpen, k.expectations(), setupDeposit, &k.slot)
	requireSetupRefusal(t, "undecodable", err, CodeSetupTransaction, "could not be decoded")

	err = k.validateOpen(t, k.openSet(t), func(e *TransactionExpectations) { e.AcceptedVersions = []txv1.Version{txv1.V1} })
	if code, _ := CodeOf(err); code != CodeUnsupportedTxVersion {
		t.Errorf("unadvertised version: %v", err)
	}
}

func TestOpenPolicyDecodesEveryArgument(t *testing.T) {
	k := newSetupKit(t)
	set := func(ix solana.Instruction) []solana.Instruction {
		return []solana.Instruction{ix, memoIx(k.terms.Memo), memoIx(k.terms.BindingMemo)}
	}
	cases := []struct {
		name   string
		open   func(*paymentchannels.OpenChannelParams)
		expect func(*TransactionExpectations)
		code   Code
		want   string
	}{
		{"deposit", func(p *paymentchannels.OpenChannelParams) { p.Deposit++ }, nil, CodeSetupTransaction, "open deposit"},
		{"grace period", func(p *paymentchannels.OpenChannelParams) { p.GracePeriod++ }, nil, CodeWithdrawDelayMismatch, "grace_period"},
		{"recipient", func(p *paymentchannels.OpenChannelParams) { p.Recipients[0].Recipient = newKeySigner(9).PublicKey() }, nil, CodeSetupTransaction, "distribution"},
		{"split distribution", func(p *paymentchannels.OpenChannelParams) {
			p.Recipients = []paymentchannels.Distribution{{Recipient: k.terms.Receiver, Bps: 5000}, {Recipient: newKeySigner(9).PublicKey(), Bps: 5000}}
		}, nil, CodeSetupTransaction, "single-recipient"},
		{"mint", func(p *paymentchannels.OpenChannelParams) { p.Mint = newKeySigner(9).PublicKey() }, nil, CodeSetupTransaction, "mismatch"},
		{"bad salt in config", nil, func(e *TransactionExpectations) { e.Config.Salt = "x" }, CodeSetupTransaction, "channelConfig.salt"},
		{"bad token in config", nil, func(e *TransactionExpectations) { e.Config.Token = "x" }, CodeSetupTransaction, "channelConfig.token"},
		{"bad authorizer in config", nil, func(e *TransactionExpectations) { e.Config.PayerAuthorizer = "x" }, CodeSetupTransaction, "channelConfig.payerAuthorizer"},
		{"channel is not the PDA", nil, func(e *TransactionExpectations) { e.ChannelID = newKeySigner(9).PublicKey() }, CodeSetupTransaction, "channel mismatch"},
		{"receiver authorizer", nil, func(e *TransactionExpectations) { e.ReceiverAuthorizer = newKeySigner(9).PublicKey() }, CodeReceiverAuthorizerMismatch, "binds receiver authorizer"},
	}
	for _, tc := range cases {
		err := k.validateOpen(t, set(k.open(t, tc.open)), tc.expect)
		requireSetupRefusal(t, tc.name, err, tc.code, tc.want)
	}

	// The channel account is derived from salt and open_slot, so changing
	// them in the arguments alone is what a forged open would do.
	for name, offset := range map[string]int{"open salt": 1, "open open_slot": 21} {
		forged := withData(t, k.open(t, nil), func(data []byte) []byte { data[offset]++; return data })
		requireSetupRefusal(t, name, k.validateOpen(t, set(forged), nil), CodeSetupTransaction, name)
	}

	short := withData(t, k.open(t, nil), func(data []byte) []byte { return data[:len(data)-1] })
	requireSetupRefusal(t, "truncated args", k.validateOpen(t, set(short), nil), CodeSetupTransaction, "exactly")

	// The open slot must sit inside the program's window behind the
	// current slot.
	for name, slot := range map[string]uint64{"ahead": k.w.openSlot - 1, "stale": k.w.openSlot + OpenSlotWindow + 1} {
		recent := slot
		_, err := ValidateSetupTransaction(k.sign(t, k.terms.FeePayer, k.openSet(t)), SetupOpen, k.expectations(), setupDeposit, &recent)
		requireSetupRefusal(t, name, err, CodeSetupTransaction, "open_slot")
	}
	edge := k.w.openSlot + OpenSlotWindow
	if _, err := ValidateSetupTransaction(k.sign(t, k.terms.FeePayer, k.openSet(t)), SetupOpen, k.expectations(), setupDeposit, &edge); err != nil {
		t.Errorf("open slot exactly at the window edge: %v", err)
	}

	badBinding := []solana.Instruction{k.open(t, nil), memoIx(k.terms.Memo), memoIx(ReceiverBindingMemoPrefix + "not-base58")}
	requireSetupRefusal(t, "malformed binding", k.validateOpen(t, badBinding, nil), CodeReceiverAuthorizerMismatch, "base58")
}

func TestTopUpPolicy(t *testing.T) {
	k := newSetupKit(t)
	validate := func(instructions []solana.Instruction, amount uint64) error {
		_, err := ValidateSetupTransaction(k.sign(t, k.terms.FeePayer, instructions), SetupTopUp, k.expectations(), amount, &k.slot)
		return err
	}
	if err := validate([]solana.Instruction{k.topUp(t, 700), memoIx(k.terms.Memo)}, 700); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	requireSetupRefusal(t, "amount", validate([]solana.Instruction{k.topUp(t, 701), memoIx(k.terms.Memo)}, 700), CodeSetupTransaction, "top_up amount")
	long := withData(t, k.topUp(t, 700), func(data []byte) []byte { return append(data, 0) })
	requireSetupRefusal(t, "long args", validate([]solana.Instruction{long, memoIx(k.terms.Memo)}, 700), CodeSetupTransaction, "9 bytes")
	ix := k.topUp(t, 700)
	extra := solana.NewInstruction(ix.ProgramID(), append(ix.Accounts(), &solana.AccountMeta{PublicKey: k.terms.FeePayer}), mustData(t, ix))
	requireSetupRefusal(t, "extra account", validate([]solana.Instruction{extra, memoIx(k.terms.Memo)}, 700), CodeSetupTransaction, "exactly 6 accounts")
	readOnly := ix.Accounts()
	readOnly[1] = &solana.AccountMeta{PublicKey: readOnly[1].PublicKey}
	frozen := solana.NewInstruction(ix.ProgramID(), readOnly, mustData(t, ix))
	requireSetupRefusal(t, "read-only channel", validate([]solana.Instruction{frozen, memoIx(k.terms.Memo)}, 700), CodeSetupTransaction, "writable")
	requireSetupRefusal(t, "open as top_up", validate(k.openSet(t), setupDeposit), CodeSetupTransaction, "not a payment-channels top_up")
}

func mustData(t *testing.T, ix solana.Instruction) []byte {
	t.Helper()
	data, err := ix.Data()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func requestCloseIx(k *setupKit, accounts ...*solana.AccountMeta) solana.Instruction {
	if accounts == nil {
		accounts = []*solana.AccountMeta{
			{PublicKey: k.w.payer.PublicKey(), IsSigner: true, IsWritable: true},
			{PublicKey: k.channel, IsWritable: true},
		}
	}
	return solana.NewInstruction(paymentchannels.ProgramPubkey(), accounts, []byte{requestCloseDiscriminator})
}

func TestRequestClosePolicy(t *testing.T) {
	k := newSetupKit(t)
	validate := func(instructions []solana.Instruction) error {
		_, err := ValidateRequestCloseTransaction(k.sign(t, k.terms.FeePayer, instructions), k.expectations())
		return err
	}
	if err := validate([]solana.Instruction{requestCloseIx(k), memoIx(k.terms.Memo)}); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	payer := &solana.AccountMeta{PublicKey: k.w.payer.PublicKey(), IsSigner: true, IsWritable: true}
	cases := []struct {
		name string
		ix   solana.Instruction
		want string
	}{
		{"arguments", withData(t, requestCloseIx(k), func(d []byte) []byte { return append(d, 1) }), "no arguments"},
		{"three accounts", requestCloseIx(k, payer, &solana.AccountMeta{PublicKey: k.channel, IsWritable: true}, &solana.AccountMeta{PublicKey: k.channel}), "exactly 2 accounts"},
		{"other channel", requestCloseIx(k, payer, &solana.AccountMeta{PublicKey: newKeySigner(9).PublicKey(), IsWritable: true}), "channel mismatch"},
		{"read-only channel", requestCloseIx(k, payer, &solana.AccountMeta{PublicKey: k.channel}), "writable"},
		{"top_up instead", k.topUp(t, 1), "not a payment-channels request_close"},
	}
	for _, tc := range cases {
		requireSetupRefusal(t, tc.name, validate([]solana.Instruction{tc.ix, memoIx(k.terms.Memo)}), CodeRefundTransaction, tc.want)
	}
	_, err := ValidateRequestCloseTransaction("!!", k.expectations())
	requireSetupRefusal(t, "undecodable", err, CodeRefundTransaction, "could not be decoded")
	_, err = ValidateRequestCloseTransaction(k.sign(t, newKeySigner(9).PublicKey(), []solana.Instruction{requestCloseIx(k), memoIx(k.terms.Memo)}), k.expectations())
	requireSetupRefusal(t, "foreign fee payer", err, CodeRefundTransaction, "fee payer must be")
	unadvertised := k.expectations()
	unadvertised.AcceptedVersions = []txv1.Version{txv1.V1}
	_, err = ValidateRequestCloseTransaction(k.sign(t, k.terms.FeePayer, []solana.Instruction{requestCloseIx(k), memoIx(k.terms.Memo)}), unadvertised)
	if code, _ := CodeOf(err); code != CodeUnsupportedTxVersion {
		t.Errorf("unadvertised version keeps its own code: %v", err)
	}
}

func (k *setupKit) signV1(t *testing.T, instructions []solana.Instruction, config txv1.Config) string {
	t.Helper()
	tx, err := txv1.BuildPartiallySigned(txv1.V1, k.terms.FeePayer, instructions, solana.Hash{}, config, k.w.payer)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(tx.Bytes())
}

func TestSetupPolicyBoundsVersionOneHeaders(t *testing.T) {
	k := newSetupKit(t)
	expected := k.expectations()
	expected.AcceptedVersions = []txv1.Version{txv1.V0, txv1.V1}
	limit, loaded := uint32(200_000), uint32(txv1.MaxLoadedAccountsDataSizeBytes)
	valid := txv1.Config{ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimit: &loaded}
	if _, err := ValidateSetupTransaction(k.signV1(t, k.openSet(t), valid), SetupOpen, expected, setupDeposit, &k.slot); err != nil {
		t.Fatalf("version-1 open: %v", err)
	}
	over := OpenMaxComputeUnitLimit + 1
	heap := uint32(64 * 1024)
	for name, config := range map[string]txv1.Config{
		"limit over cap": {ComputeUnitLimit: &over, LoadedAccountsDataSizeLimit: &loaded},
		"heap request":   {ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimit: &loaded, HeapSize: &heap},
	} {
		_, err := ValidateSetupTransaction(k.signV1(t, k.openSet(t), config), SetupOpen, expected, setupDeposit, &k.slot)
		requireSetupRefusal(t, name, err, CodeSetupTransaction, "open transaction")
	}
}

func TestSetupPolicyRefusesMoreSuffixAndAccountDrift(t *testing.T) {
	k := newSetupKit(t)
	feePayerMemo := solana.NewInstruction(memoProgram, solana.AccountMetaSlice{{PublicKey: k.terms.FeePayer}}, []byte(k.terms.Memo))
	err := k.validateOpen(t, []solana.Instruction{k.open(t, nil), feePayerMemo, memoIx(k.terms.BindingMemo)}, nil)
	requireSetupRefusal(t, "memo names the sponsor", err, CodeSetupTransaction, "must not reference the fee payer")

	highPrice := budgetIx(txv1.SetUnitPriceTag, x402.MaxComputeUnitPriceMicroLamports, 9)
	maxLimit := budgetIx(txv1.SetUnitLimitTag, uint64(OpenMaxComputeUnitLimit), 5)
	err = k.validateOpen(t, append([]solana.Instruction{maxLimit, highPrice}, k.openSet(t)...), nil)
	requireSetupRefusal(t, "sponsored fee over the maximum", err, CodeSetupTransaction, "sponsored fee maximum")

	open := k.open(t, nil)
	data := mustData(t, open)
	extraAccount := solana.NewInstruction(open.ProgramID(), append(open.Accounts(), &solana.AccountMeta{PublicKey: newKeySigner(9).PublicKey()}), data)
	err = k.validateOpen(t, []solana.Instruction{extraAccount, memoIx(k.terms.Memo), memoIx(k.terms.BindingMemo)}, nil)
	requireSetupRefusal(t, "remaining accounts", err, CodeSetupTransaction, "exactly 14 accounts")

	accounts := open.Accounts()
	accounts[5] = &solana.AccountMeta{PublicKey: accounts[5].PublicKey}
	readOnly := solana.NewInstruction(open.ProgramID(), accounts, data)
	err = k.validateOpen(t, []solana.Instruction{readOnly, memoIx(k.terms.Memo), memoIx(k.terms.BindingMemo)}, nil)
	requireSetupRefusal(t, "read-only channel", err, CodeSetupTransaction, "writable")

	twoRecipients := withData(t, k.open(t, nil), func(d []byte) []byte { d[openArgsPrefixBytes] = 2; return d })
	err = k.validateOpen(t, []solana.Instruction{twoRecipients, memoIx(k.terms.Memo), memoIx(k.terms.BindingMemo)}, nil)
	requireSetupRefusal(t, "recipient count", err, CodeSetupTransaction, "exactly one recipient")

	validate := func(instructions []solana.Instruction) error {
		_, err := ValidateSetupTransaction(k.sign(t, k.terms.FeePayer, instructions), SetupTopUp, k.expectations(), 700, &k.slot)
		return err
	}
	err = validate([]solana.Instruction{k.topUp(t, 700), memoIx(k.terms.Memo), memoIx(k.terms.Memo)})
	requireSetupRefusal(t, "two memos on a top_up", err, CodeSetupTransaction, "at most one Memo")
	topUp := k.topUp(t, 700)
	topUpAccounts := topUp.Accounts()
	topUpAccounts[4] = &solana.AccountMeta{PublicKey: newKeySigner(9).PublicKey()}
	err = validate([]solana.Instruction{solana.NewInstruction(topUp.ProgramID(), topUpAccounts, mustData(t, topUp)), memoIx(k.terms.Memo)})
	requireSetupRefusal(t, "top_up mint", err, CodeSetupTransaction, "mint mismatch")
}
