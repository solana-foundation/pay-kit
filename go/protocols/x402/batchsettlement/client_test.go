package batchsettlement

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

func ptr[T any](value T) *T { return &value }

func TestCheckWithdrawDelayBounds(t *testing.T) {
	cases := []struct {
		delay   uint32
		timeout uint64
		ok      bool
	}{
		{MinWithdrawDelaySeconds, 300, true},
		{MinWithdrawDelaySeconds - 1, 300, false},
		{MaxWithdrawDelaySeconds, 300, true},
		{MaxWithdrawDelaySeconds + 1, 300, false},
		{1000, 1000, true},
		{1000, 1001, false},
	}
	for _, tc := range cases {
		err := CheckWithdrawDelay(tc.delay, tc.timeout)
		if (err == nil) != tc.ok {
			t.Errorf("CheckWithdrawDelay(%d, %d) = %v, want ok=%v", tc.delay, tc.timeout, err, tc.ok)
		}
		if err != nil && codeOf(t, err) != CodeWithdrawDelayOutOfRange {
			t.Errorf("CheckWithdrawDelay(%d, %d) code = %v", tc.delay, tc.timeout, err)
		}
	}
}

func TestCheckTokenProgramAllowsOnlyTheTwoTokenPrograms(t *testing.T) {
	for _, program := range []string{paycore.TokenProgram, paycore.Token2022Program} {
		if _, err := CheckTokenProgram(program); err != nil {
			t.Errorf("%s: %v", program, err)
		}
	}
	for _, program := range []string{solana.SystemProgramID.String(), "not-a-key"} {
		if _, err := CheckTokenProgram(program); codeOf(t, err) != CodeTokenProgram {
			t.Errorf("%s: %v", program, err)
		}
	}
	if err := CheckPaymentFlow(ptr("push")); codeOf(t, err) != CodePaymentFlow {
		t.Errorf("payment flow push: %v", err)
	}
	if err := CheckPaymentFlow(ptr(PaymentFlowAuthorization)); err != nil {
		t.Errorf("authorization flow: %v", err)
	}
}

// configFor is the channel config the client builds for requirements.
func configFor(w *world, requirements Requirements) ChannelConfig {
	return ChannelConfig{
		Payer: w.payer.PublicKey().String(), PayerAuthorizer: w.payer.PublicKey().String(), Receiver: requirements.PayTo,
		ReceiverAuthorizer: requirements.Extra.ReceiverAuthorizer, Token: requirements.Asset,
		WithdrawDelay: requirements.Extra.WithdrawDelay, Salt: "1", OpenSlot: w.openSlot,
	}
}

func TestCheckChannelConfigBindsTheConfigToTheRoute(t *testing.T) {
	w := newWorld(t, nil)
	base := w.requirements()
	if err := CheckChannelConfig(configFor(w, base), base); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	cases := []struct {
		name   string
		config func(*ChannelConfig)
		route  func(*Requirements)
		code   Code
	}{
		{"payment flow", nil, func(r *Requirements) { r.Extra.PaymentFlow = ptr("push") }, CodePaymentFlow},
		{"short delay", nil, func(r *Requirements) { r.Extra.WithdrawDelay = 10 }, CodeWithdrawDelayOutOfRange},
		{"token program", nil, func(r *Requirements) { r.Extra.TokenProgram = solana.SystemProgramID.String() }, CodeTokenProgram},
		{"payer is the sponsor", func(c *ChannelConfig) { c.Payer = base.Extra.FeePayer }, nil, CodeFeePayerMismatch},
		{"authorizer is the sponsor", func(c *ChannelConfig) { c.PayerAuthorizer = base.Extra.FeePayer }, nil, CodeFeePayerMismatch},
		{"receiver", func(c *ChannelConfig) { c.Receiver = solana.SystemProgramID.String() }, nil, CodeChannelState},
		{"token", func(c *ChannelConfig) { c.Token = solana.SystemProgramID.String() }, nil, CodeChannelState},
		{"withdraw delay", func(c *ChannelConfig) { c.WithdrawDelay++ }, nil, CodeWithdrawDelayMismatch},
		{"no receiver authorizer", func(c *ChannelConfig) { c.ReceiverAuthorizer = nil }, nil, CodeReceiverAuthorizerMismatch},
		{"other receiver authorizer", func(c *ChannelConfig) { c.ReceiverAuthorizer = ptr(solana.SystemProgramID.String()) }, nil, CodeReceiverAuthorizerMismatch},
		{"voucher signer drift", func(c *ChannelConfig) { c.VoucherSigner = ptr(VoucherSignerServer) }, nil, CodeChannelState},
		{"server-signed route", func(c *ChannelConfig) { c.VoucherSigner = ptr(VoucherSignerServer) },
			func(r *Requirements) { r.Extra.VoucherSigner = ptr(VoucherSignerServer) }, CodeChannelState},
		{"operator on a client route", nil, func(r *Requirements) { r.Extra.Operator = ptr(w.sponsor.PublicKey().String()) }, CodeChannelState},
	}
	for _, tc := range cases {
		requirements := w.requirements()
		if tc.route != nil {
			tc.route(&requirements)
		}
		config := configFor(w, requirements)
		if tc.config != nil {
			tc.config(&config)
		}
		if got := codeOf(t, CheckChannelConfig(config, requirements)); got != tc.code {
			t.Errorf("%s: code %s, want %s", tc.name, got, tc.code)
		}
	}
}

func TestDeriveChannelIDRefusesMalformedKeys(t *testing.T) {
	w := newWorld(t, nil)
	requirements := w.requirements()
	valid := configFor(w, requirements)
	id, err := DeriveChannelID(valid, requirements.Extra.FeePayer, paymentchannels.ProgramPubkey())
	if err != nil {
		t.Fatal(err)
	}
	want, _, err := paymentchannels.FindChannelPDAForProgram(w.payer.PublicKey(), w.sponsor.PublicKey(), w.mint, w.payer.PublicKey(), 1, w.openSlot, paymentchannels.ProgramPubkey())
	if err != nil || !id.Equals(want) {
		t.Fatalf("derived %s, want %s (%v)", id, want, err)
	}
	for name, mutate := range map[string]func(*ChannelConfig, *string){
		"payer":      func(c *ChannelConfig, _ *string) { c.Payer = "x" },
		"fee payer":  func(_ *ChannelConfig, f *string) { *f = "x" },
		"token":      func(c *ChannelConfig, _ *string) { c.Token = "x" },
		"authorizer": func(c *ChannelConfig, _ *string) { c.PayerAuthorizer = "x" },
		"salt":       func(c *ChannelConfig, _ *string) { c.Salt = "-1" },
	} {
		config, feePayer := valid, requirements.Extra.FeePayer
		mutate(&config, &feePayer)
		if _, err := DeriveChannelID(config, feePayer, paymentchannels.ProgramPubkey()); codeOf(t, err) != CodeChannelState {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestResolveTermsRefusesUntrustableChallenges(t *testing.T) {
	w := newWorld(t, nil)
	cases := []struct {
		name  string
		route func(*Requirements)
		check func(error) bool
	}{
		{"payment flow", func(r *Requirements) { r.Extra.PaymentFlow = ptr("push") }, isCode(CodePaymentFlow)},
		{"operator on a client route", func(r *Requirements) { r.Extra.Operator = ptr("o") }, isChallenge},
		{"unknown voucher signer", func(r *Requirements) { r.Extra.VoucherSigner = ptr("nobody") }, isChallenge},
		{"short delay", func(r *Requirements) { r.Extra.WithdrawDelay = 1 }, isCode(CodeWithdrawDelayOutOfRange)},
		{"bad token program", func(r *Requirements) { r.Extra.TokenProgram = "x" }, isCode(CodeTokenProgram)},
		{"no receiver authorizer", func(r *Requirements) { r.Extra.ReceiverAuthorizer = nil }, isChallenge},
		{"bad receiver authorizer", func(r *Requirements) { r.Extra.ReceiverAuthorizer = ptr("x") }, isChallenge},
		{"bad fee payer", func(r *Requirements) { r.Extra.FeePayer = "x" }, isChallenge},
		{"bad payTo", func(r *Requirements) { r.PayTo = "x" }, isChallenge},
		{"bad amount", func(r *Requirements) { r.Amount = "1.5" }, isChallenge},
		{"no common version", func(r *Requirements) { r.Extra.TransactionVersions = &[]txv1.Version{} }, isCode(CodeUnsupportedTxVersion)},
	}
	for _, tc := range cases {
		requirements := w.requirements()
		tc.route(&requirements)
		if _, err := ResolveTermsWithTokenProgram(requirements, w.tokenPgm, nil); !tc.check(err) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}

	// Without extra.memo the client binds a fresh random hex nonce.
	requirements := w.requirements()
	requirements.Extra.Memo = nil
	first, err := ResolveTermsWithTokenProgram(requirements, w.tokenPgm, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ResolveTermsWithTokenProgram(requirements, w.tokenPgm, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Memo) != 2*MinMemoNonceBytes || first.Memo == second.Memo {
		t.Fatalf("nonces %q and %q", first.Memo, second.Memo)
	}
}

func isCode(code Code) func(error) bool {
	return func(err error) bool {
		got, ok := CodeOf(err)
		return ok && got == code
	}
}

func isChallenge(err error) bool { return errors.Is(err, ErrInvalidChallenge) }

// erroringRPC fails every account read.
type erroringRPC struct{}

func (erroringRPC) GetAccountInfoWithOpts(context.Context, solana.PublicKey, *rpc.GetAccountInfoOpts) (*rpc.GetAccountInfoResult, error) {
	return nil, errors.New("rpc down")
}

func TestResolveTermsReadsTheMintOwner(t *testing.T) {
	w := newWorld(t, nil)
	requirements := w.requirements()
	terms, err := ResolveTerms(context.Background(), w.rpc, requirements, nil)
	if err != nil || !terms.TokenProgram.Equals(w.tokenPgm) {
		t.Fatalf("terms %+v, %v", terms, err)
	}
	missing := requirements
	missing.Asset = newKeySigner(9).PublicKey().String()
	if _, err := ResolveTerms(context.Background(), w.rpc, missing, nil); !isChallenge(err) || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing mint: %v", err)
	}
	malformed := requirements
	malformed.Asset = "x"
	if _, err := ResolveTerms(context.Background(), w.rpc, malformed, nil); !isChallenge(err) {
		t.Errorf("malformed asset: %v", err)
	}
	if _, err := ResolveTerms(context.Background(), erroringRPC{}, requirements, nil); err == nil || isChallenge(err) {
		t.Errorf("an RPC failure must not read as a bad challenge: %v", err)
	}
	// The mint is owned by the legacy token program; a challenge naming
	// Token-2022 does not own it.
	wrong := requirements
	wrong.Extra.TokenProgram = paycore.Token2022Program
	if _, err := ResolveTerms(context.Background(), w.rpc, wrong, nil); codeOf(t, err) != CodeTokenProgram {
		t.Errorf("token program mismatch: %v", err)
	}
}

func TestCheckVoucherRefusals(t *testing.T) {
	payer := newKeySigner(2)
	channel := newKeySigner(6).PublicKey()
	config := ChannelConfig{PayerAuthorizer: payer.PublicKey().String()}
	valid, err := SignVoucher(payer, channel, 3000)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := CheckVoucher(valid, config, channel); err != nil || amount != 3000 {
		t.Fatalf("positive control: %d %v", amount, err)
	}
	stranger, err := SignVoucher(newKeySigner(5), channel, 3000)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		voucher func(Voucher) Voucher
		config  ChannelConfig
		code    Code
	}{
		{"other channel", func(v Voucher) Voucher { v.ChannelID = newKeySigner(7).PublicKey().String(); return v }, config, CodeChannelIDMismatch},
		{"expiring", func(v Voucher) Voucher { v.ExpiresAt = 1; return v }, config, CodeVoucherExpiry},
		{"bad amount", func(v Voucher) Voucher { v.MaxClaimableAmount = "-3"; return v }, config, CodeVoucherSignature},
		{"other amount", func(v Voucher) Voucher { v.MaxClaimableAmount = "3001"; return v }, config, CodeVoucherSignature},
		{"stranger", func(Voucher) Voucher { return stranger }, config, CodeVoucherSignature},
		{"bad signature encoding", func(v Voucher) Voucher { v.Signature = "0OIl"; return v }, config, CodeVoucherSignature},
		{"bad authorizer", func(v Voucher) Voucher { return v }, ChannelConfig{PayerAuthorizer: "x"}, CodeVoucherSignature},
	}
	for _, tc := range cases {
		if _, err := CheckVoucher(tc.voucher(valid), tc.config, channel); codeOf(t, err) != tc.code {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if err := VerifyVoucherSignature("x", 1, 0, valid.Signature, config.PayerAuthorizer); codeOf(t, err) != CodeVoucherSignature {
		t.Errorf("bad channel id: %v", err)
	}
}

// A cofactorless Ed25519 check accepts an identity R and a small-order key;
// the precompile every claim runs through refuses both, so a voucher
// carrying either would let a client spend its deposit unclaimably.
func TestCheckVoucherRefusesWeakPoints(t *testing.T) {
	channel := newKeySigner(6).PublicKey()
	message, err := paymentchannels.VoucherMessageBytes(channel, 3000, VoucherExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	voucher := func(signature solana.Signature) Voucher {
		return Voucher{ChannelID: channel.String(), MaxClaimableAmount: "3000", ExpiresAt: VoucherExpiresAt, Signature: signature.String()}
	}

	key, identityR := testutil.ForgeIdentityRSignature(bytes.Repeat([]byte{2}, 32), message)
	if _, err := CheckVoucher(voucher(identityR), ChannelConfig{PayerAuthorizer: key.String()}, channel); codeOf(t, err) != CodeVoucherSignature {
		t.Errorf("identity R: %v", err)
	}
	weakKey, anyMessage := testutil.ForgeSmallOrderKeySignature()
	if _, err := CheckVoucher(voucher(anyMessage), ChannelConfig{PayerAuthorizer: weakKey.String()}, channel); codeOf(t, err) != CodeVoucherSignature {
		t.Errorf("small-order key: %v", err)
	}

	honest, err := SignVoucher(newKeySigner(2), channel, 3000)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := CheckVoucher(honest, ChannelConfig{PayerAuthorizer: key.String()}, channel); err != nil || amount != 3000 {
		t.Fatalf("positive control: %d %v", amount, err)
	}
}

func TestCloseAuthorizationDigestBindsEveryField(t *testing.T) {
	scope := CloseAuthorizationScope{
		Network: "solana:devnet", ProgramID: paymentchannels.ProgramPubkey(), FeePayer: newKeySigner(1).PublicKey(),
		ChannelID: newKeySigner(6).PublicKey(), MaxClaimableAmount: 3000, VoucherExpiresAt: 0,
	}
	base, err := CloseAuthorizationDigest(scope, 100)
	if err != nil || len(base) != 32 {
		t.Fatalf("digest %x, %v", base, err)
	}
	variants := map[string]func(*CloseAuthorizationScope) int64{
		"network":       func(s *CloseAuthorizationScope) int64 { s.Network = "solana:mainnet"; return 100 },
		"program":       func(s *CloseAuthorizationScope) int64 { s.ProgramID = solana.SystemProgramID; return 100 },
		"fee payer":     func(s *CloseAuthorizationScope) int64 { s.FeePayer = newKeySigner(2).PublicKey(); return 100 },
		"channel":       func(s *CloseAuthorizationScope) int64 { s.ChannelID = newKeySigner(7).PublicKey(); return 100 },
		"max claimable": func(s *CloseAuthorizationScope) int64 { s.MaxClaimableAmount++; return 100 },
		"expiry":        func(s *CloseAuthorizationScope) int64 { s.VoucherExpiresAt = 1; return 100 },
		"valid before":  func(*CloseAuthorizationScope) int64 { return 101 },
	}
	for name, mutate := range variants {
		changed := scope
		validBefore := mutate(&changed)
		digest, err := CloseAuthorizationDigest(changed, validBefore)
		if err != nil || bytes.Equal(digest, base) {
			t.Errorf("%s: the digest does not bind it (%v)", name, err)
		}
	}
	scope.Network = strings.Repeat("n", math.MaxUint16+1)
	if _, err := CloseAuthorizationDigest(scope, 100); codeOf(t, err) != CodeCloseAuthorization {
		t.Errorf("oversized network: %v", err)
	}
}

func TestAuthorizationMessageBounds(t *testing.T) {
	message := AuthorizationMessage{RequestID: "r", AuthorizedAmount: 5, ExpiresAt: 1}
	if _, err := message.Bytes(); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	for name, mutate := range map[string]func(*AuthorizationMessage){
		"empty request id":     func(m *AuthorizationMessage) { m.RequestID = "" },
		"oversized request id": func(m *AuthorizationMessage) { m.RequestID = strings.Repeat("r", maxAuthorizationRequestIDBytes+1) },
		"zero expiry":          func(m *AuthorizationMessage) { m.ExpiresAt = 0 },
	} {
		changed := message
		mutate(&changed)
		if _, err := changed.Bytes(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	edge := message
	edge.RequestID = strings.Repeat("r", maxAuthorizationRequestIDBytes)
	if _, err := edge.Bytes(); err != nil {
		t.Errorf("request id at the bound: %v", err)
	}
}

func TestChannelVoucherArithmeticNeverOverflows(t *testing.T) {
	channel := &Channel{ID: newKeySigner(6).PublicKey(), Charged: 10, Deposit: 20}
	if !channel.CanCover(10) || channel.CanCover(11) {
		t.Fatal("CanCover must allow exactly the remaining deposit")
	}
	channel.Charged = math.MaxUint64 - 1
	channel.Deposit = math.MaxUint64
	if channel.CanCover(2) {
		t.Fatal("CanCover overflowed")
	}
	if _, err := channel.VoucherPayload(newKeySigner(2), 2); codeOf(t, err) != CodeChannelState {
		t.Fatalf("voucher past u64: %v", err)
	}
}

func TestBuildersRefuseUnsafeDeposits(t *testing.T) {
	w := newWorld(t, nil)
	requirements := w.requirements()
	terms := w.terms(requirements)
	if _, _, err := BuildDeposit(w.payer, requirements, terms, terms.Amount-1, solana.Hash{}, w.openSlot); err == nil {
		t.Error("a deposit below one request was built")
	}
	if _, _, err := BuildDeposit(w.sponsor, requirements, terms, terms.Amount, solana.Hash{}, w.openSlot); codeOf(t, err) != CodeFeePayerMismatch {
		t.Errorf("sponsor as payer: %v", err)
	}
	long := terms
	long.Memo = strings.Repeat("m", OpenMaxMemoBytes+1)
	if _, _, err := BuildDeposit(w.payer, requirements, long, terms.Amount, solana.Hash{}, w.openSlot); err == nil {
		t.Error("an oversized memo was built")
	}

	channel, _, err := BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := ChannelFor(channel.Config, requirements, 1000, 5000)
	if err != nil || !rebuilt.ID.Equals(channel.ID) {
		t.Fatalf("ChannelFor: %v %v", rebuilt, err)
	}
	broken := channel.Config
	broken.Payer = "x"
	if _, err := ChannelFor(broken, requirements, 0, 0); err == nil {
		t.Error("ChannelFor accepted a malformed payer")
	}

	topUp, err := BuildTopUp(w.payer, channel, terms, 700, solana.Hash{})
	if err != nil || topUp.Deposit == nil || topUp.Deposit.Amount != "700" || topUp.Voucher == nil {
		t.Fatalf("top up: %+v %v", topUp, err)
	}
	if _, err := BuildTopUp(w.payer, channel, long, 700, solana.Hash{}); err == nil {
		t.Error("a top up with an oversized memo was built")
	}
	channel.Charged = 3000
	refund, err := BuildRefund(w.payer, channel)
	if err != nil || refund.Type != PayloadRefund || refund.Voucher.MaxClaimableAmount != "3000" {
		t.Fatalf("refund: %+v %v", refund, err)
	}
}

func TestApplyPaymentResponseConfirmsTheExactCommitment(t *testing.T) {
	w := newWorld(t, nil)
	requirements := w.requirements()
	channel := &Channel{ID: newKeySigner(6).PublicKey(), Deposit: 5000}
	submitted := Voucher{MaxClaimableAmount: "1000"}
	valid := func() SettlementResponse {
		return SettlementResponse{Success: true, Extra: &SettlementExtra{
			CommitmentID: ptr("c"), ChargedAmount: ptr(requirements.Amount),
			ChannelState: &ChannelStateSnapshot{Balance: "6000", ChargedCumulativeAmount: ptr("1000")},
		}}
	}
	cases := []struct {
		name      string
		mutate    func(*SettlementResponse)
		submitted Voucher
		code      Code
	}{
		{"failed", func(r *SettlementResponse) { r.Success = false }, submitted, CodeChannelState},
		{"no extra", func(r *SettlementResponse) { r.Extra = nil }, submitted, CodeChannelState},
		{"no commitment", func(r *SettlementResponse) { r.Extra.CommitmentID = ptr("") }, submitted, CodeChannelState},
		{"other price", func(r *SettlementResponse) { r.Extra.ChargedAmount = ptr("999") }, submitted, CodeChannelState},
		{"no cumulative", func(r *SettlementResponse) { r.Extra.ChannelState.ChargedCumulativeAmount = nil }, submitted, CodeChannelState},
		{"bad cumulative", func(r *SettlementResponse) { r.Extra.ChannelState.ChargedCumulativeAmount = ptr("x") }, submitted, CodeChannelState},
		{"other cumulative", func(r *SettlementResponse) { r.Extra.ChannelState.ChargedCumulativeAmount = ptr("1001") }, submitted, CodeCumulativeAmountMismatch},
		{"bad balance", func(r *SettlementResponse) { r.Extra.ChannelState.Balance = "x" }, submitted, CodeChannelState},
		{"bad submitted", func(*SettlementResponse) {}, Voucher{MaxClaimableAmount: "x"}, CodeChannelState},
	}
	for _, tc := range cases {
		response := valid()
		tc.mutate(&response)
		if got := codeOf(t, channel.ApplyPaymentResponse(response, requirements, tc.submitted)); got != tc.code {
			t.Errorf("%s: code %s, want %s", tc.name, got, tc.code)
		}
		if channel.Deposit != 5000 || channel.Charged != 0 {
			t.Fatalf("%s: a refused response moved the channel to %+v", tc.name, channel)
		}
	}
	if err := channel.ApplyPaymentResponse(valid(), requirements, submitted); err != nil || channel.Deposit != 6000 || channel.Charged != 1000 {
		t.Fatalf("positive control: %v %+v", err, channel)
	}
}

func TestAdoptCorrectiveStateRefusesUnprovenState(t *testing.T) {
	payer := newKeySigner(2)
	channel := &Channel{ID: newKeySigner(6).PublicKey(), Config: ChannelConfig{PayerAuthorizer: payer.PublicKey().String()}, Deposit: 1500}
	voucher, err := SignVoucher(payer, channel.ID, 3000)
	if err != nil {
		t.Fatal(err)
	}
	proof := &VoucherState{SignedMaxClaimable: "3000", Signature: voucher.Signature}
	state := func() *ChannelStateSnapshot {
		return &ChannelStateSnapshot{ChannelID: channel.ID.String(), ChargedCumulativeAmount: ptr("2000")}
	}
	cases := []struct {
		name  string
		extra Extra
		code  Code
	}{
		{"no state", Extra{VoucherState: proof}, CodeCumulativeAmountMismatch},
		{"other channel", Extra{ChannelState: &ChannelStateSnapshot{ChannelID: "other"}, VoucherState: proof}, CodeChannelIDMismatch},
		{"bad charged", Extra{ChannelState: &ChannelStateSnapshot{ChannelID: channel.ID.String(), ChargedCumulativeAmount: ptr("x")}, VoucherState: proof}, CodeCumulativeAmountMismatch},
		{"no proof", Extra{ChannelState: state()}, CodeCumulativeAmountMismatch},
		{"expiring proof", Extra{ChannelState: state(), VoucherState: &VoucherState{SignedMaxClaimable: "3000", ExpiresAt: 5, Signature: voucher.Signature}}, CodeVoucherExpiry},
		{"bad proof amount", Extra{ChannelState: state(), VoucherState: &VoucherState{SignedMaxClaimable: "x", Signature: voucher.Signature}}, CodeCumulativeAmountMismatch},
		{"over the local deposit", Extra{ChannelState: state(), VoucherState: proof}, CodeChannelState},
	}
	for _, tc := range cases {
		if _, err := channel.AdoptCorrectiveState(Requirements{Extra: tc.extra}); codeOf(t, err) != tc.code {
			t.Errorf("%s: %v", tc.name, err)
		}
		if channel.Charged != 0 {
			t.Fatalf("%s: a refused corrective state was adopted", tc.name)
		}
	}
	// An absent charged amount means nothing charged yet.
	channel.Deposit = 5000
	adopted, err := channel.AdoptCorrectiveState(Requirements{Extra: Extra{
		ChannelState: &ChannelStateSnapshot{ChannelID: channel.ID.String()}, VoucherState: proof,
	}})
	if err != nil || adopted != 0 {
		t.Fatalf("absent charged: %d %v", adopted, err)
	}
}
