package x402

// The client-supplied openTransaction acceptance policy
// (scheme_upto_svm.md): every case changes one instruction, account,
// argument or payload field of the canonical preflight open.

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

func budgetIx(data ...byte) solana.Instruction {
	return solana.NewInstruction(txv1.ComputeBudgetProgram, solana.AccountMetaSlice{}, data)
}

func lighthouseGuard(accounts ...*solana.AccountMeta) solana.Instruction {
	return solana.NewInstruction(lighthouseProgramKey, accounts, []byte{2})
}

func rawMemo(data []byte) solana.Instruction {
	return solana.NewInstruction(memoProgramKey, solana.AccountMetaSlice{}, data)
}

// editOpenData rewrites the open's instruction data.
func editOpenData(edit func([]byte)) func(solana.Instruction) solana.Instruction {
	return func(ix solana.Instruction) solana.Instruction {
		data, _ := ix.Data()
		data = bytes.Clone(data)
		edit(data)
		return solana.NewInstruction(ix.ProgramID(), ix.Accounts(), data)
	}
}

// editOpenAccount replaces the open's account at position.
func editOpenAccount(position int, meta *solana.AccountMeta) func(solana.Instruction) solana.Instruction {
	return func(ix solana.Instruction) solana.Instruction {
		accounts := append(solana.AccountMetaSlice{}, ix.Accounts()...)
		accounts[position] = meta
		data, _ := ix.Data()
		return solana.NewInstruction(ix.ProgramID(), accounts, data)
	}
}

func TestUptoOpenPolicyBoundsTheBudgetPrefix(t *testing.T) {
	limit := func(units uint32) solana.Instruction {
		data := []byte{txv1.SetUnitLimitTag, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(data[1:], units)
		return budgetIx(data...)
	}
	price := budgetIx(txv1.SetUnitPriceTag, 1, 0, 0, 0, 0, 0, 0, 0)
	cases := map[string]struct {
		prefix []solana.Instruction
		want   UptoRejectReason
	}{
		"duplicate limit": {[]solana.Instruction{limit(1), limit(1)}, UptoRejectUnexpectedInstruction},
		"duplicate price": {[]solana.Instruction{price, price}, UptoRejectUnexpectedInstruction},
		"limit over cap":  {[]solana.Instruction{limit(UptoOpenMaxComputeUnitLimit + 1)}, UptoRejectComputeLimitOverCap},
		"heap request":    {[]solana.Instruction{budgetIx(1, 0, 0, 1, 0)}, UptoRejectUnexpectedInstruction},
		"loaded limit":    {[]solana.Instruction{budgetIx(txv1.SetLoadedAccountsDataSizeLimitTag, 0, 0, 1, 0)}, UptoRejectUnexpectedInstruction},
		"foreign program": {[]solana.Instruction{solana.NewInstruction(solana.SystemProgramID, solana.AccountMetaSlice{}, []byte{9})}, UptoRejectUnexpectedInstruction},
	}
	for name, tc := range cases {
		f := newPreflightFixture()
		f.prefix = tc.prefix
		if got := UptoReasonOf(f.verify(t, testutil.NewFakeRPC())); got != tc.want {
			t.Errorf("%s: reason %d, want %d", name, got, tc.want)
		}
	}
	f := newPreflightFixture()
	f.prefix = []solana.Instruction{solana.NewInstruction(txv1.ComputeBudgetProgram,
		solana.AccountMetaSlice{solana.Meta(f.feePayer.PublicKey())}, []byte{txv1.SetUnitLimitTag, 1, 0, 0, 0})}
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectFeePayerNotAuthority)
}

func TestUptoOpenPolicyBoundsTheSuffixPrograms(t *testing.T) {
	cases := map[string]struct {
		suffix func(f *preflightFixture) []solana.Instruction
		want   UptoRejectReason
	}{
		"lighthouse at the cap": {func(f *preflightFixture) []solana.Instruction {
			return append([]solana.Instruction{lighthouseGuard(), lighthouseGuard(), lighthouseGuard()}, f.suffix...)
		}, 0},
		"too many lighthouse": {func(f *preflightFixture) []solana.Instruction {
			return []solana.Instruction{lighthouseGuard(), lighthouseGuard(), lighthouseGuard(), lighthouseGuard()}
		}, UptoRejectUnexpectedInstruction},
		"lighthouse names the sponsor": {func(f *preflightFixture) []solana.Instruction {
			return append([]solana.Instruction{lighthouseGuard(solana.Meta(f.feePayer.PublicKey()))}, f.suffix...)
		}, UptoRejectFeePayerNotAuthority},
		"system transfer": {func(f *preflightFixture) []solana.Instruction {
			return append([]solana.Instruction{solana.NewInstruction(solana.SystemProgramID, solana.AccountMetaSlice{}, []byte{2})}, f.suffix...)
		}, UptoRejectUnexpectedInstruction},
		"oversized memo": {func(*preflightFixture) []solana.Instruction {
			return []solana.Instruction{rawMemo(bytes.Repeat([]byte("a"), MaxUptoOpenMemoBytes+1))}
		}, UptoRejectInvalidPayload},
		"memo not UTF-8": {func(*preflightFixture) []solana.Instruction {
			return []solana.Instruction{rawMemo([]byte{0xff, 0xfe})}
		}, UptoRejectInvalidPayload},
		"extra signer": {func(f *preflightFixture) []solana.Instruction {
			stranger := testutil.NewPrivateKey().PublicKey()
			return append([]solana.Instruction{lighthouseGuard(solana.Meta(stranger).SIGNER())}, f.suffix...)
		}, UptoRejectUnexpectedInstruction},
	}
	for name, tc := range cases {
		f := newPreflightFixture()
		// Memo contents are policed only on a route that declares one.
		f.route.Memo = UptoRouteMemo("GET /reports")
		declared, err := solanatx.BuildMemoInstruction(f.route.Memo)
		if err != nil {
			t.Fatal(err)
		}
		f.suffix = []solana.Instruction{declared}
		f.suffix = tc.suffix(f)
		if got := UptoReasonOf(f.verify(t, testutil.NewFakeRPC())); got != tc.want {
			t.Errorf("%s: reason %d, want %d", name, got, tc.want)
		}
	}
}

func TestUptoOpenPolicyBindsEveryArgument(t *testing.T) {
	cases := map[string]struct {
		edit    func(solana.Instruction) solana.Instruction
		payload func(map[string]any)
		route   func(*UptoRoute)
		want    UptoRejectReason
	}{
		// The channel PDA is derived from salt and open_slot, so forging them
		// in the arguments alone is what a mismatched open would do.
		"salt":           {edit: editOpenData(func(d []byte) { d[1]++ }), want: UptoRejectOpenBindingMismatch},
		"deposit":        {edit: editOpenData(func(d []byte) { d[9]++ }), want: UptoRejectOpenBindingMismatch},
		"grace period":   {edit: editOpenData(func(d []byte) { d[17]++ }), want: UptoRejectOpenBindingMismatch},
		"open slot":      {edit: editOpenData(func(d []byte) { d[21]++ }), want: UptoRejectOpenBindingMismatch},
		"truncated args": {edit: editOpenData(func(d []byte) { binary.LittleEndian.PutUint32(d[29:], 2) }), want: UptoRejectOpenBindingMismatch},
		"discriminator":  {edit: editOpenData(func(d []byte) { d[0] = 3 }), want: UptoRejectUnexpectedInstruction},
		"route delay":    {route: func(r *UptoRoute) { r.WithdrawDelaySeconds = 1200 }, want: UptoRejectOpenBindingMismatch},
		"channel id": {payload: func(p map[string]any) { p["channelId"] = testutil.NewPrivateKey().PublicKey().String() },
			want: UptoRejectChannelIDMismatch},
	}
	for name, tc := range cases {
		f := newPreflightFixture()
		f.openEdit, f.payload = tc.edit, tc.payload
		if tc.route != nil {
			tc.route(&f.route)
		}
		if got := UptoReasonOf(f.verify(t, testutil.NewFakeRPC())); got != tc.want {
			t.Errorf("%s: reason %d (%v), want %d", name, got, f.verify(t, testutil.NewFakeRPC()), tc.want)
		}
	}
}

func TestUptoOpenPolicyPinsAccountsAndPrivileges(t *testing.T) {
	stranger := testutil.NewPrivateKey().PublicKey()
	cases := map[string]struct {
		edit func(f *preflightFixture) func(solana.Instruction) solana.Instruction
		want UptoRejectReason
	}{
		"other mint": {func(*preflightFixture) func(solana.Instruction) solana.Instruction {
			return editOpenAccount(3, solana.Meta(stranger))
		}, UptoRejectOpenBindingMismatch},
		"other channel": {func(*preflightFixture) func(solana.Instruction) solana.Instruction {
			return editOpenAccount(5, solana.Meta(stranger).WRITE())
		}, UptoRejectChannelIDMismatch},
		"read-only channel": {func(f *preflightFixture) func(solana.Instruction) solana.Instruction {
			return editOpenAccount(5, solana.Meta(f.channel(t)))
		}, UptoRejectOpenBindingMismatch},
		"extra account": {func(*preflightFixture) func(solana.Instruction) solana.Instruction {
			return func(ix solana.Instruction) solana.Instruction {
				data, _ := ix.Data()
				return solana.NewInstruction(ix.ProgramID(), append(append(solana.AccountMetaSlice{}, ix.Accounts()...), solana.Meta(stranger)), data)
			}
		}, UptoRejectOpenBindingMismatch},
		"writable token program": {func(*preflightFixture) func(solana.Instruction) solana.Instruction {
			return editOpenAccount(8, solana.Meta(solana.TokenProgramID).WRITE())
		}, UptoRejectOpenBindingMismatch},
	}
	for name, tc := range cases {
		f := newPreflightFixture()
		f.openEdit = tc.edit(f)
		if got := UptoReasonOf(f.verify(t, testutil.NewFakeRPC())); got != tc.want {
			t.Errorf("%s: reason %d (%v), want %d", name, got, f.verify(t, testutil.NewFakeRPC()), tc.want)
		}
	}
}

func TestUptoOpenPolicyHoldsTheSlotWindow(t *testing.T) {
	for name, tc := range map[string]struct {
		slot uint64
		want UptoRejectReason
	}{
		"current":         {preflightOpenSlot, 0},
		"window edge":     {preflightOpenSlot + UptoOpenSlotWindow, 0},
		"ahead":           {preflightOpenSlot - 1, UptoRejectOpenBindingMismatch},
		"past the window": {preflightOpenSlot + UptoOpenSlotWindow + 1, UptoRejectOpenBindingMismatch},
	} {
		f := newPreflightFixture()
		if got := UptoReasonOf(f.verifyAt(t, testutil.NewFakeRPC(), tc.slot)); got != tc.want {
			t.Errorf("%s: reason %d, want %d", name, got, tc.want)
		}
	}
}

func TestUnusableTokenAccountExtensions(t *testing.T) {
	owner := testutil.NewPrivateKey().PublicKey()
	mint := testutil.NewPrivateKey().PublicKey()
	base := func() []byte {
		data := make([]byte, tokenAccountBytes)
		copy(data[0:32], mint[:])
		copy(data[32:64], owner[:])
		data[tokenAccountStateOffset] = tokenAccountInitialized
		return data
	}
	extended := func(tail ...byte) []byte { return append(append(base(), tokenAccountTypeAccount), tail...) }
	immutable := []byte{extensionImmutableOwner, 0, 0, 0}
	tooMany := extended()
	for i := 0; i <= maxTokenAccountExtensions; i++ {
		tooMany = append(tooMany, immutable...)
	}
	cases := map[string]struct {
		data []byte
		want string
	}{
		"immutable owner":     {extended(immutable...), ""},
		"zero padding":        {extended(append(immutable, 0, 0)...), ""},
		"short":               {base()[:100], "not an initialized token account"},
		"other mint":          {func() []byte { d := base(); copy(d[0:32], owner[:]); return d }(), "holds mint"},
		"other owner":         {func() []byte { d := base(); copy(d[32:64], mint[:]); return d }(), "is owned by"},
		"uninitialized":       {func() []byte { d := base(); d[tokenAccountStateOffset] = 0; return d }(), "account state 0"},
		"mint account type":   {append(base(), 1), "extension 1"},
		"transfer hook":       {extended(14, 0, 0, 0), "extension 14"},
		"truncated header":    {extended(7, 0), "extension 65535"},
		"overlong extension":  {extended(7, 0, 9, 0), "extension 65535"},
		"too many extensions": {tooMany, "extension 65535"},
	}
	for name, tc := range cases {
		account := &rpc.Account{Owner: solana.TokenProgramID, Data: rpc.DataBytesOrJSONFromBytes(tc.data)}
		got := unusableTokenAccount(account, owner, mint, solana.TokenProgramID)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
