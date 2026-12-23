package paymentchannels

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/gagliardetto/solana-go"
)

func testHooks(t *testing.T) ChannelHooks {
	t.Helper()
	raw := `{"preFund":{"programId":"HqznL4EpJTbWZmqqetb4sJPftBUN1s6uNdQURBAfAsBr","entrypoint":[99,114,101,100,105,116,33,33],` +
		`"accounts":[{"address":"7Squ4c2HpaTTVZSXyTZYte7Eei2UL8cceHqVL56fjo17","writable":true},` +
		`{"address":"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA","writable":false}],"staticData":[5]},` +
		`"postDistribute":{"programId":"HqznL4EpJTbWZmqqetb4sJPftBUN1s6uNdQURBAfAsBr","entrypoint":[1,2,3,4,5,6,7,8]}}`
	var hooks ChannelHooks
	if err := json.Unmarshal([]byte(raw), &hooks); err != nil {
		t.Fatalf("decode hooks: %v", err)
	}
	return hooks
}

func TestResolveDeploymentFailsClosed(t *testing.T) {
	program := solana.MustPublicKeyFromBase58(ProgramID)
	three := uint8(3)
	if _, err := ResolveDeployment(program, &three); err == nil {
		t.Fatal("version 3 accepted")
	}
	if _, err := ResolveDeployment(solana.SystemProgramID, nil); err == nil {
		t.Fatal("unknown program accepted")
	}
	deployment, err := ResolveDeployment(program, nil)
	if err != nil || deployment.Version() != ChannelVersion1 {
		t.Fatalf("absent version = %+v, %v", deployment, err)
	}
}

func TestEncodeOpenSuffixIsCompactAndSlotOrdered(t *testing.T) {
	suffix, err := testHooks(t).EncodeOpenSuffix()
	if err != nil {
		t.Fatal(err)
	}
	// preFund: 1 + 32 + 8 + 2 + 1 static + 2*33; postFund 1; preDistribute 1;
	// postDistribute: 1 + 32 + 8 + 2.
	want := (1 + 32 + 8 + 2 + 1 + 66) + 1 + 1 + (1 + 32 + 8 + 2)
	if len(suffix) != want {
		t.Fatalf("suffix length = %d, want %d", len(suffix), want)
	}
	if suffix[0] != 1 || suffix[110] != 0 || suffix[111] != 0 || suffix[112] != 1 {
		t.Fatalf("slot tags = %d %d %d %d", suffix[0], suffix[110], suffix[111], suffix[112])
	}
}

func TestBuildOpenWithHooksAppendsFundPhaseBundle(t *testing.T) {
	hooks := testHooks(t)
	params := OpenChannelParams{
		Payer:            solana.NewWallet().PublicKey(),
		RentPayer:        solana.NewWallet().PublicKey(),
		Payee:            solana.NewWallet().PublicKey(),
		Mint:             solana.NewWallet().PublicKey(),
		AuthorizedSigner: solana.NewWallet().PublicKey(),
		Salt:             7,
		OpenSlot:         250_000_000,
		Deposit:          1000,
		GracePeriod:      900,
		TokenProgram:     solana.TokenProgramID,
	}
	v1, err := BuildOpenInstruction(params)
	if err != nil {
		t.Fatal(err)
	}
	hooked, err := BuildOpenWithHooksInstruction(params, hooks)
	if err != nil {
		t.Fatal(err)
	}
	v1Data, _ := v1.Data()
	data, _ := hooked.Data()
	suffix, _ := hooks.EncodeOpenSuffix()
	if data[0] != OpenWithHooksDiscriminator || !bytes.Equal(data[1:len(v1Data)], v1Data[1:]) || !bytes.Equal(data[len(v1Data):], suffix) {
		t.Fatal("hooked open data is not the V1 data with tag 10 and the suffix")
	}
	accounts := hooked.Accounts()
	// preFund bundle only: target, callback authority, two extras.
	if len(accounts) != len(v1.Accounts())+4 {
		t.Fatalf("accounts = %d, V1 = %d", len(accounts), len(v1.Accounts()))
	}
	for _, meta := range accounts[len(v1.Accounts()):] {
		if meta.IsSigner {
			t.Fatal("a hook account acquired signer privileges")
		}
	}
	if !accounts[len(v1.Accounts())+2].IsWritable || accounts[len(v1.Accounts())+3].IsWritable {
		t.Fatal("hook extra writability not preserved")
	}
}

func TestHooksRefuseSelfTargetAndAliasing(t *testing.T) {
	hooks := testHooks(t)
	hooks.PreFund.ProgramID = ProgramID
	if err := hooks.ValidateForProgram(solana.MustPublicKeyFromBase58(ProgramID)); err == nil {
		t.Fatal("self-targeting hook accepted")
	}
	hooks = testHooks(t)
	hooks.PreFund.Accounts = append(hooks.PreFund.Accounts, hooks.PreFund.Accounts[0])
	if err := hooks.Validate(); err == nil {
		t.Fatal("duplicate hook account accepted")
	}
}

func TestBuildDistributeWithHooksAppendsTheDistributionBundle(t *testing.T) {
	hooks := testHooks(t)
	programID := solana.MustPublicKeyFromBase58(ProgramID)
	params := DistributeParams{
		Channel:      solana.NewWallet().PublicKey(),
		Payer:        solana.NewWallet().PublicKey(),
		RentPayer:    solana.NewWallet().PublicKey(),
		Payee:        solana.NewWallet().PublicKey(),
		Mint:         solana.NewWallet().PublicKey(),
		Recipients:   []Distribution{{Recipient: solana.NewWallet().PublicKey(), Bps: 2_500}},
		TokenProgram: solana.TokenProgramID,
	}
	v1, err := BuildDistributeInstruction(params)
	if err != nil {
		t.Fatal(err)
	}
	hooked, err := BuildDistributeWithHooksInstruction(params, hooks)
	if err != nil {
		t.Fatal(err)
	}
	v1Data, _ := v1.Data()
	data, _ := hooked.Data()
	if data[0] != DistributeWithHooksDiscriminator || !bytes.Equal(data[1:], v1Data[1:]) {
		t.Fatal("hooked distribute data is not the V1 data with tag 12")
	}
	accounts := hooked.Accounts()
	base := len(v1.Accounts())
	// postDistribute only (preFund is a fund-phase hook): target and its
	// phase-3 callback authority, no extras.
	if len(accounts) != base+2 {
		t.Fatalf("accounts = %d, V1 = %d", len(accounts), base)
	}
	for i, meta := range v1.Accounts() {
		if *accounts[i] != *meta {
			t.Fatalf("V1 account %d changed", i)
		}
	}
	hash, _ := hooks.ConfigHash()
	target := solana.MustPublicKeyFromBase58(hooks.PostDistribute.ProgramID)
	authority, err := FindCallbackAuthority(params.Channel, hash, 3, target, programID)
	if err != nil {
		t.Fatal(err)
	}
	if !accounts[base].PublicKey.Equals(target) || !accounts[base+1].PublicKey.Equals(authority) {
		t.Fatal("distribution bundle is not the postDistribute target and its phase-3 authority")
	}
	for _, meta := range accounts[base:] {
		if meta.IsSigner || meta.IsWritable {
			t.Fatal("a hook target or authority acquired privileges")
		}
	}
	fund, err := FundPhaseHookAccounts(params.Channel, hooks, programID)
	if err != nil || len(fund) != 4 {
		t.Fatalf("fund-phase bundle = %d accounts, %v; want the preFund bundle of 4", len(fund), err)
	}
}

// v2Account is the account the program writes for hooks: a V2 base prefix,
// an idle guard, the commitment and the fixed slots.
func v2Account(t *testing.T, hooks ChannelHooks) []byte {
	t.Helper()
	data := make([]byte, ChannelAccountV2Size)
	data[0], data[1] = 1, ChannelVersion2
	hash, err := hooks.ConfigHash()
	if err != nil {
		t.Fatal(err)
	}
	fixed, err := hooks.EncodeFixed()
	if err != nil {
		t.Fatal(err)
	}
	copy(data[configHashOffset:], hash[:])
	copy(data[hookSlotsOffset:], fixed[:])
	return data
}

func TestDecodeChannelHooksRoundTripsTheCommittedPolicy(t *testing.T) {
	program := solana.MustPublicKeyFromBase58(ProgramID)
	hooks := testHooks(t)
	decoded, err := DecodeChannelHooks(v2Account(t, hooks), program)
	if err != nil {
		t.Fatal(err)
	}
	if same, err := SameHooks(decoded, hooks); err != nil || !same {
		t.Fatalf("decoded %+v, want the committed policy (%v)", decoded, err)
	}
	other := testHooks(t)
	other.PostDistribute.Entrypoint[0] ^= 1
	if same, _ := SameHooks(decoded, other); same {
		t.Fatal("a different entrypoint compared equal")
	}
	empty, err := DecodeChannelHooks(v2Account(t, ChannelHooks{}), program)
	if err != nil || !empty.IsEmpty() {
		t.Fatalf("empty policy: %+v %v", empty, err)
	}
}

func TestDecodeChannelHooksFailsClosed(t *testing.T) {
	program := solana.MustPublicKeyFromBase58(ProgramID)
	preFund := hookSlotsOffset
	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"V1 length", func(d []byte) []byte { return d[:ChannelAccountV1Size] }},
		{"one byte long", func(d []byte) []byte { return append(d, 0) }},
		{"V1 version byte", func(d []byte) []byte { d[1] = ChannelVersion1; return d }},
		{"active guard", func(d []byte) []byte { d[guardOffset] = 1; return d }},
		{"commitment mismatch", func(d []byte) []byte { d[configHashOffset] ^= 1; return d }},
		{"account count over bound", func(d []byte) []byte { d[preFund+hookCountOffset] = MaxHookAccounts + 1; return d }},
		{"static padding", func(d []byte) []byte { d[preFund+hookAccountsOffset-1] = 1; return d }},
		{"account padding", func(d []byte) []byte { d[preFund+HookDescriptorSize-1] = 1; return d }},
		{"writable flag", func(d []byte) []byte { d[preFund+hookAccountsOffset+32] = 2; return d }},
		{"disabled slot payload", func(d []byte) []byte { d[hookSlotsOffset+HookDescriptorSize+40] = 1; return d }},
	}
	for _, tc := range cases {
		if _, err := DecodeChannelHooks(tc.mutate(v2Account(t, testHooks(t))), program); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}
