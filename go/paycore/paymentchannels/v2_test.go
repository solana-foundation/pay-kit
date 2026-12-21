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
