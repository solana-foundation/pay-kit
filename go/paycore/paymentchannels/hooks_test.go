package paymentchannels

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gagliardetto/solana-go"
)

func TestChannelHooksRoundTripStrictly(t *testing.T) {
	hooks := testHooks(t)
	if hooks.IsEmpty() || (ChannelHooks{}).IsEmpty() == false {
		t.Fatal("IsEmpty does not follow the enabled slots")
	}
	encoded, err := json.Marshal(hooks)
	if err != nil {
		t.Fatal(err)
	}
	// Bytes travel as integer arrays and empty accounts/staticData are emitted.
	if !strings.Contains(string(encoded), `"entrypoint":[1,2,3,4,5,6,7,8]`) || !strings.Contains(string(encoded), `"accounts":[]`) ||
		!strings.Contains(string(encoded), `"staticData":[]`) {
		t.Fatalf("encoded %s", encoded)
	}
	var again ChannelHooks
	if err := json.Unmarshal(encoded, &again); err != nil {
		t.Fatalf("decode own encoding: %v", err)
	}
	reencoded, err := json.Marshal(again)
	if err != nil || string(reencoded) != string(encoded) {
		t.Fatalf("round trip changed:\n %s\n %s", encoded, reencoded)
	}

	program := `"programId":"HqznL4EpJTbWZmqqetb4sJPftBUN1s6uNdQURBAfAsBr"`
	for name, raw := range map[string]string{
		"unknown slot":        `{"midFund":{` + program + `,"entrypoint":[1,2,3,4,5,6,7,8]}}`,
		"unknown field":       `{"preFund":{` + program + `,"entrypoint":[1,2,3,4,5,6,7,8],"signer":true}}`,
		"signer flag":         `{"preFund":{` + program + `,"entrypoint":[1,2,3,4,5,6,7,8],"accounts":[{"address":"x","writable":true,"signer":true}]}}`,
		"no program":          `{"preFund":{"entrypoint":[1,2,3,4,5,6,7,8]}}`,
		"no entrypoint":       `{"preFund":{` + program + `}}`,
		"short entrypoint":    `{"preFund":{` + program + `,"entrypoint":[1,2,3]}}`,
		"byte out of range":   `{"preFund":{` + program + `,"entrypoint":[1,2,3,4,5,6,7,256]}}`,
		"account no writable": `{"preFund":{` + program + `,"entrypoint":[1,2,3,4,5,6,7,8],"accounts":[{"address":"x"}]}}`,
		"trailing data":       `{} {}`,
	} {
		var decoded ChannelHooks
		if err := json.Unmarshal([]byte(raw), &decoded); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestChannelHooksValidateBounds(t *testing.T) {
	address := func() string { return solana.NewWallet().PublicKey().String() }
	cases := map[string]func(*HookDescriptor){
		"bad program":       func(h *HookDescriptor) { h.ProgramID = "x" },
		"zero program":      func(h *HookDescriptor) { h.ProgramID = solana.PublicKey{}.String() },
		"bad account":       func(h *HookDescriptor) { h.Accounts = []HookAccount{{Address: "x"}} },
		"account is target": func(h *HookDescriptor) { h.Accounts = []HookAccount{{Address: h.ProgramID}} },
		"too much data":     func(h *HookDescriptor) { h.StaticData = make(HookBytes, MaxHookStaticData+1) },
		"too many accounts": func(h *HookDescriptor) {
			h.Accounts = nil
			for i := 0; i <= MaxHookAccounts; i++ {
				h.Accounts = append(h.Accounts, HookAccount{Address: address()})
			}
		},
	}
	for name, mutate := range cases {
		hooks := testHooks(t)
		mutate(hooks.PreFund)
		if err := hooks.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := hooks.EncodeOpenSuffix(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	hooks := testHooks(t)
	hooks.PreFund.Accounts = nil
	for i := 0; i < MaxHookAccounts; i++ {
		hooks.PreFund.Accounts = append(hooks.PreFund.Accounts, HookAccount{Address: address()})
	}
	hooks.PreFund.StaticData = make(HookBytes, MaxHookStaticData)
	if err := hooks.Validate(); err != nil {
		t.Fatalf("hook at its bounds: %v", err)
	}
}

func TestCallbackAuthorityIsPhaseAndProgramBound(t *testing.T) {
	program := solana.MustPublicKeyFromBase58(ProgramID)
	channel, target := solana.NewWallet().PublicKey(), solana.NewWallet().PublicKey()
	hash, err := testHooks(t).ConfigHash()
	if err != nil {
		t.Fatal(err)
	}
	first, err := FindCallbackAuthority(channel, hash, 0, target, program)
	if err != nil {
		t.Fatal(err)
	}
	second, err := FindCallbackAuthority(channel, hash, 1, target, program)
	if err != nil || first.Equals(second) {
		t.Fatalf("phases share an authority: %s %v", second, err)
	}
	if _, err := FindCallbackAuthority(channel, hash, hookSlotCount, target, program); err == nil {
		t.Fatal("a phase past the last slot was derived")
	}
	if _, err := FindCallbackAuthority(channel, hash, 0, target, solana.SystemProgramID); err == nil {
		t.Fatal("an authority was derived for an unknown program")
	}
}

func TestBuildTopUpWithHooksAppendsTheFundPhaseAccounts(t *testing.T) {
	hooks := testHooks(t)
	params := TopUpParams{
		Payer: solana.NewWallet().PublicKey(), Channel: solana.NewWallet().PublicKey(), Mint: solana.NewWallet().PublicKey(),
		Amount: 5, TokenProgram: solana.TokenProgramID, ProgramID: solana.MustPublicKeyFromBase58(ProgramID),
	}
	plain, err := BuildTopUpInstruction(params)
	if err != nil {
		t.Fatal(err)
	}
	hooked, err := BuildTopUpWithHooksInstruction(params, hooks)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := FundPhaseHookAccounts(params.Channel, hooks, params.ProgramID)
	if err != nil {
		t.Fatal(err)
	}
	if len(hooked.Accounts()) != len(plain.Accounts())+len(extra) {
		t.Fatalf("hooked top up has %d accounts, want %d", len(hooked.Accounts()), len(plain.Accounts())+len(extra))
	}
	data, err := hooked.Data()
	if err != nil || data[0] != TopUpWithHooksDiscriminator {
		t.Fatalf("discriminator %v %v", data, err)
	}
	aliased := testHooks(t)
	aliased.PreFund.Accounts = []HookAccount{{Address: params.Channel.String()}}
	if _, err := BuildTopUpWithHooksInstruction(params, aliased); err == nil {
		t.Fatal("a hook account aliasing the channel was accepted")
	}
	selfTarget := testHooks(t)
	selfTarget.PreFund.ProgramID = ProgramID
	if _, err := BuildTopUpWithHooksInstruction(params, selfTarget); err == nil {
		t.Fatal("a hook targeting the channel program was accepted")
	}
}
