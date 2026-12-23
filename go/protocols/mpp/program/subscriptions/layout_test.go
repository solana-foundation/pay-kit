package subscriptions

import (
	"encoding/binary"
	"testing"

	solana "github.com/gagliardetto/solana-go"
)

// DecodePlan reads the fixed Borsh layout; every field sits at its offset.
func TestDecodePlanReadsEveryField(t *testing.T) {
	owner, mint := mustKey(t, testSubscriber), mustKey(t, testMint)
	data := make([]byte, PlanAccountMinLen+8) // trailing bytes are ignored
	data[0], data[33], data[34] = PlanDiscriminator, 254, PlanStatusActive
	copy(data[1:33], owner[:])
	binary.LittleEndian.PutUint64(data[35:], 7)
	copy(data[43:75], mint[:])
	binary.LittleEndian.PutUint64(data[75:], 10_000_000)
	binary.LittleEndian.PutUint64(data[83:], 720)
	binary.LittleEndian.PutUint64(data[91:], 1_700_000_000)
	binary.LittleEndian.PutUint64(data[99:], uint64(1_800_000_000))
	destination := mustKey(t, testPlan)
	copy(data[107:139], destination[:])
	puller := solana.NewWallet().PublicKey()
	pullerOffset := 107 + 32*MaxPlanDestinations
	copy(data[pullerOffset:pullerOffset+32], puller[:])
	plan, err := DecodePlan(data)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Owner.Equals(owner) || plan.Bump != 254 || plan.Status != PlanStatusActive || plan.PlanID != 7 ||
		!plan.Mint.Equals(mint) || plan.Amount != 10_000_000 || plan.PeriodHours != 720 ||
		plan.CreatedAt != 1_700_000_000 || plan.EndTS != 1_800_000_000 {
		t.Fatalf("plan %+v", plan)
	}
	if got := NonZero(plan.Destinations[:]); len(got) != 1 || !got[0].Equals(destination) {
		t.Fatalf("destinations %v", got)
	}
	if got := NonZero(plan.Pullers[:]); len(got) != 1 || !got[0].Equals(puller) {
		t.Fatalf("pullers %v", got)
	}
	if _, err := DecodePlan(data[:PlanAccountMinLen-1]); err == nil {
		t.Fatal("a short plan account decoded")
	}
	planPDA, bump := FindPlanPDA(owner, 7, DefaultProgramID())
	again, againBump := FindPlanPDA(owner, 7, DefaultProgramID())
	other, _ := FindPlanPDA(owner, 8, DefaultProgramID())
	if !planPDA.Equals(again) || bump != againBump || planPDA.Equals(other) {
		t.Fatal("the plan PDA is not a function of owner and plan id")
	}
}

func TestSubscriptionAuthorityInitIDChecksLengthAndDiscriminator(t *testing.T) {
	data := make([]byte, SubscriptionAuthorityLen)
	binary.LittleEndian.PutUint64(data[subscriptionAuthorityInitIDOffset:], 77)
	if id, err := DecodeSubscriptionAuthorityInitID(data); err != nil || id != 77 {
		t.Fatalf("init id %d %v", id, err)
	}
	if _, err := ParseSubscriptionAuthorityInitID(data[:len(data)-1]); err == nil {
		t.Fatal("a short authority account parsed")
	}
	if _, err := DecodeSubscriptionAuthorityInitID(data[:len(data)-1]); err == nil {
		t.Fatal("a short authority account decoded")
	}
	data[0] = 1
	if _, err := DecodeSubscriptionAuthorityInitID(data); err == nil {
		t.Fatal("a foreign discriminator decoded")
	}
	if _, err := ParsePubkey("x", "plan"); err == nil {
		t.Fatal("a malformed key parsed")
	}
}

func TestInstructionBuildersPinAccountPrivileges(t *testing.T) {
	program := DefaultProgramID()
	key := func() solana.PublicKey { return solana.NewWallet().PublicKey() }
	transfer := BuildTransferSubscription(program, TransferSubscriptionAccounts{
		Subscription: key(), Plan: key(), SubscriptionAuthority: key(), DelegatorATA: key(), ReceiverATA: key(),
		Caller: key(), Mint: key(), TokenProgram: solana.TokenProgramID, EventAuthority: key(),
	}, TransferData{Amount: 1, Delegator: key(), Mint: key()})
	accounts := transfer.Accounts()
	if len(accounts) != 10 || !accounts[0].IsWritable || !accounts[3].IsWritable || !accounts[4].IsWritable ||
		!accounts[5].IsSigner || accounts[5].IsWritable || !accounts[9].PublicKey.Equals(program) {
		t.Fatalf("transfer_subscription accounts %+v", accounts)
	}
	if data, _ := transfer.Data(); len(data) != TransferDataLen || data[0] != InstructionTransferSubscription {
		t.Fatalf("transfer_subscription data %v", data)
	}
	owner := key()
	initialize := BuildInitializeSubscriptionAuthority(program, InitializeSubscriptionAuthorityAccounts{
		Owner: owner, SubscriptionAuthority: key(), Mint: key(), UserATA: key(), TokenProgram: solana.TokenProgramID,
	})
	if metas := initialize.Accounts(); len(metas) != 6 || !metas[0].IsSigner || !metas[0].IsWritable || !metas[0].PublicKey.Equals(owner) {
		t.Fatalf("initialize accounts %+v", metas)
	}
	funder, wallet, mint := key(), key(), key()
	ata := FindAssociatedTokenAddress(wallet, mint, solana.TokenProgramID)
	expected, _, err := solana.FindAssociatedTokenAddress(wallet, mint)
	if err != nil || !ata.Equals(expected) {
		t.Fatalf("ATA %s, want %s (%v)", ata, expected, err)
	}
	create := BuildCreateIdempotentATA(funder, ata, wallet, mint, solana.TokenProgramID)
	if data, _ := create.Data(); len(data) != 1 || data[0] != 1 || !create.Accounts()[0].IsSigner {
		t.Fatalf("create idempotent %v", data)
	}
	if data, _ := BuildMemo("order-7").Data(); string(data) != "order-7" {
		t.Fatalf("memo %q", data)
	}
}
