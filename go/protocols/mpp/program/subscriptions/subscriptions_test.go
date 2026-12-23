package subscriptions

import (
	"encoding/base64"
	"encoding/binary"
	"testing"

	solana "github.com/gagliardetto/solana-go"
)

const (
	testPlan       = "HwAK86K8LTVqmactps2Dro8oCqBvJyPwVWiZo4FiT6dK"
	testSubscriber = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB"
	testMint       = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"
)

func mustKey(t *testing.T, text string) solana.PublicKey {
	t.Helper()
	key, err := solana.PublicKeyFromBase58(text)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The PDAs and data encodings are frozen by the shared conformance vectors
// (harness/vectors/subscription-canonical.json); a drift here breaks every
// activation the other SDKs build or verify.
func TestPDAsMatchTheFrozenVectors(t *testing.T) {
	program := DefaultProgramID()
	delegation, _ := FindSubscriptionPDA(mustKey(t, testPlan), mustKey(t, testSubscriber), program)
	if got := delegation.String(); got != "AwCtiXLhCLxYytJ9Gz5qQBd8GxY6GrwfRdeevPysEgJy" {
		t.Fatalf("delegation PDA = %s", got)
	}
	authority, _ := FindSubscriptionAuthorityPDA(mustKey(t, testSubscriber), mustKey(t, testMint), program)
	if got := authority.String(); got != "HDfdM5VHN3zD94ZUp9J7tsPKGi8kfsoozfBGGbcAgLkY" {
		t.Fatalf("authority PDA = %s", got)
	}
}

func TestInstructionDataMatchesTheFrozenVectors(t *testing.T) {
	subscribe := SubscribeData{
		PlanID: 7, PlanBump: 253, ExpectedMint: mustKey(t, testMint), ExpectedAmount: 10_000_000,
		ExpectedPeriodHours: 720, ExpectedCreatedAt: 1_700_000_000, ExpectedSubscriptionAuthorityInitID: 77,
	}.Bytes()
	if got := base64.RawURLEncoding.EncodeToString(subscribe); got != "CwcAAAAAAAAA_TtELLORIVfxOpM9ATQoLQMrX_7NAaLb8bd5BgjfAC6ngJaYAAAAAADQAgAAAAAAAADxU2UAAAAATQAAAAAAAAA" {
		t.Fatalf("subscribe data = %s", got)
	}
	transfer := TransferData{Amount: 10_000_000, Delegator: mustKey(t, testSubscriber), Mint: mustKey(t, testMint)}
	encoded := transfer.Bytes()
	if got := base64.RawURLEncoding.EncodeToString(encoded); got != "CoCWmAAAAAAA6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw7RCyzkSFX8TqTPQE0KC0DK1_-zQGi2_G3eQYI3wAupw" {
		t.Fatalf("transfer data = %s", got)
	}
	decoded, err := DecodeTransferData(encoded)
	if err != nil || decoded != transfer {
		t.Fatalf("transfer round trip = %+v, %v", decoded, err)
	}
	if _, err := DecodeTransferData(encoded[:len(encoded)-1]); err == nil {
		t.Fatal("a short transfer payload decoded")
	}
}

// The vendored IDL marks the cancel subscriber read-only; the program
// refunds rent to it, so it must stay a writable signer.
func TestCancelSubscriptionSubscriberIsAWritableSigner(t *testing.T) {
	program := DefaultProgramID()
	ix := BuildCancelSubscription(program, CancelSubscriptionAccounts{
		Subscriber: mustKey(t, testSubscriber), Plan: mustKey(t, testPlan),
		Subscription:   mustKey(t, "AwCtiXLhCLxYytJ9Gz5qQBd8GxY6GrwfRdeevPysEgJy"),
		EventAuthority: FindEventAuthorityPDA(program),
	})
	accounts := ix.Accounts()
	if len(accounts) != 5 || !accounts[0].IsSigner || !accounts[0].IsWritable || !accounts[2].IsWritable {
		t.Fatalf("cancel account metas = %+v", accounts)
	}
	data, err := ix.Data()
	if err != nil || len(data) != 1 || data[0] != InstructionCancelSubscription {
		t.Fatalf("cancel data = %v, %v", data, err)
	}
}

func TestSubscribeAppendsTheSponsorAsTrailingSigner(t *testing.T) {
	program := DefaultProgramID()
	sponsor := solana.NewWallet().PublicKey()
	accounts := SubscribeAccounts{Subscriber: mustKey(t, testSubscriber), Plan: mustKey(t, testPlan)}
	if n := len(BuildSubscribe(program, accounts, SubscribeData{}).Accounts()); n != 8 {
		t.Fatalf("unsponsored subscribe has %d accounts, want 8", n)
	}
	accounts.Payer = &sponsor
	metas := BuildSubscribe(program, accounts, SubscribeData{}).Accounts()
	if len(metas) != 9 || !metas[8].PublicKey.Equals(sponsor) || !metas[8].IsSigner || !metas[8].IsWritable {
		t.Fatalf("sponsored subscribe metas = %+v", metas)
	}
}

func TestDecodeSubscriptionDelegation(t *testing.T) {
	data := make([]byte, SubscriptionDelegationLen)
	data[0], data[1] = SubscriptionDelegationDiscriminator, SubscriptionDelegationVersion
	subscriber, plan := mustKey(t, testSubscriber), mustKey(t, testPlan)
	copy(data[3:35], subscriber[:])
	copy(data[35:67], plan[:])
	for offset, value := range map[int]uint64{99: 77, 107: 10, 115: 720, 131: 10, 139: 1_000, 147: 2_000} {
		binary.LittleEndian.PutUint64(data[offset:], value)
	}
	got, err := DecodeSubscriptionDelegation(data)
	if err != nil {
		t.Fatal(err)
	}
	want := SubscriptionDelegation{
		Subscriber: subscriber, Plan: plan, AuthorityInitID: 77, AmountPerPeriod: 10, PeriodHours: 720,
		AmountPulledInPeriod: 10, CurrentPeriodStartTS: 1_000, ExpiresAtTS: 2_000,
	}
	if got != want {
		t.Fatalf("decoded = %+v, want %+v", got, want)
	}
	data[1] = 2
	if _, err := DecodeSubscriptionDelegation(data); err == nil {
		t.Fatal("a version-2 delegation decoded")
	}
	if _, err := DecodeSubscriptionDelegation(data[:SubscriptionDelegationLen-1]); err == nil {
		t.Fatal("a short delegation decoded")
	}
}

func TestSubscriptionAuthorityInitID(t *testing.T) {
	data := make([]byte, SubscriptionAuthorityLen)
	binary.LittleEndian.PutUint64(data[subscriptionAuthorityInitIDOffset:], 42)
	if id, err := DecodeSubscriptionAuthorityInitID(data); err != nil || id != 42 {
		t.Fatalf("init id = %d, %v", id, err)
	}
	data[0] = 9
	if _, err := DecodeSubscriptionAuthorityInitID(data); err == nil {
		t.Fatal("a foreign discriminator decoded")
	}
	if _, err := ParseSubscriptionAuthorityInitID(data[:10]); err == nil {
		t.Fatal("a short authority decoded")
	}
}
