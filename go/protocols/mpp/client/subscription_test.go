package client

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

type keySigner struct{ key solana.PrivateKey }

func (s keySigner) PublicKey() solana.PublicKey                   { return s.key.PublicKey() }
func (s keySigner) Sign(payload []byte) (solana.Signature, error) { return s.key.Sign(payload) }

// planFixture is a Plan the subscription tests mutate one field at a time.
type planFixture struct {
	owner, mint, recipient solana.PublicKey
	planID, amount, hours  uint64
	createdAt              int64
	status                 byte
	destinations, pullers  []solana.PublicKey
}

func newPlanFixture() planFixture {
	recipient := solana.NewWallet().PublicKey()
	return planFixture{
		owner: solana.NewWallet().PublicKey(), mint: solana.NewWallet().PublicKey(), recipient: recipient,
		planID: 7, amount: 10_000_000, hours: 720, createdAt: 1_700_000_000, status: subscriptions.PlanStatusActive,
		destinations: []solana.PublicKey{recipient},
	}
}

func (p planFixture) address() (solana.PublicKey, uint8) {
	return subscriptions.FindPlanPDA(p.owner, p.planID, subscriptions.DefaultProgramID())
}

func (p planFixture) bytes() []byte {
	_, bump := p.address()
	data := make([]byte, subscriptions.PlanAccountMinLen)
	data[0] = subscriptions.PlanDiscriminator
	copy(data[1:33], p.owner[:])
	data[33], data[34] = bump, p.status
	binary.LittleEndian.PutUint64(data[35:], p.planID)
	copy(data[43:75], p.mint[:])
	binary.LittleEndian.PutUint64(data[75:], p.amount)
	binary.LittleEndian.PutUint64(data[83:], p.hours)
	binary.LittleEndian.PutUint64(data[91:], uint64(p.createdAt))
	for i, key := range p.destinations {
		copy(data[107+32*i:], key[:])
	}
	for i, key := range p.pullers {
		copy(data[235+32*i:], key[:])
	}
	return data
}

func (p planFixture) terms(t *testing.T) intents.SubscriptionTerms {
	t.Helper()
	plan, _ := p.address()
	return intents.SubscriptionTerms{
		Amount: p.amount, Mint: p.mint, PeriodUnit: intents.PeriodUnitDay, PeriodCount: 30, PeriodHours: 720,
		Recipient: p.recipient, PlanAddress: plan, TokenProgram: solana.TokenProgramID, Decimals: 6,
		Puller: p.owner, SubscriptionProgram: subscriptions.DefaultProgramID(), Network: "devnet",
	}
}

func TestVerifyPlanAcceptsAMatchingPlan(t *testing.T) {
	plan := newPlanFixture()
	verified, err := VerifyPlan(plan.terms(t), nil, subscriptions.DefaultProgramID(), plan.bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !verified.Owner().Equals(plan.owner) {
		t.Fatalf("owner = %s", verified.Owner())
	}
}

// "Clients MUST NOT sign an activation transaction whose on-chain Plan does
// not match the challenge." Each mismatch is an invalid challenge.
func TestVerifyPlanRefusesAMismatchedPlan(t *testing.T) {
	stranger := solana.NewWallet().PublicKey()
	for name, mutate := range map[string]func(*planFixture){
		"amount":            func(p *planFixture) { p.amount++ },
		"period":            func(p *planFixture) { p.hours = 168 },
		"mint":              func(p *planFixture) { p.mint = stranger },
		"inactive":          func(p *planFixture) { p.status = 0 },
		"no destination":    func(p *planFixture) { p.destinations = nil },
		"two destinations":  func(p *planFixture) { p.destinations = append(p.destinations, stranger) },
		"other destination": func(p *planFixture) { p.destinations = []solana.PublicKey{stranger} },
	} {
		plan := newPlanFixture()
		terms := plan.terms(t)
		mutate(&plan)
		_, err := VerifyPlan(terms, nil, subscriptions.DefaultProgramID(), plan.bytes())
		var sdkErr *paycore.Error
		if !errors.As(err, &sdkErr) || sdkErr.Code != core.ErrCodeInvalidChallenge {
			t.Errorf("%s: err = %v, want invalid-challenge", name, err)
		}
	}
}

func TestVerifyPlanPullerMustBeOwnerOrListed(t *testing.T) {
	plan := newPlanFixture()
	terms := plan.terms(t)
	terms.Puller = solana.NewWallet().PublicKey()
	if _, err := VerifyPlan(terms, nil, subscriptions.DefaultProgramID(), plan.bytes()); err == nil {
		t.Fatal("an unlisted puller was accepted")
	}
	plan.pullers = []solana.PublicKey{terms.Puller}
	if _, err := VerifyPlan(terms, nil, subscriptions.DefaultProgramID(), plan.bytes()); err != nil {
		t.Fatalf("a listed puller was refused: %v", err)
	}
}

func TestVerifyPlanRefusesAForeignOwnerOrProgram(t *testing.T) {
	plan := newPlanFixture()
	if _, err := VerifyPlan(plan.terms(t), nil, solana.NewWallet().PublicKey(), plan.bytes()); err == nil {
		t.Fatal("a plan owned by another program was accepted")
	}
	terms := plan.terms(t)
	terms.SubscriptionProgram = solana.NewWallet().PublicKey()
	// An untrusted program is refused before the RPC is asked anything: the
	// fake RPC knows no account, so reaching it would fail differently.
	_, err := FetchVerifiedPlan(context.Background(), testutil.NewFakeRPC(), terms, nil)
	if err == nil || !strings.Contains(err.Error(), "Untrusted subscription program") {
		t.Fatalf("untrusted program err = %v", err)
	}
}

// activationRPC serves the plan and an initialized SubscriptionAuthority.
func activationRPC(plan planFixture, subscriber solana.PublicKey) *testutil.FakeRPC {
	rpc := testutil.NewFakeRPC()
	program := subscriptions.DefaultProgramID()
	address, _ := plan.address()
	rpc.MintOwners[address.String()] = program
	rpc.AccountData[address.String()] = plan.bytes()
	authority, _ := subscriptions.FindSubscriptionAuthorityPDA(subscriber, plan.mint, program)
	data := make([]byte, subscriptions.SubscriptionAuthorityLen)
	binary.LittleEndian.PutUint64(data[98:], 77)
	rpc.MintOwners[authority.String()] = program
	rpc.AccountData[authority.String()] = data
	return rpc
}

func challengeFor(t *testing.T, request map[string]any) wire.PaymentChallenge {
	t.Helper()
	encoded, err := wire.NewBase64URLJSONValue(request)
	if err != nil {
		t.Fatal(err)
	}
	return wire.NewChallengeWithSecret("secret", "api.example.com", "solana", "subscription", encoded)
}

func requestFor(plan planFixture, externalID *string) map[string]any {
	address, _ := plan.address()
	request := map[string]any{
		"amount": "10000000", "currency": plan.mint.String(), "periodUnit": "day", "periodCount": "30",
		"recipient": plan.recipient.String(),
		"methodDetails": map[string]any{
			"planAddress": address.String(), "mint": plan.mint.String(), "decimals": 6, "network": "devnet",
			"tokenProgram": solana.TokenProgramID.String(), "puller": plan.owner.String(),
			"subscriptionProgram": subscriptions.ProgramID,
		},
	}
	if externalID != nil {
		request["externalId"] = *externalID
	}
	return request
}

func TestActivationCarriesTheSpecInstructionsAndProof(t *testing.T) {
	plan := newPlanFixture()
	signer := keySigner{key: testutil.NewPrivateKey()}
	memo := "order-42"
	challenge := challengeFor(t, requestFor(plan, &memo))
	activation, err := BuildSubscriptionActivationCredential(context.Background(), signer,
		activationRPC(plan, signer.PublicKey()), challenge, BuildSubscriptionActivationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := intents.DecodeActivatePayload(*activation.Credential.Payload)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := solanatx.DecodeTransactionBase64(*payload.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	// [limit, price, create_ata_idempotent, subscribe, transfer_subscription, memo]
	if n := len(tx.Message.Instructions); n != 6 {
		t.Fatalf("activation has %d instructions, want 6", n)
	}
	if !tx.Message.AccountKeys[0].Equals(signer.PublicKey()) {
		t.Fatalf("fee payer = %s, want the subscriber", tx.Message.AccountKeys[0])
	}
	if ok, err := payload.Authentication.Verify(activation.SubscriptionDelegation); !ok || err != nil {
		t.Fatalf("proof = %v, %v", ok, err)
	}
	if activation.Credential.Source != "did:pkh:solana:devnet:"+signer.PublicKey().String() {
		t.Fatalf("source = %s", activation.Credential.Source)
	}
}

func TestActivationRefusesAMissingPlan(t *testing.T) {
	plan := newPlanFixture()
	signer := keySigner{key: testutil.NewPrivateKey()}
	_, err := BuildSubscriptionActivationCredential(context.Background(), signer, testutil.NewFakeRPC(),
		challengeFor(t, requestFor(plan, nil)), BuildSubscriptionActivationOptions{})
	var sdkErr *paycore.Error
	if !errors.As(err, &sdkErr) || sdkErr.Code != core.ErrCodeInvalidChallenge {
		t.Fatalf("missing plan err = %v, want invalid-challenge", err)
	}
}
