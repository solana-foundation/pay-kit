package server

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

type subscriptionKeySigner struct{ key solana.PrivateKey }

func (s subscriptionKeySigner) PublicKey() solana.PublicKey { return s.key.PublicKey() }
func (s subscriptionKeySigner) Sign(payload []byte) (solana.Signature, error) {
	return s.key.Sign(payload)
}

// subscriptionScenario is one route, its on-chain plan and authority, and a
// subscriber.
type subscriptionScenario struct {
	owner, mint, recipient, plan solana.PublicKey
	subscriber                   subscriptionKeySigner
	rpc                          *testutil.FakeRPC
	now                          time.Time
}

const scenarioInitID = 77

func newSubscriptionScenario(t *testing.T) *subscriptionScenario {
	t.Helper()
	s := &subscriptionScenario{
		owner: solana.NewWallet().PublicKey(), mint: solana.NewWallet().PublicKey(),
		recipient: solana.NewWallet().PublicKey(), subscriber: subscriptionKeySigner{key: testutil.NewPrivateKey()},
		rpc: testutil.NewFakeRPC(), now: time.Unix(1_900_000_000, 0).UTC(),
	}
	program := subscriptions.DefaultProgramID()
	plan, bump := subscriptions.FindPlanPDA(s.owner, 7, program)
	s.plan = plan
	data := make([]byte, subscriptions.PlanAccountMinLen)
	data[0], data[33], data[34] = subscriptions.PlanDiscriminator, bump, subscriptions.PlanStatusActive
	copy(data[1:33], s.owner[:])
	binary.LittleEndian.PutUint64(data[35:], 7)
	copy(data[43:75], s.mint[:])
	binary.LittleEndian.PutUint64(data[75:], 10_000_000)
	binary.LittleEndian.PutUint64(data[83:], 720)
	binary.LittleEndian.PutUint64(data[91:], 1_700_000_000)
	copy(data[107:139], s.recipient[:])
	s.put(plan, data)
	authority := make([]byte, subscriptions.SubscriptionAuthorityLen)
	binary.LittleEndian.PutUint64(authority[98:], scenarioInitID)
	s.put(s.authority(), authority)
	return s
}

func (s *subscriptionScenario) put(address solana.PublicKey, data []byte) {
	s.rpc.MintOwners[address.String()] = subscriptions.DefaultProgramID()
	s.rpc.AccountData[address.String()] = data
}

func (s *subscriptionScenario) authority() solana.PublicKey {
	address, _ := subscriptions.FindSubscriptionAuthorityPDA(s.subscriber.PublicKey(), s.mint, subscriptions.DefaultProgramID())
	return address
}

func (s *subscriptionScenario) config() SubscriptionConfig {
	return SubscriptionConfig{
		PlanAddress: s.plan.String(), Mint: s.mint.String(), Decimals: 6, TokenProgram: solana.TokenProgramID.String(),
		Puller: s.owner.String(), Recipient: s.recipient.String(), AmountBaseUnits: "10000000",
		PeriodUnit: intents.PeriodUnitDay, PeriodCount: 30, Network: "devnet",
		ChallengeBindingSecret: "secret", Realm: "api.example.com", RPC: s.rpc,
	}
}

func (s *subscriptionScenario) server(t *testing.T, config SubscriptionConfig) *SubscriptionServer {
	t.Helper()
	server, err := NewSubscriptionServer(config)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

// activate builds an activation for srv's challenge with the real client.
func (s *subscriptionScenario) activate(t *testing.T, srv *SubscriptionServer) wire.PaymentCredential {
	t.Helper()
	challenge, err := srv.SubscriptionChallenge("10000000", nil, "2030-03-17T17:51:40Z")
	if err != nil {
		t.Fatal(err)
	}
	activation, err := client.BuildSubscriptionActivationCredential(context.Background(), s.subscriber, s.rpc,
		challenge, client.BuildSubscriptionActivationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return activation.Credential
}

func TestSubscriptionActivationRoundTrip(t *testing.T) {
	s := newSubscriptionScenario(t)
	srv := s.server(t, s.config())
	prepared, err := srv.VerifyActivation(s.activate(t, srv), s.now)
	if err != nil {
		t.Fatal(err)
	}
	if !prepared.Subscriber.Equals(s.subscriber.PublicKey()) {
		t.Fatalf("subscriber = %s", prepared.Subscriber)
	}
}

func TestSponsoredSubscriptionActivationIsCoSigned(t *testing.T) {
	s := newSubscriptionScenario(t)
	sponsor := subscriptionKeySigner{key: testutil.NewPrivateKey()}
	config := s.config()
	config.FeePayerSigner = sponsor
	srv := s.server(t, config)
	prepared, err := srv.VerifyActivation(s.activate(t, srv), s.now)
	if err != nil {
		t.Fatal(err)
	}
	tx := prepared.Transaction
	message, _ := tx.Message.MarshalBinary()
	if !tx.Message.AccountKeys[0].Equals(sponsor.PublicKey()) || !tx.Signatures[0].Verify(sponsor.PublicKey(), message) {
		t.Fatal("the sponsor's fee-payer slot is not signed")
	}
}

// mutateActivation rewrites the credential's transaction (unsigned) or
// payload and returns the mutated credential.
func mutateActivation(t *testing.T, credential wire.PaymentCredential, edit func(map[string]any)) wire.PaymentCredential {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(*credential.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	edit(payload)
	raw, _ := json.Marshal(payload)
	message := json.RawMessage(raw)
	credential.Payload = &message
	return credential
}

func TestSubscriptionActivationRefusals(t *testing.T) {
	s := newSubscriptionScenario(t)
	srv := s.server(t, s.config())
	credential := s.activate(t, srv)
	for name, tc := range map[string]struct {
		credential wire.PaymentCredential
		now        time.Time
		want       string
	}{
		"expired challenge": {credential, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC), "challenge has expired"},
		"other source": {func() wire.PaymentCredential {
			c := credential
			c.Source = "did:pkh:solana:devnet:" + solana.NewWallet().PublicKey().String()
			return c
		}(), s.now, "source does not match"},
		"push mode": {mutateActivation(t, credential, func(p map[string]any) { p["type"] = "signature" }), s.now, "Push-mode"},
		"no proof":  {mutateActivation(t, credential, func(p map[string]any) { delete(p, "authentication") }), s.now, "missing authentication"},
		"forged id": {func() wire.PaymentCredential {
			c := credential
			c.Challenge.ID = "forged"
			return c
		}(), s.now, "HMAC mismatch"},
	} {
		_, err := srv.VerifyActivation(tc.credential, tc.now)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	other := s.config()
	other.AmountBaseUnits = "5000000"
	if _, err := s.server(t, other).VerifyActivation(credential, s.now); err == nil {
		t.Error("a cheaper route accepted the activation")
	}
	devnetless := s.config()
	devnetless.Network = "mainnet"
	if _, err := s.server(t, devnetless).VerifyActivation(credential, s.now); err == nil || !strings.Contains(err.Error(), "network does not match") {
		t.Errorf("other network: err = %v", err)
	}
}

// An activation carrying an address lookup table is refused at the envelope,
// before the sponsor co-signs: its accounts are not all visible to the scope
// check. The unedited activation is the positive control.
func TestSponsoredSubscriptionActivationRefusesALookupTable(t *testing.T) {
	s := newSubscriptionScenario(t)
	config := s.config()
	config.FeePayerSigner = subscriptionKeySigner{key: testutil.NewPrivateKey()}
	srv := s.server(t, config)
	credential := s.activate(t, srv)
	if _, err := srv.VerifyActivation(credential, s.now); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	payload, err := intents.DecodeActivatePayload(*credential.Payload)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := solanatx.DecodeTransactionBase64(*payload.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	tx.Message.SetVersion(solana.MessageVersionV0)
	tx.Message.AddressTableLookups = solana.MessageAddressTableLookupSlice{{
		AccountKey: solana.NewWallet().PublicKey(), WritableIndexes: []uint8{}, ReadonlyIndexes: []uint8{0},
	}}
	encoded, err := tx.ToBase64()
	if err != nil {
		t.Fatal(err)
	}
	withTable := mutateActivation(t, credential, func(p map[string]any) { p["transaction"] = encoded })
	if _, err := srv.VerifyActivation(withTable, s.now); err == nil || !strings.Contains(err.Error(), "address lookup tables") {
		t.Fatalf("lookup-table activation err = %v, want an address lookup table refusal", err)
	}
}

// A program outside the activation allowlist is refused by the scope check.
func TestSubscriptionScopeRefusesAnExtraInstruction(t *testing.T) {
	s := newSubscriptionScenario(t)
	srv := s.server(t, s.config())
	credential := s.activate(t, srv)
	payload, err := intents.DecodeActivatePayload(*credential.Payload)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := solanatx.DecodeTransactionBase64(*payload.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	transfer, _ := solanatx.BuildSOLTransfer(s.subscriber.PublicKey(), solana.NewWallet().PublicKey(), 1)
	scope := []solana.Instruction{transfer}
	if err := srv.validateActivationScope(withInstructions(t, tx, scope), payloadRequest(t, credential), s.subscriber.PublicKey()); err == nil ||
		!strings.Contains(err.Error(), "Unsupported program") {
		t.Fatalf("extra program err = %v", err)
	}
}

// withInstructions appends instructions to a decoded transaction's message.
func withInstructions(t *testing.T, tx *solana.Transaction, extra []solana.Instruction) *solana.Transaction {
	t.Helper()
	keys := tx.Message.AccountKeys
	for _, ix := range extra {
		indexOf := func(key solana.PublicKey) uint16 {
			for i, existing := range keys {
				if existing.Equals(key) {
					return uint16(i)
				}
			}
			keys = append(keys, key)
			return uint16(len(keys) - 1)
		}
		compiled := solana.CompiledInstruction{ProgramIDIndex: indexOf(ix.ProgramID())}
		for _, meta := range ix.Accounts() {
			compiled.Accounts = append(compiled.Accounts, indexOf(meta.PublicKey))
		}
		compiled.Data, _ = ix.Data()
		tx.Message.Instructions = append(tx.Message.Instructions, compiled)
	}
	tx.Message.AccountKeys = keys
	return tx
}

func payloadRequest(t *testing.T, credential wire.PaymentCredential) intents.SubscriptionRequest {
	t.Helper()
	raw, err := wire.Base64URLDecode(credential.Challenge.Request.Raw())
	if err != nil {
		t.Fatal(err)
	}
	request, err := intents.ParseSubscriptionRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// delegationBytes is a v1 SubscriptionDelegation for the scenario.
func (s *subscriptionScenario) delegationBytes(initID int64, pulled uint64, periodStart, expiresAt int64) []byte {
	data := make([]byte, subscriptions.SubscriptionDelegationLen)
	data[0], data[1] = subscriptions.SubscriptionDelegationDiscriminator, subscriptions.SubscriptionDelegationVersion
	subscriber := s.subscriber.PublicKey()
	copy(data[3:35], subscriber[:])
	copy(data[35:67], s.plan[:])
	for offset, value := range map[int]uint64{
		99: uint64(initID), 107: 10_000_000, 115: 720, 131: pulled, 139: uint64(periodStart), 147: uint64(expiresAt),
	} {
		binary.LittleEndian.PutUint64(data[offset:], value)
	}
	return data
}

func TestVerifyActiveSubscription(t *testing.T) {
	s := newSubscriptionScenario(t)
	srv := s.server(t, s.config())
	now := s.now.Unix()
	delegation, _ := subscriptions.FindSubscriptionPDA(s.plan, s.subscriber.PublicKey(), subscriptions.DefaultProgramID())
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"live":                  {s.delegationBytes(scenarioInitID, 10_000_000, now-3600, 0), ""},
		"cancellation ahead":    {s.delegationBytes(scenarioInitID, 10_000_000, now-3600, now+60), ""},
		"cancelled":             {s.delegationBytes(scenarioInitID, 10_000_000, now-3600, now), "cancellation has taken effect"},
		"unpaid period":         {s.delegationBytes(scenarioInitID, 0, now-3600, 0), "not paid"},
		"period ended":          {s.delegationBytes(scenarioInitID, 10_000_000, now-3600-720*3600, 0), "not paid"},
		"authority reinitiated": {s.delegationBytes(scenarioInitID+1, 10_000_000, now-3600, 0), "invalidated"},
	} {
		s.put(delegation, tc.data)
		_, err := srv.VerifyActiveSubscription(context.Background(), s.subscriber.PublicKey(), "10000000", s.now)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	delete(s.rpc.MintOwners, delegation.String())
	if _, err := srv.VerifyActiveSubscription(context.Background(), s.subscriber.PublicKey(), "10000000", s.now); err == nil ||
		!strings.Contains(err.Error(), "SubscriptionDelegation account") {
		t.Fatalf("missing delegation err = %v", err)
	}
}
