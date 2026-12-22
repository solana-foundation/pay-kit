package client

// Client-side activation builder for the Solana subscription intent
// (draft-solana-subscription-00). The activation transaction is
//
//	[compute_unit_limit, compute_unit_price, create_ata_idempotent,
//	 subscribe, transfer_subscription, memo(externalId)?]
//
// built from the spec's request fields and the on-chain Plan only. The
// challenge is parsed into SubscriptionTerms, the Plan at
// methodDetails.planAddress is read and checked against them
// (FetchVerifiedPlan), and the builder takes only that VerifiedPlan:
// "Clients MUST NOT sign an activation transaction whose on-chain Plan does
// not match the challenge." A missing SubscriptionAuthority is initialized
// in its own transaction first. Mirrors
// rust/crates/kit/src/mpp/client/subscription.rs.

import (
	"context"
	"errors"
	"fmt"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

// Default activation compute budget: up to three subscriptions-program
// instructions plus token transfers, at one micro-lamport per unit.
const (
	DefaultSubscriptionComputeUnitLimit uint32 = 400_000
	DefaultSubscriptionComputeUnitPrice uint64 = 1
)

// BuildSubscriptionActivationOptions customize the activation build. Nil
// fields take the defaults.
type BuildSubscriptionActivationOptions struct {
	// TrustedProgram is the only subscriptions program the client signs
	// for; nil trusts the canonical deployment only.
	TrustedProgram   *solana.PublicKey
	ComputeUnitLimit *uint32
	ComputeUnitPrice *uint64
	// SubscriptionAuthorityInitID skips the on-chain SubscriptionAuthority
	// lookup (and its init broadcast).
	SubscriptionAuthorityInitID *int64
}

func invalidSubscriptionChallenge(message string) error {
	return core.NewError(core.ErrCodeInvalidChallenge, message)
}

func checkTrustedProgram(terms intents.SubscriptionTerms, trusted *solana.PublicKey) error {
	expected := subscriptions.DefaultProgramID()
	if trusted != nil {
		expected = *trusted
	}
	if !terms.SubscriptionProgram.Equals(expected) {
		return invalidSubscriptionChallenge(fmt.Sprintf(
			"Untrusted subscription program %s (expected %s)", terms.SubscriptionProgram, expected))
	}
	return nil
}

// VerifiedPlan is the on-chain Plan a challenge names, checked against its
// terms. Only FetchVerifiedPlan and VerifyPlan produce one, and the
// activation builder takes nothing else.
type VerifiedPlan struct {
	terms     intents.SubscriptionTerms
	owner     solana.PublicKey
	planID    uint64
	bump      uint8
	createdAt int64
}

// Terms are the challenge terms the plan was checked against.
func (p VerifiedPlan) Terms() intents.SubscriptionTerms { return p.terms }

// Owner is the plan owner (the merchant).
func (p VerifiedPlan) Owner() solana.PublicKey { return p.owner }

// FetchVerifiedPlan reads the Plan at terms.PlanAddress and verifies it.
// A challenge naming an untrusted program is refused before the RPC is
// asked anything.
func FetchVerifiedPlan(ctx context.Context, rpcClient solanatx.RPCClient, terms intents.SubscriptionTerms, trusted *solana.PublicKey) (VerifiedPlan, error) {
	if err := checkTrustedProgram(terms, trusted); err != nil {
		return VerifiedPlan{}, err
	}
	data, owner, found, err := getAccount(ctx, rpcClient, terms.PlanAddress)
	if err != nil {
		return VerifiedPlan{}, fmt.Errorf("failed to fetch the Plan account: %w", err)
	}
	if !found {
		return VerifiedPlan{}, invalidSubscriptionChallenge(fmt.Sprintf(
			"Plan account not found at methodDetails.planAddress %s: AccountNotFound", terms.PlanAddress))
	}
	return VerifyPlan(terms, trusted, owner, data)
}

// VerifyPlan checks a Plan account against terms (§Amount and Period
// Verification): owned by the pinned program, active, at the PDA its owner
// and id derive, with the challenge's mint, amount and period, the puller
// as owner or listed puller, and exactly one destination equal to the
// recipient.
func VerifyPlan(terms intents.SubscriptionTerms, trusted *solana.PublicKey, ownerProgram solana.PublicKey, data []byte) (VerifiedPlan, error) {
	if err := checkTrustedProgram(terms, trusted); err != nil {
		return VerifiedPlan{}, err
	}
	mismatch := func(what string) error {
		return invalidSubscriptionChallenge("The on-chain Plan does not match the challenge: " + what)
	}
	program := terms.SubscriptionProgram
	if !ownerProgram.Equals(program) {
		return VerifiedPlan{}, mismatch("plan is not owned by methodDetails.subscriptionProgram")
	}
	plan, err := subscriptions.DecodePlan(data)
	if err != nil {
		return VerifiedPlan{}, invalidSubscriptionChallenge("Invalid Plan account: " + err.Error())
	}
	if plan.Discriminator != subscriptions.PlanDiscriminator {
		return VerifiedPlan{}, mismatch("account is not a Plan")
	}
	if plan.Status != subscriptions.PlanStatusActive {
		return VerifiedPlan{}, mismatch("plan is not active")
	}
	address, bump := subscriptions.FindPlanPDA(plan.Owner, plan.PlanID, program)
	if !address.Equals(terms.PlanAddress) || bump != plan.Bump {
		return VerifiedPlan{}, mismatch("planAddress is not the plan's PDA")
	}
	if !plan.Mint.Equals(terms.Mint) {
		return VerifiedPlan{}, mismatch("plan.mint differs from methodDetails.mint")
	}
	if plan.Amount != terms.Amount {
		return VerifiedPlan{}, mismatch("plan amount differs from amount")
	}
	if plan.PeriodHours != terms.PeriodHours {
		return VerifiedPlan{}, mismatch("plan period differs from the billing period")
	}
	if !terms.Puller.Equals(plan.Owner) && !containsKey(subscriptions.NonZero(plan.Pullers[:]), terms.Puller) {
		return VerifiedPlan{}, mismatch("methodDetails.puller is neither plan.owner nor in plan.pullers")
	}
	destinations := subscriptions.NonZero(plan.Destinations[:])
	if len(destinations) != 1 || !destinations[0].Equals(terms.Recipient) {
		return VerifiedPlan{}, mismatch("plan.destinations must be exactly one address equal to recipient")
	}
	return VerifiedPlan{terms: terms, owner: plan.Owner, planID: plan.PlanID, bump: plan.Bump, createdAt: plan.CreatedAt}, nil
}

func containsKey(keys []solana.PublicKey, key solana.PublicKey) bool {
	for _, candidate := range keys {
		if candidate.Equals(key) {
			return true
		}
	}
	return false
}

// getAccount reads an account; found is false when it does not exist.
func getAccount(ctx context.Context, rpcClient solanatx.RPCClient, address solana.PublicKey) (data []byte, owner solana.PublicKey, found bool, err error) {
	result, err := rpcClient.GetAccountInfoWithOpts(ctx, address, &rpc.GetAccountInfoOpts{
		Commitment: rpc.CommitmentConfirmed,
		Encoding:   solana.EncodingBase64,
	})
	if errors.Is(err, rpc.ErrNotFound) {
		return nil, solana.PublicKey{}, false, nil
	}
	if err != nil {
		return nil, solana.PublicKey{}, false, err
	}
	if result == nil || result.Value == nil {
		return nil, solana.PublicKey{}, false, nil
	}
	if result.Value.Data != nil {
		data = result.Value.Data.GetBinary()
	}
	return data, result.Value.Owner, true, nil
}

// SubscriptionActivation is the activation credential plus the proof to
// retain for later access.
type SubscriptionActivation struct {
	Credential             wire.PaymentCredential
	Authentication         intents.SubscriptionAuthentication
	SubscriptionDelegation string
}

// SolanaDID is did:pkh:solana:<network>:<address>.
func SolanaDID(network, address string) string {
	return "did:pkh:solana:" + network + ":" + address
}

// SignSubscriptionAuthentication signs the canonical reusable subscription
// authentication message.
func SignSubscriptionAuthentication(signer solanatx.Signer, challengeID, subscriptionDelegation string) (intents.SubscriptionAuthentication, error) {
	auth := intents.SubscriptionAuthentication{ChallengeID: challengeID, Payer: signer.PublicKey().String()}
	signature, err := signer.Sign(auth.MessageBytes(subscriptionDelegation))
	if err != nil {
		return intents.SubscriptionAuthentication{}, fmt.Errorf("subscription proof signature failed: %w", err)
	}
	auth.Signature = signature.String()
	return auth, nil
}

// BuildSubscriptionAccessCredential is a later-access credential from the
// proof retained at activation.
func BuildSubscriptionAccessCredential(challenge wire.PaymentChallenge, subscriptionDelegation string, authentication intents.SubscriptionAuthentication) (wire.PaymentCredential, error) {
	payload := intents.SubscriptionAccessPayload{SubscriptionDelegation: subscriptionDelegation, Authentication: authentication}
	return wire.NewPaymentCredential(challenge.ToEcho(), payload)
}

// ParseSubscriptionChallenge parses the challenge request into terms; any
// refusal is an invalid challenge.
func ParseSubscriptionChallenge(challenge wire.PaymentChallenge) (intents.SubscriptionTerms, error) {
	raw, err := wire.Base64URLDecode(challenge.Request.Raw())
	if err != nil {
		return intents.SubscriptionTerms{}, invalidSubscriptionChallenge("invalid subscription challenge request encoding: " + err.Error())
	}
	request, err := intents.ParseSubscriptionRequest(raw)
	if err != nil {
		return intents.SubscriptionTerms{}, invalidSubscriptionChallenge(err.Error())
	}
	terms, err := intents.ParseSubscriptionTerms(request)
	if err != nil {
		return intents.SubscriptionTerms{}, invalidSubscriptionChallenge(err.Error())
	}
	return terms, nil
}

// BuildSubscriptionActivationCredential builds and signs the activation for
// challenge and binds a reusable proof. It parses the request, reads and
// verifies the on-chain Plan, then builds and signs. A challenge the client
// must refuse to sign fails with code invalid-challenge.
func BuildSubscriptionActivationCredential(ctx context.Context, signer solanatx.Signer, rpcClient solanatx.RPCClient, challenge wire.PaymentChallenge, options BuildSubscriptionActivationOptions) (SubscriptionActivation, error) {
	terms, err := ParseSubscriptionChallenge(challenge)
	if err != nil {
		return SubscriptionActivation{}, err
	}
	plan, err := FetchVerifiedPlan(ctx, rpcClient, terms, options.TrustedProgram)
	if err != nil {
		return SubscriptionActivation{}, err
	}
	delegation, _ := subscriptions.FindSubscriptionPDA(terms.PlanAddress, signer.PublicKey(), terms.SubscriptionProgram)
	transaction, err := BuildSubscriptionActivationTransaction(ctx, signer, rpcClient, plan, options)
	if err != nil {
		return SubscriptionActivation{}, err
	}
	authentication, err := SignSubscriptionAuthentication(signer, challenge.ID, delegation.String())
	if err != nil {
		return SubscriptionActivation{}, err
	}
	payload := intents.ActivatePayload{
		Type: intents.ActivationTransaction, Transaction: &transaction, Authentication: authentication,
	}
	credential, err := wire.NewPaymentCredential(challenge.ToEcho(), payload)
	if err != nil {
		return SubscriptionActivation{}, err
	}
	credential.Source = SolanaDID(terms.Network, signer.PublicKey().String())
	return SubscriptionActivation{
		Credential: credential, Authentication: authentication, SubscriptionDelegation: delegation.String(),
	}, nil
}
