package main

// subscription vectors. The runner hands each vector's input to the SDK
// unchanged (harness/AGENTS.md "Never put logic in the testee"); it mirrors
// the Rust testee rust/crates/kit/examples/vector_runner/subscription.rs:
//
//   - canonical bytes: the bearer-proof message
//     (SubscriptionAuthentication.MessageBytes), the period mapping, the
//     delegation and authority PDAs, the subscribe and transfer_subscription
//     data encoders, and the wire types re-encoded as JCS;
//   - build: client.BuildSubscriptionActivationCredential against the
//     fixture RPC;
//   - verify: the route's SubscriptionServer at the pinned clock (the
//     offline activation verification, or the on-chain active-subscription
//     check), or SubscriptionAuthentication.Verify.
//
// Reject categories: the client refusing a challenge is invalid-challenge;
// otherwise the SDK's message is classified with the Rust testee's table.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

// subscriptionInput carries the subscription vector inputs; it is embedded
// in VectorInput so its keys decode from the same input object.
type subscriptionInput struct {
	SubscriptionAuthenticationMessage   *subscriptionAuthMessage   `json:"subscriptionAuthenticationMessage"`
	SubscriptionPeriod                  *subscriptionPeriod        `json:"subscriptionPeriod"`
	SubscriptionPda                     *subscriptionPDA           `json:"subscriptionPda"`
	SubscriptionInstruction             map[string]json.RawMessage `json:"subscriptionInstruction"`
	SubscriptionWire                    *subscriptionWire          `json:"subscriptionWire"`
	SubscriptionChallenge               *subscriptionChallenge     `json:"subscriptionChallenge"`
	SubscriptionServer                  *subscriptionServer        `json:"subscriptionServer"`
	SubscriptionServerFeePayerSecretKey []byte                     `json:"subscriptionServerFeePayerSecretKey"`
	SubscriptionAuthorization           *string                    `json:"subscriptionAuthorization"`
	SubscriptionActive                  *subscriptionActive        `json:"subscriptionActive"`
	SubscriptionProof                   *subscriptionProof         `json:"subscriptionProof"`
	// SubscriptionNowSeconds is input.nowSeconds, the clock verify runs at.
	SubscriptionNowSeconds *int64 `json:"nowSeconds"`
}

type subscriptionAuthMessage struct {
	ChallengeID            string `json:"challengeId"`
	Payer                  string `json:"payer"`
	SubscriptionDelegation string `json:"subscriptionDelegation"`
}

type subscriptionPeriod struct {
	PeriodUnit  json.RawMessage `json:"periodUnit"`
	PeriodCount string          `json:"periodCount"`
}

type subscriptionPDA struct {
	Kind                string `json:"kind"`
	SubscriptionProgram string `json:"subscriptionProgram"`
	PlanAddress         string `json:"planAddress"`
	Subscriber          string `json:"subscriber"`
	Mint                string `json:"mint"`
}

type subscriptionWire struct {
	Shape string          `json:"shape"`
	Value json.RawMessage `json:"value"`
}

type subscriptionChallenge struct {
	ID      string          `json:"id"`
	Realm   string          `json:"realm"`
	Method  string          `json:"method"`
	Intent  string          `json:"intent"`
	Request json.RawMessage `json:"request"`
	Expires string          `json:"expires"`
}

type subscriptionServer struct {
	Amount              string  `json:"amount"`
	Decimals            uint8   `json:"decimals"`
	Mint                string  `json:"mint"`
	Network             string  `json:"network"`
	PeriodCount         uint64  `json:"periodCount"`
	PeriodUnit          string  `json:"periodUnit"`
	PlanAddress         string  `json:"planAddress"`
	Puller              string  `json:"puller"`
	Realm               string  `json:"realm"`
	Recipient           string  `json:"recipient"`
	SecretKey           string  `json:"secretKey"`
	SubscriptionProgram string  `json:"subscriptionProgram"`
	TokenProgram        string  `json:"tokenProgram"`
	FeePayerKey         *string `json:"feePayerKey"`
}

type subscriptionActive struct {
	Amount     string `json:"amount"`
	Subscriber string `json:"subscriber"`
}

type subscriptionProof struct {
	Authentication         json.RawMessage `json:"authentication"`
	SubscriptionDelegation string          `json:"subscriptionDelegation"`
}

// subscriptionRejection is a refusal with an optional shared reject code.
type subscriptionRejection struct {
	message string
	code    string
}

func (r *subscriptionRejection) Error() string { return r.message }

func reject(code string, err error) error {
	return &subscriptionRejection{message: err.Error(), code: code}
}

func runSubscription(vector Vector) RunnerResult {
	result, err := dispatchSubscription(vector)
	if err == nil {
		result.ID = vector.ID
		return result
	}
	out := RunnerResult{ID: vector.ID, Outcome: "reject", Error: err.Error()}
	var rejection *subscriptionRejection
	if errors.As(err, &rejection) {
		out.RejectCode = rejection.code
	}
	return out
}

func unsupportedSubscription(reason string) RunnerResult {
	return RunnerResult{Outcome: "unsupported-mode", Error: "unsupported-mode: " + reason}
}

func dispatchSubscription(vector Vector) (RunnerResult, error) {
	in := vector.Input
	switch vector.Mode {
	case "canonical-bytes":
		return subscriptionCanonical(in.subscriptionInput)
	case "build-transaction":
		return subscriptionBuild(in)
	case "verify-transaction":
		switch {
		case in.SubscriptionAuthorization != nil:
			return subscriptionVerifyActivation(in)
		case in.SubscriptionActive != nil:
			return subscriptionVerifyActive(in)
		case in.SubscriptionProof != nil:
			return subscriptionVerifyProof(in.SubscriptionProof)
		}
		return unsupportedSubscription("subscription verify input carries no credential"), nil
	}
	return unsupportedSubscription(fmt.Sprintf("no Go runner path for intent \"subscription\" mode %q", vector.Mode)), nil
}

func exactJCS(value any) (RunnerResult, error) {
	raw, err := wire.CanonicalJSON(value)
	if err != nil {
		return RunnerResult{}, err
	}
	return RunnerResult{Outcome: "accept", ExactBytes: &ExactBytes{
		CanonicalJSON: string(raw), Base64URL: wire.Base64URLEncode(raw),
	}}, nil
}

func exactRaw(data []byte) RunnerResult {
	ints := make([]int, len(data))
	for i, b := range data {
		ints[i] = int(b)
	}
	return RunnerResult{Outcome: "accept", ExactBytes: &ExactBytes{Bytes: ints, Base64URL: wire.Base64URLEncode(data)}}
}

func subscriptionCanonical(in subscriptionInput) (RunnerResult, error) {
	switch {
	case in.SubscriptionAuthenticationMessage != nil:
		m := in.SubscriptionAuthenticationMessage
		raw := intents.SubscriptionAuthentication{ChallengeID: m.ChallengeID, Payer: m.Payer}.MessageBytes(m.SubscriptionDelegation)
		return RunnerResult{Outcome: "accept", ExactBytes: &ExactBytes{
			CanonicalJSON: string(raw), Base64URL: wire.Base64URLEncode(raw),
		}}, nil
	case in.SubscriptionPeriod != nil:
		unit, err := intents.ParsePeriodUnit(in.SubscriptionPeriod.PeriodUnit)
		if err != nil {
			return RunnerResult{}, reject("invalid-challenge", fmt.Errorf("invalid periodUnit: %w", err))
		}
		hours, err := intents.BillingPeriodHours(unit, in.SubscriptionPeriod.PeriodCount)
		if err != nil {
			return RunnerResult{}, reject("invalid-challenge", err)
		}
		return exactJCS(map[string]any{"periodHours": hours})
	case in.SubscriptionPda != nil:
		return subscriptionPDAAddress(in.SubscriptionPda)
	case in.SubscriptionInstruction != nil:
		return subscriptionInstructionData(in.SubscriptionInstruction)
	case in.SubscriptionWire != nil:
		return subscriptionWireRoundTrip(in.SubscriptionWire)
	}
	return unsupportedSubscription("no subscription canonical-bytes input"), nil
}

func subscriptionPDAAddress(p *subscriptionPDA) (RunnerResult, error) {
	program, err := subscriptions.ParsePubkey(p.SubscriptionProgram, "subscriptionProgram")
	if err != nil {
		return RunnerResult{}, err
	}
	subscriber, err := subscriptions.ParsePubkey(p.Subscriber, "subscriber")
	if err != nil {
		return RunnerResult{}, err
	}
	var address solana.PublicKey
	switch p.Kind {
	case "delegation":
		plan, err := subscriptions.ParsePubkey(p.PlanAddress, "planAddress")
		if err != nil {
			return RunnerResult{}, err
		}
		address, _ = subscriptions.FindSubscriptionPDA(plan, subscriber, program)
	case "authority":
		mint, err := subscriptions.ParsePubkey(p.Mint, "mint")
		if err != nil {
			return RunnerResult{}, err
		}
		address, _ = subscriptions.FindSubscriptionAuthorityPDA(subscriber, mint, program)
	default:
		return RunnerResult{}, fmt.Errorf("unknown subscriptionPda kind %q", p.Kind)
	}
	return exactJCS(map[string]any{"address": address.String()})
}

// instructionNumber reads an integer field carried as a JSON number or a
// decimal string, keeping its exact text.
func instructionNumber(ix map[string]json.RawMessage, key string) (string, error) {
	raw, ok := ix[key]
	if !ok {
		return "", fmt.Errorf("missing %s", key)
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text, nil
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err != nil {
		return "", fmt.Errorf("invalid %s", key)
	}
	return number.String(), nil
}

func instructionUint(ix map[string]json.RawMessage, key string, bits int) (uint64, error) {
	text, err := instructionNumber(ix, key)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(text, 10, bits)
}

func instructionInt(ix map[string]json.RawMessage, key string) (int64, error) {
	text, err := instructionNumber(ix, key)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(text, 10, 64)
}

func instructionString(ix map[string]json.RawMessage, key string) string {
	var text string
	_ = json.Unmarshal(ix[key], &text)
	return text
}

func instructionKey(ix map[string]json.RawMessage, key string) (solana.PublicKey, error) {
	return subscriptions.ParsePubkey(instructionString(ix, key), key)
}
