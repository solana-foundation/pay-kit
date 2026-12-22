package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/server"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

func subscriptionInstructionData(ix map[string]json.RawMessage) (RunnerResult, error) {
	mint, err := instructionKey(ix, "mint")
	if err != nil {
		return RunnerResult{}, err
	}
	amount, err := instructionUint(ix, "amount", 64)
	if err != nil {
		return RunnerResult{}, fmt.Errorf("invalid amount: %w", err)
	}
	switch kind := instructionString(ix, "kind"); kind {
	case "subscribe":
		data := subscriptions.SubscribeData{ExpectedMint: mint, ExpectedAmount: amount}
		var bump uint64
		for _, field := range []struct {
			key  string
			bits int
			out  *uint64
		}{{"planId", 64, &data.PlanID}, {"planBump", 8, &bump}, {"periodHours", 64, &data.ExpectedPeriodHours}} {
			if *field.out, err = instructionUint(ix, field.key, field.bits); err != nil {
				return RunnerResult{}, fmt.Errorf("invalid %s: %w", field.key, err)
			}
		}
		data.PlanBump = uint8(bump)
		if data.ExpectedCreatedAt, err = instructionInt(ix, "createdAt"); err != nil {
			return RunnerResult{}, fmt.Errorf("invalid createdAt: %w", err)
		}
		if data.ExpectedSubscriptionAuthorityInitID, err = instructionInt(ix, "authorityInitId"); err != nil {
			return RunnerResult{}, fmt.Errorf("invalid authorityInitId: %w", err)
		}
		return exactRaw(data.Bytes()), nil
	case "transfer":
		delegator, err := instructionKey(ix, "delegator")
		if err != nil {
			return RunnerResult{}, err
		}
		return exactRaw(subscriptions.TransferData{Amount: amount, Delegator: delegator, Mint: mint}.Bytes()), nil
	default:
		return RunnerResult{}, fmt.Errorf("unknown subscriptionInstruction kind %q", kind)
	}
}

func subscriptionWireRoundTrip(w *subscriptionWire) (RunnerResult, error) {
	var (
		value any
		code  string
		err   error
	)
	switch w.Shape {
	case "request":
		code = "invalid-challenge"
		var request intents.SubscriptionRequest
		if request, err = intents.ParseSubscriptionRequest(w.Value); err == nil {
			value = request.ToMap()
		}
	case "activation":
		code = "invalid-payload"
		var payload intents.ActivatePayload
		if payload, err = intents.ParseActivatePayload(w.Value); err == nil {
			value = payload.ToMap()
		}
	case "access":
		code = "invalid-payload"
		var payload intents.SubscriptionAccessPayload
		if payload, err = intents.ParseSubscriptionAccessPayload(w.Value); err == nil {
			value = payload.ToMap()
		}
	default:
		return RunnerResult{}, fmt.Errorf("unknown subscriptionWire shape %q", w.Shape)
	}
	if err != nil {
		return RunnerResult{}, reject(code, fmt.Errorf("invalid subscription wire value: %w", err))
	}
	return exactJCS(value)
}

func subscriptionBuild(in VectorInput) (RunnerResult, error) {
	signer, err := newLocalSigner(in.SignerSecretKey)
	if err != nil {
		return RunnerResult{}, err
	}
	c := in.SubscriptionChallenge
	if c == nil {
		return RunnerResult{}, fmt.Errorf("vector is missing input.subscriptionChallenge")
	}
	request, err := wire.NewBase64URLJSONValue(c.Request)
	if err != nil {
		return RunnerResult{}, reject("invalid-challenge", err)
	}
	challenge := wire.PaymentChallenge{
		ID: c.ID, Realm: c.Realm, Method: wire.MethodName(c.Method), Intent: wire.IntentName(c.Intent),
		Request: request, Expires: c.Expires,
	}
	rpcClient, err := sdkRPC(in)
	if err != nil {
		return RunnerResult{}, err
	}
	activation, err := client.BuildSubscriptionActivationCredential(context.Background(), signer, rpcClient, challenge,
		client.BuildSubscriptionActivationOptions{})
	if err != nil {
		// Every refusal of the builder is a refusal of the challenge.
		return RunnerResult{}, reject("invalid-challenge", err)
	}
	payload, err := intents.DecodeActivatePayload(*activation.Credential.Payload)
	if err != nil || payload.Transaction == nil {
		return RunnerResult{}, fmt.Errorf("activation credential carries no transaction")
	}
	return RunnerResult{Outcome: "accept", Transaction: *payload.Transaction}, nil
}

func subscriptionServerOf(in VectorInput) (*server.SubscriptionServer, error) {
	s := in.SubscriptionServer
	if s == nil {
		return nil, fmt.Errorf("vector is missing input.subscriptionServer")
	}
	rpcClient, err := sdkRPC(in)
	if err != nil {
		return nil, err
	}
	unit, err := intents.PeriodUnitFromString(s.PeriodUnit)
	if err != nil {
		return nil, fmt.Errorf("server config: %w", err)
	}
	config := server.SubscriptionConfig{
		PlanAddress: s.PlanAddress, Mint: s.Mint, Decimals: s.Decimals, TokenProgram: s.TokenProgram,
		Puller: s.Puller, Recipient: s.Recipient, AmountBaseUnits: s.Amount, PeriodUnit: unit,
		PeriodCount: s.PeriodCount, Network: s.Network, ChallengeBindingSecret: s.SecretKey, Realm: s.Realm,
		RPC: rpcClient, ProgramID: s.SubscriptionProgram,
	}
	if s.FeePayerKey != nil {
		config.FeePayerKey = *s.FeePayerKey
	}
	if in.SubscriptionServerFeePayerSecretKey != nil {
		if config.FeePayerSigner, err = newLocalSigner(in.SubscriptionServerFeePayerSecretKey); err != nil {
			return nil, err
		}
	}
	return server.NewSubscriptionServer(config)
}

func subscriptionNow(in VectorInput) (time.Time, error) {
	if in.SubscriptionNowSeconds == nil {
		return time.Time{}, fmt.Errorf("vector is missing input.nowSeconds")
	}
	return time.Unix(*in.SubscriptionNowSeconds, 0).UTC(), nil
}

func subscriptionVerifyActivation(in VectorInput) (RunnerResult, error) {
	srv, err := subscriptionServerOf(in)
	if err != nil {
		return RunnerResult{}, err
	}
	now, err := subscriptionNow(in)
	if err != nil {
		return RunnerResult{}, err
	}
	credential, err := wire.ParseAuthorization(*in.SubscriptionAuthorization)
	if err != nil {
		return RunnerResult{}, reject("invalid-payload", err)
	}
	if _, err := srv.VerifyActivation(credential, now); err != nil {
		return RunnerResult{}, reject(classifySubscription(err.Error()), err)
	}
	return RunnerResult{Outcome: "accept"}, nil
}

func subscriptionVerifyActive(in VectorInput) (RunnerResult, error) {
	srv, err := subscriptionServerOf(in)
	if err != nil {
		return RunnerResult{}, err
	}
	now, err := subscriptionNow(in)
	if err != nil {
		return RunnerResult{}, err
	}
	subscriber, err := subscriptions.ParsePubkey(in.SubscriptionActive.Subscriber, "subscriber")
	if err != nil {
		return RunnerResult{}, err
	}
	if _, err := srv.VerifyActiveSubscription(context.Background(), subscriber, in.SubscriptionActive.Amount, now); err != nil {
		code := classifySubscription(err.Error())
		if code == "" {
			code = "subscription-inactive"
		}
		return RunnerResult{}, reject(code, err)
	}
	return RunnerResult{Outcome: "accept"}, nil
}

func subscriptionVerifyProof(p *subscriptionProof) (RunnerResult, error) {
	authentication, err := intents.ParseSubscriptionAuthentication(p.Authentication)
	if err != nil {
		return RunnerResult{}, reject("authentication-invalid", fmt.Errorf("invalid authentication: %w", err))
	}
	valid, err := authentication.Verify(p.SubscriptionDelegation)
	if err != nil {
		return RunnerResult{}, reject("authentication-invalid", err)
	}
	if !valid {
		return RunnerResult{}, reject("authentication-invalid",
			errors.New("the proof signature does not verify over the canonical message"))
	}
	return RunnerResult{Outcome: "accept"}, nil
}

// subscriptionCategories is the Rust testee's classify table
// (rust/crates/kit/examples/vector_runner/subscription.rs), in order.
var subscriptionCategories = []struct {
	code    string
	needles []string
}{
	{"wrong-network", []string{"network does not match", "network mismatch"}},
	{"challenge-mismatch", []string{"hmac mismatch", "did not issue", "was not issued by this server",
		"does not match this server", "is not a subscription", "terms do not match", "does not match this route"}},
	{"challenge-expired", []string{"challenge has expired", "challenge expired"}},
	{"subscription-expired", []string{"subscription has expired", "subscription expired"}},
	{"authentication-invalid", []string{"authentication proof", "proof challengeid does not match",
		"proof payer does not match", "missing authentication", "authentication.type", "authentication is required"}},
	{"recipient-mismatch", []string{"receiver does not match", "transfer_subscription accounts do not match"}},
	{"source-mismatch", nil}, // matched by classifySubscription below
	{"fee-payer-mismatch", []string{"fee payer must be", "fee payer pubkey not present", "fee-payer signer does not match"}},
	{"compute-limit-over-cap", []string{"compute unit limit exceeds"}},
	{"compute-price-over-cap", []string{"compute unit price exceeds"}},
	{"unexpected-instruction", []string{"unsupported program", "multiple subscribe", "multiple transfer_subscription",
		"multiple initialize_subscription_authority", "initialize_subscription_authority is not allowed",
		"idempotent", "ata creation", "unsupported subscriptions instruction", "unsupported compute-budget",
		"multiple memo", "multiple compute-unit"}},
	{"activation-scope", []string{"missing subscribe", "missing transfer_subscription", "subscribe must precede",
		"subscribe accounts do not match", "transfer_subscription data does not match",
		"transfer_subscription amount does not match", "transfer_subscription delegator does not match",
		"transfer_subscription mint does not match", "memo does not match", "missing challenge externalid memo",
		"signers must be exactly"}},
	{"subscription-inactive", []string{"not paid for the current billing period", "cancellation has taken effect",
		"authority has been invalidated", "subscriptionauthority account", "subscriptiondelegation account",
		"does not match the bound plan and payer", "owner mismatch", "subscriptiondelegation discriminator",
		"subscriptiondelegation length"}},
	{"invalid-challenge", []string{"invalid subscription challenge", "requires feepayerkey", "feepayerkey is required",
		"untrusted subscription program", "currency must match", "must match amount", "must match recipient",
		"does not match the challenge", "plan owner does not match", "plan account not found",
		"invalid recentblockhash", "pubkey", "periodcount", "period_hours", "periodunit", "methoddetails",
		"invalid amount"}},
	{"invalid-payload", []string{"push-mode", "unsupported payload type", "payload type", "missing `transaction`",
		"missing transaction", "failed to decode", "tx decode", "invalid transaction", "could not identify subscriber",
		"subscriber cannot", "does not verify", "cannot be used with fee sponsorship", "address lookup tables"}},
}

// classifySubscription maps an SDK subscription error message onto the
// shared reject vocabulary; "" when no category matches.
func classifySubscription(message string) string {
	m := strings.ToLower(message)
	for _, category := range subscriptionCategories {
		if category.code == "source-mismatch" {
			if strings.Contains(m, "source") && (strings.Contains(m, "does not match") || strings.Contains(m, "did:pkh")) {
				return category.code
			}
			continue
		}
		for _, needle := range category.needles {
			if strings.Contains(m, needle) {
				return category.code
			}
		}
	}
	return ""
}
