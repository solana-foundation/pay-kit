package server

// Server-side verification for the Solana subscription intent
// (draft-solana-subscription-00). It issues 402 challenges that pin the
// subscriber to an on-chain Plan and a per-period cadence, verifies
// activation credentials offline (the challenge binding, the route's terms,
// the activation payload and bearer proof, the activation scope and the
// fee-payer co-signature), and checks on-chain that a subscriber holds a
// live, paid subscription. Mirrors rust/crates/kit/src/mpp/server/subscription.rs.
//
// Broadcasting the activation and keeping the bearer-proof binding store
// are the host's job: VerifyActivation returns the co-signed transaction
// ready to broadcast.

import (
	"crypto/subtle"
	"fmt"
	"time"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

// Subscription method and intent names.
const (
	SubscriptionMethodName = "solana"
	SubscriptionIntentName = "subscription"
)

// Activation compute caps: the unit limit, and the unit price when the
// server sponsors fees and when the subscriber pays.
const (
	MaxActivationComputeUnits       uint32 = 400_000
	MaxSponsoredComputeUnitPrice    uint64 = 10_000
	MaxUnsponsoredComputeUnitPrice  uint64 = 5_000_000
	subscriptionChallengeTTLMinutes        = 5
)

func subscriptionMismatch(message string) error {
	return core.NewError(core.ErrCodeChallengeRouteMismatch, message)
}

func subscriptionInvalid(message string) error {
	return core.NewError(core.ErrCodeInvalidPayload, message)
}

func subscriptionFailed(message string) error {
	return core.NewError(core.ErrCodeTransactionFailed, message)
}

// SubscriptionConfig is one subscription route. Every field without a
// "nil means" note is REQUIRED: credentials whose challenged terms differ
// from the route's are refused, so a proof for a cheaper route sharing the
// Plan cannot unlock this one.
type SubscriptionConfig struct {
	// PlanAddress is the base58 Plan PDA.
	PlanAddress     string
	Mint            string
	Decimals        uint8
	TokenProgram    string
	Puller          string
	Recipient       string
	AmountBaseUnits string
	PeriodUnit      intents.SubscriptionPeriodUnit
	PeriodCount     uint64
	Network         string
	// ChallengeBindingSecret keys the challenge-id HMAC.
	ChallengeBindingSecret string
	Realm                  string
	// RPC reads the on-chain delegation and authority.
	RPC solanatx.RPCClient
	// ProgramID is the subscriptions program; "" means the canonical one.
	ProgramID string
	// SubscriptionExpires is the RFC 3339 end of the subscription; nil
	// means none.
	SubscriptionExpires *string
	// FeePayerKey and FeePayerSigner configure fee sponsorship: with either
	// set the server sponsors activation fees as that key, and the signer
	// (when set) co-signs at verify time. Both unset means the subscriber
	// pays.
	FeePayerKey    string
	FeePayerSigner solanatx.Signer
	// Optional server extensions advertised in methodDetails.
	PlanIDNumeric *uint64
	PlanBump      *uint64
	PlanCreatedAt *int64
	Description   *string
}

// subscriptionRoute is the parsed route.
type subscriptionRoute struct {
	program     solana.PublicKey
	plan        solana.PublicKey
	mint        solana.PublicKey
	tokenProg   solana.PublicKey
	puller      solana.PublicKey
	recipient   solana.PublicKey
	periodHours uint64
	// feePayer is the sponsor key, nil when the subscriber pays.
	feePayer *solana.PublicKey
}

// SubscriptionServer handles the subscription intent for one route.
type SubscriptionServer struct {
	config      SubscriptionConfig
	programText string
	route       subscriptionRoute
}

// NewSubscriptionServer validates config into a server.
func NewSubscriptionServer(config SubscriptionConfig) (*SubscriptionServer, error) {
	for name, value := range map[string]string{
		"PlanAddress": config.PlanAddress, "Mint": config.Mint, "TokenProgram": config.TokenProgram,
		"Puller": config.Puller, "Recipient": config.Recipient, "AmountBaseUnits": config.AmountBaseUnits,
		"Network": config.Network, "ChallengeBindingSecret": config.ChallengeBindingSecret, "Realm": config.Realm,
	} {
		if value == "" {
			return nil, fmt.Errorf("subscription config: %s is required", name)
		}
	}
	if config.RPC == nil {
		return nil, fmt.Errorf("subscription config: RPC is required")
	}
	if _, err := intents.ParsePositiveInteger(config.AmountBaseUnits, "AmountBaseUnits"); err != nil {
		return nil, fmt.Errorf("subscription config: %w", err)
	}
	if config.SubscriptionExpires != nil {
		if _, err := time.Parse(time.RFC3339, *config.SubscriptionExpires); err != nil {
			return nil, fmt.Errorf("subscription config: SubscriptionExpires must be RFC 3339: %w", err)
		}
	}
	programText := config.ProgramID
	if programText == "" {
		programText = subscriptions.ProgramID
	}
	route, err := parseSubscriptionRoute(config, programText)
	if err != nil {
		return nil, fmt.Errorf("subscription config: %w", err)
	}
	return &SubscriptionServer{config: config, programText: programText, route: route}, nil
}

func parseSubscriptionRoute(config SubscriptionConfig, programText string) (subscriptionRoute, error) {
	var route subscriptionRoute
	var err error
	for _, field := range []struct {
		name, value string
		out         *solana.PublicKey
	}{
		{"ProgramID", programText, &route.program}, {"PlanAddress", config.PlanAddress, &route.plan},
		{"Mint", config.Mint, &route.mint}, {"TokenProgram", config.TokenProgram, &route.tokenProg},
		{"Puller", config.Puller, &route.puller}, {"Recipient", config.Recipient, &route.recipient},
	} {
		if *field.out, err = subscriptions.ParsePubkey(field.value, field.name); err != nil {
			return subscriptionRoute{}, err
		}
	}
	if route.periodHours, err = intents.PeriodHoursFor(config.PeriodUnit, config.PeriodCount); err != nil {
		return subscriptionRoute{}, err
	}
	route.feePayer, err = sponsorKey(config)
	return route, err
}

// sponsorKey is the configured fee payer: FeePayerKey, else the signer's
// key; a key that disagrees with the signer is a configuration error.
func sponsorKey(config SubscriptionConfig) (*solana.PublicKey, error) {
	if config.FeePayerKey == "" && config.FeePayerSigner == nil {
		return nil, nil
	}
	if config.FeePayerKey == "" {
		key := config.FeePayerSigner.PublicKey()
		return &key, nil
	}
	key, err := subscriptions.ParsePubkey(config.FeePayerKey, "FeePayerKey")
	if err != nil {
		return nil, err
	}
	if config.FeePayerSigner != nil && !config.FeePayerSigner.PublicKey().Equals(key) {
		return nil, fmt.Errorf("feePayerKey %s is not the FeePayerSigner's key %s", key, config.FeePayerSigner.PublicKey())
	}
	return &key, nil
}

// Realm is the route's realm.
func (s *SubscriptionServer) Realm() string { return s.config.Realm }

// ProgramID is the route's subscriptions program.
func (s *SubscriptionServer) ProgramID() string { return s.programText }

// SubscriptionChallenge is a 402 challenge for this route's amount per
// period. recentBlockhash (pre-fetched) lets the client skip its own
// getLatestBlockhash; expires "" defaults to five minutes from now.
func (s *SubscriptionServer) SubscriptionChallenge(amountBaseUnits string, recentBlockhash *string, expires string) (wire.PaymentChallenge, error) {
	if amountBaseUnits != s.config.AmountBaseUnits {
		return wire.PaymentChallenge{}, fmt.Errorf("amount %s does not match the configured amount %s", amountBaseUnits, s.config.AmountBaseUnits)
	}
	config := s.config
	decimals := uint64(config.Decimals)
	periodHours := s.route.periodHours
	details := intents.SubscriptionMethodDetails{
		PlanAddress: config.PlanAddress, Mint: config.Mint, TokenProgram: config.TokenProgram, Puller: config.Puller,
		Decimals: &decimals, Merchant: &config.Puller, Recipient: &config.Recipient, Amount: &amountBaseUnits,
		SubscriptionProgram: &s.programText, Network: &config.Network, RecentBlockhash: recentBlockhash,
		PlanIDNumeric: config.PlanIDNumeric, PlanBump: config.PlanBump, ExpectedPeriodHours: &periodHours,
		ExpectedCreatedAt: config.PlanCreatedAt,
	}
	if s.route.feePayer != nil {
		key := s.route.feePayer.String()
		details.FeePayer, details.FeePayerKey = true, &key
	}
	detailsJSON, err := wire.CanonicalJSON(details.ToMap())
	if err != nil {
		return wire.PaymentChallenge{}, err
	}
	request := intents.SubscriptionRequest{
		Amount: amountBaseUnits, Currency: config.Mint, PeriodUnit: config.PeriodUnit,
		PeriodCount: fmt.Sprint(config.PeriodCount), Recipient: config.Recipient,
		SubscriptionExpires: config.SubscriptionExpires, Description: config.Description, MethodDetails: detailsJSON,
	}
	encoded, err := wire.NewBase64URLJSONValue(request.ToMap())
	if err != nil {
		return wire.PaymentChallenge{}, err
	}
	if expires == "" {
		expires = core.Minutes(subscriptionChallengeTTLMinutes)
	}
	description := ""
	if config.Description != nil {
		description = *config.Description
	}
	return wire.NewChallengeWithSecretFull(config.ChallengeBindingSecret, config.Realm,
		wire.MethodName(SubscriptionMethodName), wire.IntentName(SubscriptionIntentName),
		encoded, expires, "", description, nil), nil
}

// verifyChallengeBinding checks the echoed challenge was issued by this
// server for this method, intent and realm.
func (s *SubscriptionServer) verifyChallengeBinding(challenge wire.ChallengeEcho) error {
	var opaque string
	if challenge.Opaque != nil {
		opaque = challenge.Opaque.Raw()
	}
	expected := wire.ComputeChallengeID(s.config.ChallengeBindingSecret, challenge.Realm, string(challenge.Method),
		string(challenge.Intent), challenge.Request.Raw(), challenge.Expires, challenge.Digest, opaque)
	if subtle.ConstantTimeCompare([]byte(challenge.ID), []byte(expected)) != 1 {
		return core.NewError(core.ErrCodeChallengeMismatch,
			"Challenge HMAC mismatch — this server did not issue the echoed challenge")
	}
	if string(challenge.Method) != SubscriptionMethodName {
		return subscriptionMismatch(fmt.Sprintf(
			"Credential method `%s` does not match this server (expected `%s`)", challenge.Method, SubscriptionMethodName))
	}
	if string(challenge.Intent) != SubscriptionIntentName {
		return subscriptionMismatch(fmt.Sprintf("Credential intent `%s` is not a subscription", challenge.Intent))
	}
	if challenge.Realm != s.config.Realm {
		return subscriptionMismatch(fmt.Sprintf(
			"Credential realm `%s` does not match this server (expected `%s`)", challenge.Realm, s.config.Realm))
	}
	return nil
}

// verifyRouteTerms decodes the echoed request and checks it names this
// route's mint, recipient, program, plan, network, amount and period.
func (s *SubscriptionServer) verifyRouteTerms(challenge wire.ChallengeEcho) (intents.SubscriptionRequest, error) {
	config := s.config
	raw, err := wire.Base64URLDecode(challenge.Request.Raw())
	if err != nil {
		return intents.SubscriptionRequest{}, subscriptionInvalid("Failed to decode request: " + err.Error())
	}
	request, err := intents.ParseSubscriptionRequest(raw)
	if err != nil {
		return intents.SubscriptionRequest{}, subscriptionInvalid("Failed to decode request: " + err.Error())
	}
	if request.Currency != config.Mint {
		return intents.SubscriptionRequest{}, subscriptionMismatch(fmt.Sprintf(
			"Credential mint `%s` does not match this server (expected `%s`)", request.Currency, config.Mint))
	}
	if request.Recipient != config.Recipient {
		return intents.SubscriptionRequest{}, subscriptionMismatch("Credential recipient does not match this server")
	}
	if request.MethodDetails == nil {
		return intents.SubscriptionRequest{}, subscriptionInvalid("Subscription request is missing methodDetails")
	}
	details, err := intents.ParseSubscriptionMethodDetails(request.MethodDetails)
	if err == nil {
		err = details.Validate()
	}
	if err != nil {
		return intents.SubscriptionRequest{}, subscriptionInvalid(err.Error())
	}
	if *details.SubscriptionProgram != s.programText {
		return intents.SubscriptionRequest{}, subscriptionMismatch("methodDetails.subscriptionProgram does not match this server")
	}
	if details.PlanAddress != config.PlanAddress {
		return intents.SubscriptionRequest{}, subscriptionMismatch("methodDetails.planAddress does not match this server")
	}
	if details.Network == nil || *details.Network != config.Network {
		return intents.SubscriptionRequest{}, core.NewError(core.ErrCodeWrongNetwork, fmt.Sprintf(
			"methodDetails.network does not match this server (expected `%s`)", config.Network))
	}
	hours, hoursErr := request.PeriodHours()
	if request.Amount != config.AmountBaseUnits || hoursErr != nil || hours != s.route.periodHours {
		return intents.SubscriptionRequest{}, subscriptionMismatch("Subscription terms do not match this server")
	}
	return request, nil
}
