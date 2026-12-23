package intents

import (
	"encoding/json"
	"fmt"
	"math"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
)

// SubscriptionMethodDetails is the typed methodDetails of the Solana
// subscription intent. PlanAddress, Mint, TokenProgram and Puller must be
// present to parse; Validate then requires the spec's REQUIRED fields to be
// non-empty. Merchant through ExpectedCreatedAt are server extensions:
// clients read the plan from the chain instead.
type SubscriptionMethodDetails struct {
	PlanAddress         string
	Mint                string
	TokenProgram        string
	Puller              string
	Decimals            *uint64
	Merchant            *string
	Recipient           *string
	Amount              *string
	SubscriptionProgram *string
	Network             *string
	FeePayer            bool
	FeePayerKey         *string
	TransactionVersions []uint8
	RecentBlockhash     *string
	PlanIDNumeric       *uint64
	PlanBump            *uint64
	ExpectedPeriodHours *uint64
	ExpectedCreatedAt   *int64
}

// ParseSubscriptionMethodDetails parses a methodDetails JSON object.
func ParseSubscriptionMethodDetails(raw []byte) (SubscriptionMethodDetails, error) {
	details, err := parseMethodDetails(raw)
	if err != nil {
		return SubscriptionMethodDetails{}, fmt.Errorf("invalid methodDetails: %w", err)
	}
	return details, nil
}

func parseMethodDetails(raw []byte) (SubscriptionMethodDetails, error) {
	object, err := parseObject(raw, "methodDetails")
	if err != nil {
		return SubscriptionMethodDetails{}, err
	}
	var d SubscriptionMethodDetails
	for _, field := range []struct {
		key string
		out *string
	}{{"planAddress", &d.PlanAddress}, {"mint", &d.Mint}, {"tokenProgram", &d.TokenProgram}, {"puller", &d.Puller}} {
		if *field.out, err = object.requiredString(field.key); err != nil {
			return SubscriptionMethodDetails{}, err
		}
	}
	for _, field := range []struct {
		key string
		out **string
	}{
		{"merchant", &d.Merchant}, {"recipient", &d.Recipient}, {"amount", &d.Amount},
		{"subscriptionProgram", &d.SubscriptionProgram}, {"network", &d.Network},
		{"feePayerKey", &d.FeePayerKey}, {"recentBlockhash", &d.RecentBlockhash},
	} {
		if *field.out, err = object.optionalString(field.key); err != nil {
			return SubscriptionMethodDetails{}, err
		}
	}
	for _, field := range []struct {
		key  string
		high uint64
		out  **uint64
	}{
		{"decimals", math.MaxUint8, &d.Decimals}, {"planIdNumeric", math.MaxUint64, &d.PlanIDNumeric},
		{"planBump", math.MaxUint8, &d.PlanBump}, {"expectedPeriodHours", math.MaxUint64, &d.ExpectedPeriodHours},
	} {
		if *field.out, err = object.optionalUint(field.key, field.high); err != nil {
			return SubscriptionMethodDetails{}, err
		}
	}
	if d.ExpectedCreatedAt, err = object.optionalInt("expectedCreatedAt"); err != nil {
		return SubscriptionMethodDetails{}, err
	}
	if d.FeePayer, err = object.optionalBool("feePayer"); err != nil {
		return SubscriptionMethodDetails{}, err
	}
	if d.TransactionVersions, err = parseTransactionVersions(object); err != nil {
		return SubscriptionMethodDetails{}, err
	}
	return d, nil
}

// Validate requires the spec's REQUIRED fields to be non-empty.
func (d SubscriptionMethodDetails) Validate() error {
	switch {
	case d.PlanAddress == "":
		return fmt.Errorf("methodDetails.planAddress is required")
	case d.Mint == "":
		return fmt.Errorf("methodDetails.mint is required")
	case d.TokenProgram == "":
		return fmt.Errorf("methodDetails.tokenProgram is required")
	case d.Puller == "":
		return fmt.Errorf("methodDetails.puller is required")
	case d.Decimals == nil:
		return fmt.Errorf("methodDetails.decimals is required")
	case d.SubscriptionProgram == nil || *d.SubscriptionProgram == "":
		return fmt.Errorf("methodDetails.subscriptionProgram is required")
	case d.FeePayer && d.FeePayerKey == nil:
		return fmt.Errorf("methodDetails.feePayerKey is required when feePayer is true")
	}
	return nil
}

// ToMap is the wire object; absent optionals are omitted and feePayer is
// written only when true.
func (d SubscriptionMethodDetails) ToMap() map[string]any {
	out := map[string]any{
		"planAddress": d.PlanAddress, "mint": d.Mint, "tokenProgram": d.TokenProgram, "puller": d.Puller,
	}
	putOptional(out, "decimals", d.Decimals)
	putOptional(out, "merchant", d.Merchant)
	putOptional(out, "recipient", d.Recipient)
	putOptional(out, "amount", d.Amount)
	putOptional(out, "subscriptionProgram", d.SubscriptionProgram)
	putOptional(out, "network", d.Network)
	putOptional(out, "feePayerKey", d.FeePayerKey)
	putOptional(out, "recentBlockhash", d.RecentBlockhash)
	putOptional(out, "planIdNumeric", d.PlanIDNumeric)
	putOptional(out, "planBump", d.PlanBump)
	putOptional(out, "expectedPeriodHours", d.ExpectedPeriodHours)
	putOptional(out, "expectedCreatedAt", d.ExpectedCreatedAt)
	if d.TransactionVersions != nil {
		out["transactionVersions"] = d.TransactionVersions
	}
	if d.FeePayer {
		out["feePayer"] = true
	}
	return out
}

// SubscriptionRequest is the subscription intent request body.
// MethodDetails is kept raw (nil when absent) and parsed by
// ParseSubscriptionTerms.
type SubscriptionRequest struct {
	Amount              string
	Currency            string
	PeriodUnit          SubscriptionPeriodUnit
	PeriodCount         string
	Recipient           string
	SubscriptionExpires *string
	Description         *string
	ExternalID          *string
	MethodDetails       json.RawMessage
}

// ParseSubscriptionRequest parses a request JSON object.
func ParseSubscriptionRequest(raw []byte) (SubscriptionRequest, error) {
	object, err := parseObject(raw, "the subscription request")
	if err != nil {
		return SubscriptionRequest{}, err
	}
	var r SubscriptionRequest
	if r.Amount, err = object.requiredString("amount"); err != nil {
		return SubscriptionRequest{}, err
	}
	if r.Currency, err = object.requiredString("currency"); err != nil {
		return SubscriptionRequest{}, err
	}
	unit, ok := object["periodUnit"]
	if !ok {
		return SubscriptionRequest{}, fmt.Errorf("missing field `periodUnit`")
	}
	if r.PeriodUnit, err = ParsePeriodUnit(unit); err != nil {
		return SubscriptionRequest{}, err
	}
	if r.PeriodCount, err = object.requiredString("periodCount"); err != nil {
		return SubscriptionRequest{}, err
	}
	if r.Recipient, err = object.requiredString("recipient"); err != nil {
		return SubscriptionRequest{}, err
	}
	if r.SubscriptionExpires, err = object.optionalString("subscriptionExpires"); err != nil {
		return SubscriptionRequest{}, err
	}
	if r.Description, err = object.optionalString("description"); err != nil {
		return SubscriptionRequest{}, err
	}
	if r.ExternalID, err = object.optionalString("externalId"); err != nil {
		return SubscriptionRequest{}, err
	}
	if object.present("methodDetails") {
		r.MethodDetails = object["methodDetails"]
	}
	return r, nil
}

// ToMap is the wire object; absent optionals are omitted and
// methodDetails is carried as parsed JSON.
func (r SubscriptionRequest) ToMap() map[string]any {
	out := map[string]any{
		"amount": r.Amount, "currency": r.Currency, "periodUnit": string(r.PeriodUnit),
		"periodCount": r.PeriodCount, "recipient": r.Recipient,
	}
	putOptional(out, "subscriptionExpires", r.SubscriptionExpires)
	putOptional(out, "description", r.Description)
	putOptional(out, "externalId", r.ExternalID)
	if r.MethodDetails != nil {
		out["methodDetails"] = r.MethodDetails
	}
	return out
}

// PeriodHours is the on-chain period_hours of the request.
func (r SubscriptionRequest) PeriodHours() (uint64, error) {
	return BillingPeriodHours(r.PeriodUnit, r.PeriodCount)
}

// SubscriptionTerms is a request that passed every format and consistency
// check of the profile. Only ParseSubscriptionTerms builds one.
type SubscriptionTerms struct {
	Amount              uint64
	Mint                solana.PublicKey
	PeriodUnit          SubscriptionPeriodUnit
	PeriodCount         uint64
	PeriodHours         uint64
	Recipient           solana.PublicKey
	SubscriptionExpires *string
	ExternalID          *string
	PlanAddress         solana.PublicKey
	TokenProgram        solana.PublicKey
	Decimals            uint8
	Puller              solana.PublicKey
	SubscriptionProgram solana.PublicKey
	Network             string
	// FeePayer is the server's feePayerKey when it sponsors fees, else nil.
	FeePayer            *solana.PublicKey
	RecentBlockhash     *solana.Hash
	TransactionVersions []uint8
}

// ParseTokenProgram accepts SPL Token or Token-2022 and refuses any other
// program.
func ParseTokenProgram(value string) (solana.PublicKey, error) {
	program, err := subscriptions.ParsePubkey(value, "tokenProgram")
	if err != nil {
		return solana.PublicKey{}, err
	}
	if program.String() != paycore.TokenProgram && program.String() != paycore.Token2022Program {
		return solana.PublicKey{}, fmt.Errorf("methodDetails.tokenProgram %s is neither SPL Token nor Token-2022", value)
	}
	return program, nil
}

// ParseSubscriptionTerms parses a request into SubscriptionTerms.
func ParseSubscriptionTerms(r SubscriptionRequest) (SubscriptionTerms, error) {
	var t SubscriptionTerms
	var err error
	if t.Amount, err = ParsePositiveInteger(r.Amount, "amount"); err != nil {
		return SubscriptionTerms{}, err
	}
	if t.PeriodCount, err = ParsePositiveInteger(r.PeriodCount, "periodCount"); err != nil {
		return SubscriptionTerms{}, err
	}
	if t.PeriodHours, err = PeriodHoursFor(r.PeriodUnit, t.PeriodCount); err != nil {
		return SubscriptionTerms{}, err
	}
	t.PeriodUnit = r.PeriodUnit
	if t.Recipient, err = subscriptions.ParsePubkey(r.Recipient, "recipient"); err != nil {
		return SubscriptionTerms{}, err
	}
	if r.MethodDetails == nil {
		return SubscriptionTerms{}, fmt.Errorf("subscription request is missing methodDetails")
	}
	details, err := ParseSubscriptionMethodDetails(r.MethodDetails)
	if err != nil {
		return SubscriptionTerms{}, err
	}
	if err := details.Validate(); err != nil {
		return SubscriptionTerms{}, err
	}
	if err := t.parseDetails(r, details); err != nil {
		return SubscriptionTerms{}, err
	}
	t.SubscriptionExpires = r.SubscriptionExpires
	t.ExternalID = r.ExternalID
	return t, nil
}

func (t *SubscriptionTerms) parseDetails(r SubscriptionRequest, details SubscriptionMethodDetails) error {
	var err error
	if t.Mint, err = subscriptions.ParsePubkey(details.Mint, "methodDetails.mint"); err != nil {
		return err
	}
	currency, err := subscriptions.ParsePubkey(r.Currency, "currency")
	if err != nil {
		return err
	}
	if !currency.Equals(t.Mint) {
		return fmt.Errorf("subscription currency must match methodDetails.mint")
	}
	t.Decimals = uint8(*details.Decimals) // Validate requires it; the parser bounds it to u8.
	if details.FeePayer {
		key, err := subscriptions.ParsePubkey(*details.FeePayerKey, "feePayerKey")
		if err != nil {
			return err
		}
		t.FeePayer = &key
	}
	if details.RecentBlockhash != nil {
		hash, err := solana.HashFromBase58(*details.RecentBlockhash)
		if err != nil {
			return fmt.Errorf("invalid recentBlockhash: %w", err)
		}
		t.RecentBlockhash = &hash
	}
	if t.PlanAddress, err = subscriptions.ParsePubkey(details.PlanAddress, "planAddress"); err != nil {
		return err
	}
	if t.TokenProgram, err = ParseTokenProgram(details.TokenProgram); err != nil {
		return err
	}
	if t.Puller, err = subscriptions.ParsePubkey(details.Puller, "puller"); err != nil {
		return err
	}
	if t.SubscriptionProgram, err = subscriptions.ParsePubkey(*details.SubscriptionProgram, "subscriptionProgram"); err != nil {
		return err
	}
	t.Network = "mainnet"
	if details.Network != nil {
		t.Network = *details.Network
	}
	if err := ensureVersionZeroAccepted(details.TransactionVersions); err != nil {
		return err
	}
	t.TransactionVersions = details.TransactionVersions
	return nil
}

// ── Credential payloads ───────────────────────────────────────────────────

// ActivationPayloadType is the activation payload's type: the server
// broadcasts a signed transaction, or the client broadcast it already.
type ActivationPayloadType string

const (
	ActivationTransaction ActivationPayloadType = "transaction"
	ActivationSignature   ActivationPayloadType = "signature"
)

// ActivatePayload is the activation credential payload with its REQUIRED
// bearer proof. Type is kept as received so a server can name an unknown
// one in its refusal.
type ActivatePayload struct {
	Type           ActivationPayloadType
	Transaction    *string
	Signature      *string
	Authentication SubscriptionAuthentication
}

// ToMap is the wire object.
func (p ActivatePayload) ToMap() map[string]any {
	out := map[string]any{"type": string(p.Type), "authentication": p.Authentication.ToMap()}
	putOptional(out, "transaction", p.Transaction)
	putOptional(out, "signature", p.Signature)
	return out
}

// MarshalJSON emits the wire object.
func (p ActivatePayload) MarshalJSON() ([]byte, error) { return json.Marshal(p.ToMap()) }

// ParseActivatePayload parses an activation payload object.
func ParseActivatePayload(raw []byte) (ActivatePayload, error) {
	object, err := parseObject(raw, "the activation payload")
	if err != nil {
		return ActivatePayload{}, err
	}
	kind, err := object.requiredString("type")
	if err != nil {
		return ActivatePayload{}, err
	}
	out := ActivatePayload{Type: ActivationPayloadType(kind)}
	if out.Transaction, err = object.optionalString("transaction"); err != nil {
		return ActivatePayload{}, err
	}
	if out.Signature, err = object.optionalString("signature"); err != nil {
		return ActivatePayload{}, err
	}
	authentication, ok := object["authentication"]
	if !ok {
		return ActivatePayload{}, fmt.Errorf("missing field `authentication`")
	}
	if out.Authentication, err = ParseSubscriptionAuthentication(authentication); err != nil {
		return ActivatePayload{}, err
	}
	return out, nil
}

// DecodeActivatePayload is the activation payload of a credential. A
// payload without authentication is reported as a missing proof rather
// than a decode failure.
func DecodeActivatePayload(raw []byte) (ActivatePayload, error) {
	object, err := parseObject(raw, "the credential payload")
	if err != nil {
		return ActivatePayload{}, err
	}
	payload, err := ParseActivatePayload(raw)
	if err == nil {
		return payload, nil
	}
	if _, ok := object["authentication"]; !ok {
		return ActivatePayload{}, fmt.Errorf("subscription activation is missing authentication.type=\"proof\": %w", err)
	}
	return ActivatePayload{}, fmt.Errorf("failed to decode payload: %w", err)
}

// SubscriptionAccessPayload is the later-access payload: the proof retained
// at activation and the delegation it binds.
type SubscriptionAccessPayload struct {
	SubscriptionDelegation string
	Authentication         SubscriptionAuthentication
}

// ToMap is the wire object.
func (p SubscriptionAccessPayload) ToMap() map[string]any {
	return map[string]any{
		"type": "proof", "subscriptionDelegation": p.SubscriptionDelegation, "authentication": p.Authentication.ToMap(),
	}
}

// MarshalJSON emits the wire object.
func (p SubscriptionAccessPayload) MarshalJSON() ([]byte, error) { return json.Marshal(p.ToMap()) }

// ParseSubscriptionAccessPayload parses an access payload object, which
// must carry type "proof".
func ParseSubscriptionAccessPayload(raw []byte) (SubscriptionAccessPayload, error) {
	object, err := parseObject(raw, "the access payload")
	if err != nil {
		return SubscriptionAccessPayload{}, err
	}
	kind, err := object.requiredString("type")
	if err != nil {
		return SubscriptionAccessPayload{}, err
	}
	if kind != "proof" {
		return SubscriptionAccessPayload{}, fmt.Errorf("unknown variant `%s` for type, expected `proof`", kind)
	}
	var out SubscriptionAccessPayload
	if out.SubscriptionDelegation, err = object.requiredString("subscriptionDelegation"); err != nil {
		return SubscriptionAccessPayload{}, err
	}
	authentication, ok := object["authentication"]
	if !ok {
		return SubscriptionAccessPayload{}, fmt.Errorf("missing field `authentication`")
	}
	if out.Authentication, err = ParseSubscriptionAuthentication(authentication); err != nil {
		return SubscriptionAccessPayload{}, err
	}
	return out, nil
}
