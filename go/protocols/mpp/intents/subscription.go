package intents

// The subscription intent (draft-solana-subscription-00) is a recurring
// fixed-amount payment authorized once per billing period through an
// on-chain delegation. Activation creates the delegation and executes the
// first period's charge in one transaction; renewals are server-driven and
// produce no HTTP credential.
//
// Parsing is strict and mirrors the Rust kit's serde shapes
// (rust/crates/kit/src/mpp/protocol/intents/subscription.rs): required
// fields must be present with their JSON type, optional fields may be
// absent or null, unknown fields are ignored, and every format the profile
// constrains (amount and period counts, the period mapping, addresses, the
// token program) is checked once by ParseSubscriptionTerms.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strconv"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

// SubscriptionAuthenticationDomain separates the reusable bearer proof from
// every other message a subscriber key signs.
const SubscriptionAuthenticationDomain = "mpp-subscription-auth-v1"

// MaxPeriodHours is the program's period_hours bound.
const MaxPeriodHours = 8760

// Per-unit periodCount bounds of the profile.
const (
	maxPeriodCountDays  = 365
	maxPeriodCountWeeks = 52
	hoursPerDay         = 24
	hoursPerWeek        = 168
)

// SubscriptionPeriodUnit is the billing period unit. Only day and week are
// representable: a month has no fixed length in hours.
type SubscriptionPeriodUnit string

const (
	PeriodUnitDay  SubscriptionPeriodUnit = "day"
	PeriodUnitWeek SubscriptionPeriodUnit = "week"
)

// ParsePeriodUnit parses a periodUnit JSON value.
func ParsePeriodUnit(raw json.RawMessage) (SubscriptionPeriodUnit, error) {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return "", fmt.Errorf("invalid type for `periodUnit`: expected a string")
	}
	return PeriodUnitFromString(text)
}

// PeriodUnitFromString parses a periodUnit string.
func PeriodUnitFromString(text string) (SubscriptionPeriodUnit, error) {
	switch SubscriptionPeriodUnit(text) {
	case PeriodUnitDay, PeriodUnitWeek:
		return SubscriptionPeriodUnit(text), nil
	default:
		return "", fmt.Errorf("unknown variant `%s` for periodUnit, expected `day` or `week`", text)
	}
}

// ParsePositiveInteger parses a positive base-10 integer in canonical form,
// at most u64::MAX: ASCII digits only, no sign, decimal point, exponent,
// whitespace or leading zero (draft-solana-subscription-00 §Optional Fields).
func ParsePositiveInteger(value, field string) (uint64, error) {
	invalid := func(why string) error { return fmt.Errorf("invalid %s %q: %s", field, value, why) }
	if value == "" {
		return 0, invalid("empty")
	}
	for _, ch := range []byte(value) {
		if ch < '0' || ch > '9' {
			return 0, invalid("must be a base-10 integer with no sign, decimal point, exponent or whitespace")
		}
	}
	if value[0] == '0' {
		return 0, invalid("must be positive with no leading zero")
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, invalid("out of range")
	}
	return parsed, nil
}

// PeriodHoursFor maps (unit, count) to the program's period_hours.
func PeriodHoursFor(unit SubscriptionPeriodUnit, count uint64) (uint64, error) {
	if count == 0 {
		return 0, fmt.Errorf("periodCount must be a positive integer")
	}
	var hours uint64
	switch unit {
	case PeriodUnitDay:
		if count > maxPeriodCountDays {
			return 0, fmt.Errorf("periodCount=%d for periodUnit=\"day\" exceeds %d", count, maxPeriodCountDays)
		}
		hours = count * hoursPerDay
	case PeriodUnitWeek:
		if count > maxPeriodCountWeeks {
			return 0, fmt.Errorf("periodCount=%d for periodUnit=\"week\" exceeds %d", count, maxPeriodCountWeeks)
		}
		hours = count * hoursPerWeek
	default:
		return 0, fmt.Errorf("unknown periodUnit %q", unit)
	}
	if hours == 0 || hours > MaxPeriodHours {
		return 0, fmt.Errorf("period_hours %d out of [1, %d] range", hours, MaxPeriodHours)
	}
	return hours, nil
}

// BillingPeriodHours parses periodCount in canonical form and maps it to
// hours.
func BillingPeriodHours(unit SubscriptionPeriodUnit, count string) (uint64, error) {
	parsed, err := ParsePositiveInteger(count, "periodCount")
	if err != nil {
		return 0, err
	}
	return PeriodHoursFor(unit, parsed)
}

// ── Strict field readers (serde semantics) ────────────────────────────────

type jsonObject map[string]json.RawMessage

func parseObject(raw []byte, what string) (jsonObject, error) {
	var object jsonObject
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("invalid type: expected %s to be a JSON object", what)
	}
	if err := json.Unmarshal(trimmed, &object); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", what, err)
	}
	return object, nil
}

// present reports whether key is set to something other than null.
func (o jsonObject) present(key string) bool {
	raw, ok := o[key]
	return ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func (o jsonObject) requiredString(key string) (string, error) {
	raw, ok := o[key]
	if !ok {
		return "", fmt.Errorf("missing field `%s`", key)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("invalid type for `%s`: expected a string", key)
	}
	return value, nil
}

func (o jsonObject) optionalString(key string) (*string, error) {
	if !o.present(key) {
		return nil, nil
	}
	value, err := o.requiredString(key)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func (o jsonObject) optionalBool(key string) (bool, error) {
	if !o.present(key) {
		return false, nil
	}
	var value bool
	if err := json.Unmarshal(o[key], &value); err != nil {
		return false, fmt.Errorf("invalid type for `%s`: expected a boolean", key)
	}
	return value, nil
}

func (o jsonObject) optionalUint(key string, high uint64) (*uint64, error) {
	if !o.present(key) {
		return nil, nil
	}
	value, err := strconv.ParseUint(string(bytes.TrimSpace(o[key])), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid type for `%s`: expected an unsigned integer", key)
	}
	if value > high {
		return nil, fmt.Errorf("invalid value for `%s`: %d is out of range", key, value)
	}
	return &value, nil
}

func (o jsonObject) optionalInt(key string) (*int64, error) {
	if !o.present(key) {
		return nil, nil
	}
	value, err := strconv.ParseInt(string(bytes.TrimSpace(o[key])), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid type for `%s`: expected an integer", key)
	}
	return &value, nil
}

// putOptional sets key in out when value is non-nil.
func putOptional[T any](out map[string]any, key string, value *T) {
	if value != nil {
		out[key] = *value
	}
}

// ── Bearer proof ──────────────────────────────────────────────────────────

// SubscriptionAuthentication is the reusable payer proof bound to one
// activation challenge and one delegation (§Subscription Bearer Proof).
type SubscriptionAuthentication struct {
	ChallengeID string
	Payer       string
	Signature   string
}

// MessageBytes is the JCS object the subscriber signs.
func (a SubscriptionAuthentication) MessageBytes(subscriptionDelegation string) []byte {
	message, err := wire.CanonicalJSON(map[string]string{
		"domain":                  SubscriptionAuthenticationDomain,
		"payer":                   a.Payer,
		"subscriptionChallengeId": a.ChallengeID,
		"subscriptionDelegation":  subscriptionDelegation,
	})
	if err != nil {
		// A map of strings always encodes.
		panic(fmt.Sprintf("intents: encode subscription authentication message: %v", err))
	}
	return message
}

// Verify checks the Ed25519 proof against Payer over the message bound to
// subscriptionDelegation. It errors when Payer or Signature is malformed and
// returns false when the signature does not verify.
func (a SubscriptionAuthentication) Verify(subscriptionDelegation string) (bool, error) {
	payer, err := solana.PublicKeyFromBase58(a.Payer)
	if err != nil {
		return false, fmt.Errorf("authentication proof payer must be a 32-byte base58 key: %w", err)
	}
	signature, err := solana.SignatureFromBase58(a.Signature)
	if err != nil {
		return false, fmt.Errorf("authentication proof signature must be a 64-byte base58 signature: %w", err)
	}
	return ed25519.Verify(payer[:], a.MessageBytes(subscriptionDelegation), signature[:]), nil
}

// ToMap is the wire object of the proof.
func (a SubscriptionAuthentication) ToMap() map[string]any {
	return map[string]any{"type": "proof", "challengeId": a.ChallengeID, "payer": a.Payer, "signature": a.Signature}
}

// MarshalJSON emits the wire object.
func (a SubscriptionAuthentication) MarshalJSON() ([]byte, error) { return json.Marshal(a.ToMap()) }

// ParseSubscriptionAuthentication parses an authentication object, which
// must carry type "proof".
func ParseSubscriptionAuthentication(raw []byte) (SubscriptionAuthentication, error) {
	object, err := parseObject(raw, "authentication")
	if err != nil {
		return SubscriptionAuthentication{}, err
	}
	kind, err := object.requiredString("type")
	if err != nil {
		return SubscriptionAuthentication{}, err
	}
	if kind != "proof" {
		return SubscriptionAuthentication{}, fmt.Errorf("unknown variant `%s` for authentication.type, expected `proof`", kind)
	}
	var out SubscriptionAuthentication
	if out.ChallengeID, err = object.requiredString("challengeId"); err != nil {
		return SubscriptionAuthentication{}, err
	}
	if out.Payer, err = object.requiredString("payer"); err != nil {
		return SubscriptionAuthentication{}, err
	}
	if out.Signature, err = object.requiredString("signature"); err != nil {
		return SubscriptionAuthentication{}, err
	}
	return out, nil
}

// ── Transaction versions ──────────────────────────────────────────────────

// parseTransactionVersions reads methodDetails.transactionVersions: an
// array of message versions, each 0 or 1.
func parseTransactionVersions(object jsonObject) ([]uint8, error) {
	if !object.present("transactionVersions") {
		return nil, nil
	}
	var values []json.Number
	if err := json.Unmarshal(object["transactionVersions"], &values); err != nil {
		return nil, fmt.Errorf("invalid type for `transactionVersions`: expected an array of integers")
	}
	out := make([]uint8, 0, len(values))
	for _, value := range values {
		version, err := strconv.ParseUint(value.String(), 10, 8)
		if err != nil || version > 1 {
			return nil, fmt.Errorf("unsupported transaction version %s in transactionVersions", value)
		}
		out = append(out, uint8(version))
	}
	return out, nil
}

// ensureVersionZeroAccepted refuses a challenge whose advertised versions
// exclude version 0, the only message version the Go SDK builds.
func ensureVersionZeroAccepted(advertised []uint8) error {
	if advertised == nil {
		return nil
	}
	if len(advertised) == 0 {
		return fmt.Errorf("the counterparty advertises no transaction version (transactionVersions is empty)")
	}
	for _, version := range advertised {
		if version == 0 {
			return nil
		}
	}
	return fmt.Errorf("the server accepts transaction versions %v but the signer signs up to version 0", advertised)
}
