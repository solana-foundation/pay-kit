package x402

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

const (
	// DefaultMaxChannelLifetimeSeconds is the reference facilitator's
	// maxChannelLifetimeSecs.
	DefaultMaxChannelLifetimeSeconds = 3600
	// ExpiresAtClockSkewSeconds is the skew allowed on expiresAt against
	// now + maxTimeoutSeconds and now + maxChannelLifetimeSecs (Phase 3
	// step 7 "plus clock skew").
	ExpiresAtClockSkewSeconds = 60
)

// Slot is a u64 slot that marshals as a decimal string and unmarshals from a
// decimal string or a JSON integer (RULINGS U1).
type Slot uint64

// MarshalJSON encodes the slot as a decimal string.
func (s Slot) MarshalJSON() ([]byte, error) {
	return json.Marshal(strconv.FormatUint(uint64(s), 10))
}

// UnmarshalJSON accepts a decimal string or a JSON integer.
func (s *Slot) UnmarshalJSON(raw []byte) error {
	value, ok := slotFromJSON(raw)
	if !ok {
		return uptoFail(UptoRejectInvalidPayload, "slot %s is not a u64", raw)
	}
	*s = Slot(value)
	return nil
}

// decimalU64 parses a non-empty run of ASCII digits that fits a u64.
func decimalU64(text string) (uint64, bool) {
	if text == "" || strings.TrimLeft(text, "0123456789") != "" {
		return 0, false
	}
	value, err := strconv.ParseUint(text, 10, 64)
	return value, err == nil
}

// slotFromJSON parses a JSON integer or decimal string as a u64.
func slotFromJSON(raw []byte) (uint64, bool) {
	trimmed := bytes.TrimSpace(raw)
	var text string
	if err := json.Unmarshal(trimmed, &text); err == nil {
		return decimalU64(text)
	}
	return decimalU64(string(trimmed))
}

// i64FromJSON parses a JSON integer literal (no fraction or exponent) as i64.
func i64FromJSON(raw []byte) (int64, bool) {
	value, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 64)
	return value, err == nil
}

// ParsedUptoPayload is a client UptoPayload after the Phase 3 step 0 parse.
type ParsedUptoPayload struct {
	From             string
	MaxAmount        string
	ExpiresAt        int64
	ValidAfter       int64
	Nonce            uint64
	ChannelID        string
	Deposit          string
	AuthorizedSigner string
	OpenSlot         uint64
	// OpenTransaction is empty when the payload carries none.
	OpenTransaction string
}

func payloadString(fields map[string]json.RawMessage, key string) (string, error) {
	raw, ok := fields[key]
	if !ok {
		return "", uptoFail(UptoRejectInvalidPayload, "invalid upto payload: missing field `%s`", key)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", uptoFail(UptoRejectInvalidPayload, "invalid upto payload: %s must be a string", key)
	}
	return value, nil
}

func payloadI64(fields map[string]json.RawMessage, key string) (int64, error) {
	raw, ok := fields[key]
	if !ok {
		return 0, uptoFail(UptoRejectInvalidPayload, "invalid upto payload: missing field `%s`", key)
	}
	value, valid := i64FromJSON(raw)
	if !valid {
		return 0, uptoFail(UptoRejectInvalidPayload, "invalid upto payload: %s %s is not an integer", key, raw)
	}
	return value, nil
}

// ParseUptoPayload parses PAYMENT-SIGNATURE.payload. Every field is required
// except openTransaction; expiresAt and validAfter are integers, nonce a
// decimal u64 string and openSlot a u64 number or decimal string. A payload
// carrying the claim-only voucherSignature or the per-settle type (present
// at all, even empty or null) is refused.
func ParseUptoPayload(raw json.RawMessage) (ParsedUptoPayload, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return ParsedUptoPayload{}, uptoFail(UptoRejectInvalidPayload, "invalid upto payload: payload must be an object")
	}
	var parsed ParsedUptoPayload
	var err error
	for _, field := range []struct {
		key string
		dst *string
	}{{"from", &parsed.From}, {"maxAmount", &parsed.MaxAmount}} {
		if *field.dst, err = payloadString(fields, field.key); err != nil {
			return ParsedUptoPayload{}, err
		}
	}
	if parsed.ExpiresAt, err = payloadI64(fields, "expiresAt"); err != nil {
		return ParsedUptoPayload{}, err
	}
	if parsed.ValidAfter, err = payloadI64(fields, "validAfter"); err != nil {
		return ParsedUptoPayload{}, err
	}
	if _, ok := fields["nonce"]; !ok {
		return ParsedUptoPayload{}, uptoFail(UptoRejectInvalidPayload, "invalid upto payload: missing field `nonce`")
	}
	for _, field := range []struct {
		key string
		dst *string
	}{{"channelId", &parsed.ChannelID}, {"deposit", &parsed.Deposit}, {"authorizedSigner", &parsed.AuthorizedSigner}} {
		if *field.dst, err = payloadString(fields, field.key); err != nil {
			return ParsedUptoPayload{}, err
		}
	}
	if _, ok := fields["openSlot"]; !ok {
		return ParsedUptoPayload{}, uptoFail(UptoRejectInvalidPayload, "invalid upto payload: missing field `openSlot`")
	}
	if rawTx, ok := fields["openTransaction"]; ok && string(bytes.TrimSpace(rawTx)) != "null" {
		if parsed.OpenTransaction, err = payloadString(fields, "openTransaction"); err != nil {
			return ParsedUptoPayload{}, err
		}
	}
	if err := refuseServerOwnedFields(fields); err != nil {
		return ParsedUptoPayload{}, err
	}
	var nonceText string
	nonce, ok := uint64(0), false
	if json.Unmarshal(fields["nonce"], &nonceText) == nil {
		nonce, ok = decimalU64(nonceText)
	}
	if !ok {
		return ParsedUptoPayload{}, uptoFail(UptoRejectInvalidPayload, "invalid payload: nonce %s is not a decimal u64", fields["nonce"])
	}
	parsed.Nonce = nonce
	if parsed.OpenSlot, ok = slotFromJSON(fields["openSlot"]); !ok {
		return ParsedUptoPayload{}, uptoFail(UptoRejectInvalidPayload, "invalid payload: openSlot %s is not a u64", fields["openSlot"])
	}
	return parsed, nil
}

// refuseServerOwnedFields refuses the claim-only voucherSignature and the
// per-settle type (Phase 3 step 0).
func refuseServerOwnedFields(fields map[string]json.RawMessage) error {
	if _, ok := fields["voucherSignature"]; ok {
		return uptoFail(UptoRejectUnexpectedVoucher,
			"%s: voucherSignature is claim-only and server-owned; a client payload must not carry it", UptoErrorUnexpectedVoucher)
	}
	if _, ok := fields["type"]; ok {
		return uptoFail(UptoRejectUnexpectedType,
			"%s: type is set per settle by the resource server; a client payload must not carry it", UptoErrorPayloadType)
	}
	return nil
}

func parseBaseUnits(value, label string) (uint64, error) {
	parsed, ok := decimalU64(value)
	if !ok {
		return 0, uptoFail(UptoRejectInvalidPayload, "invalid upto %s: %q", label, value)
	}
	return parsed, nil
}

// VerifyUptoPayload validates the payload against the route-pinned
// requirement, in order: maxAmount equals the verification ceiling, deposit
// equals maxAmount, validAfter <= now < expiresAt, the channel lifetime and
// completion window (Phase 3 step 7), and authorizedSigner is the advertised
// receiver authorizer.
func VerifyUptoPayload(payload ParsedUptoPayload, requirements UptoRequirements, receiverAuthorizer string, now int64, maxChannelLifetimeSeconds uint64) error {
	max, err := parseBaseUnits(requirements.Amount, "amount")
	if err != nil {
		return err
	}
	signedMax, err := parseBaseUnits(payload.MaxAmount, "maxAmount")
	if err != nil {
		return err
	}
	if signedMax != max {
		return uptoFail(UptoRejectAmountMismatch, "amount mismatch: expected %d, got %d", max, signedMax)
	}
	deposit, err := parseBaseUnits(payload.Deposit, "deposit")
	if err != nil {
		return err
	}
	if deposit != max {
		return uptoFail(UptoRejectDepositNotCeiling,
			"channel deposit %d != authorized maximum %d: the deposit is the enforced ceiling", deposit, max)
	}
	if now < payload.ValidAfter {
		return uptoFail(UptoRejectNotYetActive, "authorization not yet active (validAfter %d > now %d)", payload.ValidAfter, now)
	}
	if payload.ExpiresAt == 0 || now >= payload.ExpiresAt {
		return uptoFail(UptoRejectVoucherExpired, "authorization expired (expiresAt %d <= now %d)", payload.ExpiresAt, now)
	}
	if err := verifyUptoLifetime(payload, requirements.MaxTimeoutSeconds, maxChannelLifetimeSeconds, now); err != nil {
		return err
	}
	if payload.AuthorizedSigner != receiverAuthorizer {
		return uptoFail(UptoRejectReceiverAuthorizerMismatch,
			"voucher authorized_signer must be the advertised receiver authorizer")
	}
	return nil
}

// verifyUptoLifetime is Phase 3 step 7: the channel cannot outlive
// maxChannelLifetimeSecs, and expiresAt stays inside the challenge's
// completion window. now < expiresAt holds, so the differences are positive.
func verifyUptoLifetime(payload ParsedUptoPayload, timeoutSeconds, lifetimeSeconds uint64, now int64) error {
	if lifetimeSeconds == 0 {
		return uptoFail(UptoRejectInvalidPayload, "maxChannelLifetimeSecs must be positive")
	}
	if timeoutSeconds > lifetimeSeconds {
		return uptoFail(UptoRejectChannelLifetimeExceeded, "%s: maxTimeoutSeconds %d exceeds maxChannelLifetimeSecs %d",
			UptoErrorChannelLifetimeExceeded, timeoutSeconds, lifetimeSeconds)
	}
	remaining := uint64(payload.ExpiresAt - now)
	if remaining > lifetimeSeconds+ExpiresAtClockSkewSeconds {
		return uptoFail(UptoRejectChannelLifetimeExceeded, "%s: expiresAt is %ds away, over maxChannelLifetimeSecs %d",
			UptoErrorChannelLifetimeExceeded, remaining, lifetimeSeconds)
	}
	if remaining > timeoutSeconds+ExpiresAtClockSkewSeconds {
		return uptoFail(UptoRejectExpiresAtMismatch,
			"%s: expiresAt %d is later than now + maxTimeoutSeconds (%d) plus %ds skew",
			UptoErrorExpiresAtMismatch, payload.ExpiresAt, timeoutSeconds, ExpiresAtClockSkewSeconds)
	}
	return nil
}

// ParseUptoRequirements decodes one challenge offer (an accepts[] entry).
// A field of the wrong type (a fractional withdrawDelay, a recentSlot that
// is not a u64) is a challenge the client cannot honour.
func ParseUptoRequirements(raw json.RawMessage) (UptoRequirements, error) {
	var requirements UptoRequirements
	if err := json.Unmarshal(raw, &requirements); err != nil {
		return UptoRequirements{}, uptoFail(UptoRejectInvalidChallenge, "x402 client: invalid upto challenge: %v", err)
	}
	return requirements, nil
}
