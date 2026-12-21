package intents

// Session intent request, action and voucher types (draft-solana-session-00,
// mpp-specs e702dd8; V2 hooked channels per mpp-specs-v2).
//
// The session intent opens a payment channel between a client and server,
// allowing incremental payments via off-chain signed vouchers backed by the
// on-chain payment-channels program. The JSON wire format is identical across
// the language SDKs; the cross-language harness pins it byte for byte.
//
// Decoding is strict where the reference is: required fields must be present
// with their exact JSON type, u64 fields travel as decimal strings only, and
// the open payload refuses unknown fields (a dropped field would silently
// change what the payer funds).

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

// DefaultSessionExpiresAt is the default session voucher/directive expiry:
// 2100-01-01T00:00:00Z.
//
// This stays below JavaScript's max safe integer so JSON intermediaries do not
// round it before the credential is decoded.
const DefaultSessionExpiresAt int64 = 4_102_444_800

// MaxIdleTimeoutSeconds bounds an offered or selected idle timeout (30 days).
const MaxIdleTimeoutSeconds uint32 = 2_592_000

// SessionAuthenticationDomain separates reusable session proofs from every
// other message a payer key signs.
const SessionAuthenticationDomain = "mpp-session-auth-v1"

// SessionVoucherSigner is who holds voucher signing authority for a channel.
type SessionVoucherSigner string

const (
	// SessionVoucherSignerClient means a payer-controlled key signs each
	// cumulative voucher.
	SessionVoucherSignerClient SessionVoucherSigner = "client"
	// SessionVoucherSignerOperator means the operator meters usage and signs
	// cumulative vouchers after verifying the payer's reusable proof.
	SessionVoucherSignerOperator SessionVoucherSigner = "operator"
)

// UnmarshalJSON refuses any signer other than client or operator.
func (s *SessionVoucherSigner) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("invalid voucherSigner: %w", err)
	}
	switch SessionVoucherSigner(raw) {
	case SessionVoucherSignerClient, SessionVoucherSignerOperator:
		*s = SessionVoucherSigner(raw)
		return nil
	default:
		return fmt.Errorf("invalid voucherSigner: unknown voucherSigner %q", raw)
	}
}

// CommitStatus is the commit receipt status.
type CommitStatus string

const (
	// CommitStatusCommitted is the first successful commit for the delivery.
	CommitStatusCommitted CommitStatus = "committed"

	// CommitStatusReplayed is an idempotent replay of a previously accepted
	// commit.
	CommitStatusReplayed CommitStatus = "replayed"
)

// ── Strict decoding helpers ──

// decodeJSON decodes one JSON value into out; strict refuses unknown fields.
func decodeJSON(data []byte, out any, strict bool) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if strict {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if decoder.More() {
		return fmt.Errorf("trailing data after JSON value")
	}
	return nil
}

// requireString returns *value or a missing-field error.
func requireString(value *string, field string) (string, error) {
	if value == nil {
		return "", fmt.Errorf("missing field %s", field)
	}
	return *value, nil
}

// parseDecimalU64 parses a canonical unsigned base-10 string into a u64.
func parseDecimalU64(raw, field string) (uint64, error) {
	if raw == "" {
		return 0, fmt.Errorf("invalid %s: empty decimal string", field)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("invalid %s: %q is not a decimal string", field, raw)
		}
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %q exceeds u64", field, raw)
	}
	return value, nil
}

// DecimalU64 is a u64 carried on the wire as a decimal string only.
// Authorization headers are JSON canonicalized and an arbitrary u64 is not a
// safe JSON number, so a JSON number is refused rather than coerced.
type DecimalU64 uint64

// MarshalJSON encodes the value as a decimal string.
func (d DecimalU64) MarshalJSON() ([]byte, error) {
	return json.Marshal(strconv.FormatUint(uint64(d), 10))
}

// UnmarshalJSON accepts a decimal string only.
func (d *DecimalU64) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("u64 must be a decimal string: %w", err)
	}
	value, err := parseDecimalU64(raw, "u64")
	if err != nil {
		return err
	}
	*d = DecimalU64(value)
	return nil
}

// ParseBaseUnits parses a canonical base-unit amount string into a u64.
func ParseBaseUnits(raw, field string) (uint64, error) {
	return parseDecimalU64(raw, field)
}

// ── Session authentication ──

// SessionAuthenticationType discriminates a reusable session proof.
type SessionAuthenticationType string

// SessionAuthenticationProof is the only proof type: an Ed25519 payer proof.
const SessionAuthenticationProof SessionAuthenticationType = "proof"

// SessionAuthentication is a reusable payer proof bound to one challenge and
// one channel.
type SessionAuthentication struct {
	Type        SessionAuthenticationType `json:"type"`
	ChallengeID string                    `json:"challengeId"`
	Payer       string                    `json:"payer"`
	Signature   string                    `json:"signature"`
}

// UnmarshalJSON requires every field and the proof type.
func (a *SessionAuthentication) UnmarshalJSON(data []byte) error {
	var w struct {
		Type        *string `json:"type"`
		ChallengeID *string `json:"challengeId"`
		Payer       *string `json:"payer"`
		Signature   *string `json:"signature"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return fmt.Errorf("invalid session authentication: %w", err)
	}
	if w.Type == nil || SessionAuthenticationType(*w.Type) != SessionAuthenticationProof {
		return fmt.Errorf("invalid session authentication: type must be %q", SessionAuthenticationProof)
	}
	if w.ChallengeID == nil || w.Payer == nil || w.Signature == nil {
		return fmt.Errorf("invalid session authentication: missing field challengeId, payer or signature")
	}
	*a = SessionAuthentication{
		Type:        SessionAuthenticationProof,
		ChallengeID: *w.ChallengeID,
		Payer:       *w.Payer,
		Signature:   *w.Signature,
	}
	return nil
}

// MessageBytes returns the RFC 8785 (JCS) message the payer signs.
func (a SessionAuthentication) MessageBytes(channelID string) ([]byte, error) {
	return wire.CanonicalJSON(map[string]string{
		"channelId":          channelID,
		"domain":             SessionAuthenticationDomain,
		"payer":              a.Payer,
		"sessionChallengeId": a.ChallengeID,
	})
}

// Verify reports whether the proof is the payer's signature for channelID.
func (a SessionAuthentication) Verify(channelID string) bool {
	payer, err := solana.PublicKeyFromBase58(a.Payer)
	if err != nil {
		return false
	}
	signature, err := solana.SignatureFromBase58(a.Signature)
	if err != nil {
		return false
	}
	message, err := a.MessageBytes(channelID)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(payer[:]), message, signature[:])
}

// MessageSigner signs raw messages with a Solana key.
type MessageSigner interface {
	PublicKey() solana.PublicKey
	Sign(payload []byte) (solana.Signature, error)
}

// SignSessionAuthentication creates a reusable proof for challengeID and
// channelID with signer.
func SignSessionAuthentication(challengeID, channelID string, signer MessageSigner) (SessionAuthentication, error) {
	authentication := SessionAuthentication{
		Type:        SessionAuthenticationProof,
		ChallengeID: challengeID,
		Payer:       signer.PublicKey().String(),
	}
	message, err := authentication.MessageBytes(channelID)
	if err != nil {
		return SessionAuthentication{}, err
	}
	signature, err := signer.Sign(message)
	if err != nil {
		return SessionAuthentication{}, fmt.Errorf("sign session authentication: %w", err)
	}
	authentication.Signature = signature.String()
	return authentication, nil
}

// ── Idle timeouts ──

// ValidateIdleTimeoutOptions validates a non-empty, strictly increasing offer.
func ValidateIdleTimeoutOptions(options []uint32) error {
	if len(options) == 0 {
		return fmt.Errorf("idleTimeoutOptionsSeconds must not be empty")
	}
	var previous uint32
	for _, value := range options {
		if value == 0 || value > MaxIdleTimeoutSeconds {
			return fmt.Errorf("idle timeout must be between 1 and %d", MaxIdleTimeoutSeconds)
		}
		if value <= previous {
			return fmt.Errorf("idleTimeoutOptionsSeconds must be strictly increasing")
		}
		previous = value
	}
	return nil
}

// ResolveIdleTimeoutSeconds resolves the effective timeout and rejects a
// selection the server did not offer.
func ResolveIdleTimeoutSeconds(defaultSeconds uint32, options []uint32, selected *uint32) (uint32, error) {
	if defaultSeconds == 0 || defaultSeconds > MaxIdleTimeoutSeconds {
		return 0, fmt.Errorf("default idle timeout must be between 1 and %d", MaxIdleTimeoutSeconds)
	}
	if options != nil {
		if err := ValidateIdleTimeoutOptions(options); err != nil {
			return 0, err
		}
	}
	if selected != nil {
		if options == nil {
			return 0, fmt.Errorf("idleTimeoutSeconds is not allowed when no options were advertised")
		}
		for _, value := range options {
			if value == *selected {
				return value, nil
			}
		}
		return 0, fmt.Errorf("idleTimeoutSeconds was not one of the advertised options")
	}
	if options == nil {
		return defaultSeconds, nil
	}
	for _, value := range options {
		if value == defaultSeconds {
			return defaultSeconds, nil
		}
	}
	return options[0], nil
}

// ── Request ──

// SessionSplit is a payment split committed at channel open.
type SessionSplit struct {
	Recipient string `json:"recipient"`
	ShareBps  uint16 `json:"shareBps"`
}

// UnmarshalJSON requires both fields.
func (s *SessionSplit) UnmarshalJSON(data []byte) error {
	var w struct {
		Recipient *string `json:"recipient"`
		ShareBps  *uint16 `json:"shareBps"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return fmt.Errorf("invalid distribution split: %w", err)
	}
	if w.Recipient == nil || w.ShareBps == nil {
		return fmt.Errorf("invalid distribution split: missing field recipient or shareBps")
	}
	*s = SessionSplit{Recipient: *w.Recipient, ShareBps: *w.ShareBps}
	return nil
}

// TransactionVersion is a Solana transaction message version a server
// accepts for client-submitted transactions (mpp-specs-txv1): 0 or 1.
type TransactionVersion uint8

const (
	// TransactionVersionV0 is the version 0 message format.
	TransactionVersionV0 TransactionVersion = 0
	// TransactionVersionV1 is the version 1 message format (SIMD-0385).
	TransactionVersionV1 TransactionVersion = 1
)

// MarshalJSON encodes the version as a JSON integer (a []uint8-kinded slice
// would otherwise encode as base64).
func (v TransactionVersion) MarshalJSON() ([]byte, error) {
	return []byte(strconv.FormatUint(uint64(v), 10)), nil
}

// UnmarshalJSON accepts the JSON integers 0 and 1 only; "legacy", strings and
// other numbers are refused.
func (v *TransactionVersion) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] < '0' || trimmed[0] > '9' {
		return fmt.Errorf("invalid transactionVersions: entries must be the integers 0 or 1, got %s", trimmed)
	}
	var n uint8
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return fmt.Errorf("invalid transactionVersions: entries must be the integers 0 or 1: %w", err)
	}
	if n > uint8(TransactionVersionV1) {
		return fmt.Errorf("invalid transactionVersions: unsupported transaction version %d", n)
	}
	*v = TransactionVersion(n)
	return nil
}

// SessionMethodDetails is the Solana-specific policy nested under
// methodDetails.
type SessionMethodDetails struct {
	Network        string `json:"network"`
	ChannelProgram string `json:"channelProgram"`
	// ChannelVersion selects the payment-channel ABI: absent is V1, 2 is the
	// hooked V2 profile.
	ChannelVersion *uint8 `json:"channelVersion,omitempty"`
	// ChannelHooks is the V2 hook policy; only valid with ChannelVersion 2.
	ChannelHooks *paymentchannels.ChannelHooks `json:"channelHooks,omitempty"`
	ChannelID    *string                       `json:"channelId,omitempty"`
	// RecentBlockhash is the blockhash the client MUST use for the open
	// transaction; RecentSlot is the RPC context slot of the same response
	// (the client's default openSlot). Required for a new channel, absent
	// when resuming.
	RecentBlockhash *string     `json:"recentBlockhash,omitempty"`
	RecentSlot      *DecimalU64 `json:"recentSlot,omitempty"`
	Decimals        *uint8      `json:"decimals,omitempty"`
	TokenProgram    *string     `json:"tokenProgram,omitempty"`
	FeePayer        *bool       `json:"feePayer,omitempty"`
	FeePayerKey     *string     `json:"feePayerKey,omitempty"`
	// TransactionVersions lists the message versions the server accepts for
	// client-submitted open and topUp transactions. Absent means [0]; an
	// explicit list, even empty, is kept.
	TransactionVersions       *[]TransactionVersion `json:"transactionVersions,omitempty"`
	VoucherSigner             *SessionVoucherSigner `json:"voucherSigner,omitempty"`
	Operator                  *string               `json:"operator,omitempty"`
	MinVoucherDelta           *string               `json:"minVoucherDelta,omitempty"`
	TTLSeconds                *uint32               `json:"ttlSeconds,omitempty"`
	IdleTimeoutOptionsSeconds []uint32              `json:"idleTimeoutOptionsSeconds,omitempty"`
	IdleTimeoutSeconds        *uint32               `json:"idleTimeoutSeconds,omitempty"`
	GracePeriodSeconds        *uint32               `json:"gracePeriodSeconds,omitempty"`
	DistributionSplits        []SessionSplit        `json:"distributionSplits,omitempty"`
}

// UnmarshalJSON requires network and channelProgram and validates the offered
// idle timeouts and the V2 channel fields.
func (d *SessionMethodDetails) UnmarshalJSON(data []byte) error {
	type plain SessionMethodDetails
	var w struct {
		plain
		Network        *string         `json:"network"`
		ChannelProgram *string         `json:"channelProgram"`
		ChannelVersion json.RawMessage `json:"channelVersion"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return fmt.Errorf("invalid methodDetails: %w", err)
	}
	out := SessionMethodDetails(w.plain)
	var err error
	if out.Network, err = requireString(w.Network, "methodDetails.network"); err != nil {
		return err
	}
	if out.ChannelProgram, err = requireString(w.ChannelProgram, "methodDetails.channelProgram"); err != nil {
		return err
	}
	if out.ChannelVersion, err = decodeChannelVersion(w.ChannelVersion); err != nil {
		return err
	}
	if out.IdleTimeoutOptionsSeconds != nil {
		if err := ValidateIdleTimeoutOptions(out.IdleTimeoutOptionsSeconds); err != nil {
			return fmt.Errorf("invalid methodDetails: %w", err)
		}
	}
	*d = out
	return nil
}

// decodeChannelVersion accepts an absent/null value or a JSON integer.
func decodeChannelVersion(raw json.RawMessage) (*uint8, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] < '0' || trimmed[0] > '9' {
		return nil, fmt.Errorf("invalid methodDetails: channelVersion must be a JSON integer")
	}
	var version uint8
	if err := json.Unmarshal(trimmed, &version); err != nil {
		return nil, fmt.Errorf("invalid methodDetails: channelVersion must be a JSON integer: %w", err)
	}
	return &version, nil
}

// SessionRequest is the session intent request embedded in a 402 challenge.
type SessionRequest struct {
	Amount           string               `json:"amount"`
	Currency         string               `json:"currency"`
	Recipient        string               `json:"recipient"`
	Description      *string              `json:"description,omitempty"`
	ExternalID       *string              `json:"externalId,omitempty"`
	MinimumDeposit   *string              `json:"minimumDeposit,omitempty"`
	SuggestedDeposit *string              `json:"suggestedDeposit,omitempty"`
	UnitType         *string              `json:"unitType,omitempty"`
	MethodDetails    SessionMethodDetails `json:"methodDetails"`
}

// UnmarshalJSON requires amount, currency, recipient and methodDetails.
func (r *SessionRequest) UnmarshalJSON(data []byte) error {
	var w struct {
		Amount           *string               `json:"amount"`
		Currency         *string               `json:"currency"`
		Recipient        *string               `json:"recipient"`
		Description      *string               `json:"description"`
		ExternalID       *string               `json:"externalId"`
		MinimumDeposit   *string               `json:"minimumDeposit"`
		SuggestedDeposit *string               `json:"suggestedDeposit"`
		UnitType         *string               `json:"unitType"`
		MethodDetails    *SessionMethodDetails `json:"methodDetails"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return fmt.Errorf("invalid session request: %w", err)
	}
	out := SessionRequest{
		Description:      w.Description,
		ExternalID:       w.ExternalID,
		MinimumDeposit:   w.MinimumDeposit,
		SuggestedDeposit: w.SuggestedDeposit,
		UnitType:         w.UnitType,
	}
	var err error
	if out.Amount, err = requireString(w.Amount, "amount"); err != nil {
		return err
	}
	if out.Currency, err = requireString(w.Currency, "currency"); err != nil {
		return err
	}
	if out.Recipient, err = requireString(w.Recipient, "recipient"); err != nil {
		return err
	}
	if w.MethodDetails == nil {
		return fmt.Errorf("missing field methodDetails")
	}
	out.MethodDetails = *w.MethodDetails
	*r = out
	return nil
}

// ── Client actions ──

// sessionActionTag is the discriminator of SessionAction. The wire values are
// camelCase; note "topUp", not "topup".
type sessionActionTag string

const (
	sessionActionOpen    sessionActionTag = "open"
	sessionActionVoucher sessionActionTag = "voucher"
	sessionActionUse     sessionActionTag = "use"
	sessionActionTopUp   sessionActionTag = "topUp"
	sessionActionClose   sessionActionTag = "close"
)

// SessionAction is the action a client submits in an Authorization header:
// a tagged object with "action": "open" | "voucher" | "use" | "topUp" |
// "close" and the payload fields flattened alongside. Exactly one payload
// pointer is non-nil for a valid action.
type SessionAction struct {
	Open    *OpenPayload
	Voucher *VoucherPayload
	Use     *UsePayload
	TopUp   *TopUpPayload
	Close   *ClosePayload
}

// NewOpenAction wraps an OpenPayload as a SessionAction.
func NewOpenAction(payload OpenPayload) SessionAction { return SessionAction{Open: &payload} }

// NewVoucherAction wraps a VoucherPayload as a SessionAction.
func NewVoucherAction(payload VoucherPayload) SessionAction {
	return SessionAction{Voucher: &payload}
}

// NewUseAction wraps a UsePayload as a SessionAction.
func NewUseAction(payload UsePayload) SessionAction { return SessionAction{Use: &payload} }

// NewTopUpAction wraps a TopUpPayload as a SessionAction.
func NewTopUpAction(payload TopUpPayload) SessionAction { return SessionAction{TopUp: &payload} }

// NewCloseAction wraps a ClosePayload as a SessionAction.
func NewCloseAction(payload ClosePayload) SessionAction { return SessionAction{Close: &payload} }

// variant returns the single active tag and payload.
func (a SessionAction) variant() (sessionActionTag, any, error) {
	var tag sessionActionTag
	var payload any
	count := 0
	if a.Open != nil {
		tag, payload, count = sessionActionOpen, a.Open, count+1
	}
	if a.Voucher != nil {
		tag, payload, count = sessionActionVoucher, a.Voucher, count+1
	}
	if a.Use != nil {
		tag, payload, count = sessionActionUse, a.Use, count+1
	}
	if a.TopUp != nil {
		tag, payload, count = sessionActionTopUp, a.TopUp, count+1
	}
	if a.Close != nil {
		tag, payload, count = sessionActionClose, a.Close, count+1
	}
	switch count {
	case 0:
		return "", nil, fmt.Errorf("session action: no variant set")
	case 1:
		return tag, payload, nil
	default:
		return "", nil, fmt.Errorf("session action: multiple variants set")
	}
}

// MarshalJSON flattens the active payload alongside an "action" discriminator.
func (a SessionAction) MarshalJSON() ([]byte, error) {
	tag, payload, err := a.variant()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal session action payload: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("flatten session action payload: %w", err)
	}
	tagRaw, err := json.Marshal(string(tag))
	if err != nil {
		return nil, fmt.Errorf("marshal session action tag: %w", err)
	}
	fields["action"] = tagRaw
	return json.Marshal(fields)
}

// UnmarshalJSON reads the "action" discriminator and decodes the remaining
// fields into the matching payload.
func (a *SessionAction) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("invalid payload: session action must be a JSON object: %w", err)
	}
	rawTag, ok := fields["action"]
	if !ok {
		return fmt.Errorf("invalid payload: session action: missing action discriminator")
	}
	var tag sessionActionTag
	if err := json.Unmarshal(rawTag, &tag); err != nil {
		return fmt.Errorf("invalid payload: session action tag: %w", err)
	}
	delete(fields, "action")
	rest, err := json.Marshal(fields)
	if err != nil {
		return fmt.Errorf("invalid payload: session action: %w", err)
	}
	*a = SessionAction{}
	switch tag {
	case sessionActionOpen:
		a.Open = &OpenPayload{}
		err = json.Unmarshal(rest, a.Open)
	case sessionActionVoucher:
		a.Voucher = &VoucherPayload{}
		err = json.Unmarshal(rest, a.Voucher)
	case sessionActionUse:
		a.Use = &UsePayload{}
		err = json.Unmarshal(rest, a.Use)
	case sessionActionTopUp:
		a.TopUp = &TopUpPayload{}
		err = json.Unmarshal(rest, a.TopUp)
	case sessionActionClose:
		a.Close = &ClosePayload{}
		err = json.Unmarshal(rest, a.Close)
	case "":
		return fmt.Errorf("invalid payload: session action: missing action discriminator")
	default:
		return fmt.Errorf("invalid payload: session action: unknown action %q", tag)
	}
	if err != nil {
		*a = SessionAction{}
		return fmt.Errorf("invalid payload: %s action: %w", tag, err)
	}
	return nil
}

// OpenPayload is the exact payment-channel open credential payload.
//
// Every field the open instruction commits to is echoed so the server can
// rebuild and compare the instruction. The payload refuses unknown fields: a
// bump, an initial voucher or a superseded draft's recentSlot echo fails to
// decode.
type OpenPayload struct {
	ChannelID           string                 `json:"channelId"`
	Payer               string                 `json:"payer"`
	Payee               string                 `json:"payee"`
	Mint                string                 `json:"mint"`
	AuthorizedSigner    string                 `json:"authorizedSigner"`
	Salt                DecimalU64             `json:"salt"`
	DepositAmount       string                 `json:"depositAmount"`
	GracePeriodSeconds  uint32                 `json:"gracePeriodSeconds"`
	IdleTimeoutSeconds  *uint32                `json:"idleTimeoutSeconds,omitempty"`
	OpenSlot            DecimalU64             `json:"openSlot"`
	DistributionSplits  []SessionSplit         `json:"distributionSplits,omitempty"`
	AuthorizationPolicy json.RawMessage        `json:"authorizationPolicy,omitempty"`
	Authentication      *SessionAuthentication `json:"authentication,omitempty"`
	Transaction         string                 `json:"transaction"`
	Capabilities        json.RawMessage        `json:"capabilities,omitempty"`
}

// UnmarshalJSON decodes strictly: unknown fields are refused and every
// required field must be present.
func (p *OpenPayload) UnmarshalJSON(data []byte) error {
	var w struct {
		ChannelID           *string                `json:"channelId"`
		Payer               *string                `json:"payer"`
		Payee               *string                `json:"payee"`
		Mint                *string                `json:"mint"`
		AuthorizedSigner    *string                `json:"authorizedSigner"`
		Salt                *DecimalU64            `json:"salt"`
		DepositAmount       *string                `json:"depositAmount"`
		GracePeriodSeconds  *uint32                `json:"gracePeriodSeconds"`
		IdleTimeoutSeconds  *uint32                `json:"idleTimeoutSeconds"`
		OpenSlot            *DecimalU64            `json:"openSlot"`
		DistributionSplits  []SessionSplit         `json:"distributionSplits"`
		AuthorizationPolicy json.RawMessage        `json:"authorizationPolicy"`
		Authentication      *SessionAuthentication `json:"authentication"`
		Transaction         *string                `json:"transaction"`
		Capabilities        json.RawMessage        `json:"capabilities"`
	}
	if err := decodeJSON(data, &w, true); err != nil {
		return fmt.Errorf("invalid open payload: %w", err)
	}
	if w.Salt == nil || w.OpenSlot == nil || w.GracePeriodSeconds == nil {
		return fmt.Errorf("invalid open payload: missing field salt, openSlot or gracePeriodSeconds")
	}
	out := OpenPayload{
		Salt:                *w.Salt,
		GracePeriodSeconds:  *w.GracePeriodSeconds,
		IdleTimeoutSeconds:  w.IdleTimeoutSeconds,
		OpenSlot:            *w.OpenSlot,
		DistributionSplits:  w.DistributionSplits,
		AuthorizationPolicy: nullAsAbsent(w.AuthorizationPolicy),
		Authentication:      w.Authentication,
		Capabilities:        nullAsAbsent(w.Capabilities),
	}
	required := []struct {
		value *string
		dst   *string
		name  string
	}{
		{w.ChannelID, &out.ChannelID, "channelId"},
		{w.Payer, &out.Payer, "payer"},
		{w.Payee, &out.Payee, "payee"},
		{w.Mint, &out.Mint, "mint"},
		{w.AuthorizedSigner, &out.AuthorizedSigner, "authorizedSigner"},
		{w.DepositAmount, &out.DepositAmount, "depositAmount"},
		{w.Transaction, &out.Transaction, "transaction"},
	}
	for _, field := range required {
		value, err := requireString(field.value, field.name)
		if err != nil {
			return fmt.Errorf("invalid open payload: %w", err)
		}
		*field.dst = value
	}
	*p = out
	return nil
}

// nullAsAbsent maps a JSON null to an absent raw value.
func nullAsAbsent(raw json.RawMessage) json.RawMessage {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	return raw
}

// SessionID returns the channel the open funds.
func (p OpenPayload) SessionID() string { return p.ChannelID }

// DepositBaseUnits parses DepositAmount as base units.
func (p OpenPayload) DepositBaseUnits() (uint64, error) {
	return parseDecimalU64(p.DepositAmount, "deposit amount")
}

// VoucherPayload is the payload of the voucher action. ChannelID is the
// routing key; a server MUST reject the action when it differs from the
// signed voucher's channelId.
type VoucherPayload struct {
	ChannelID string        `json:"channelId"`
	Voucher   SignedVoucher `json:"voucher"`
}

// UnmarshalJSON requires both fields.
func (p *VoucherPayload) UnmarshalJSON(data []byte) error {
	var w struct {
		ChannelID *string        `json:"channelId"`
		Voucher   *SignedVoucher `json:"voucher"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return err
	}
	if w.ChannelID == nil || w.Voucher == nil {
		return fmt.Errorf("missing field channelId or voucher")
	}
	*p = VoucherPayload{ChannelID: *w.ChannelID, Voucher: *w.Voucher}
	return nil
}

// UsePayload is a billable request against an operator-signed channel.
type UsePayload struct {
	ChannelID      string                `json:"channelId"`
	Authentication SessionAuthentication `json:"authentication"`
}

// UnmarshalJSON requires both fields.
func (p *UsePayload) UnmarshalJSON(data []byte) error {
	var w struct {
		ChannelID      *string                `json:"channelId"`
		Authentication *SessionAuthentication `json:"authentication"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return err
	}
	if w.ChannelID == nil || w.Authentication == nil {
		return fmt.Errorf("missing field channelId or authentication")
	}
	*p = UsePayload{ChannelID: *w.ChannelID, Authentication: *w.Authentication}
	return nil
}

// TopUpPayload adds AdditionalAmount to an open channel's deposit; the
// server verifies, co-signs if sponsoring, and broadcasts Transaction.
type TopUpPayload struct {
	ChannelID        string `json:"channelId"`
	AdditionalAmount string `json:"additionalAmount"`
	Transaction      string `json:"transaction"`
}

// UnmarshalJSON requires every field.
func (p *TopUpPayload) UnmarshalJSON(data []byte) error {
	var w struct {
		ChannelID        *string `json:"channelId"`
		AdditionalAmount *string `json:"additionalAmount"`
		Transaction      *string `json:"transaction"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return err
	}
	if w.ChannelID == nil || w.AdditionalAmount == nil || w.Transaction == nil {
		return fmt.Errorf("missing field channelId, additionalAmount or transaction")
	}
	*p = TopUpPayload{ChannelID: *w.ChannelID, AdditionalAmount: *w.AdditionalAmount, Transaction: *w.Transaction}
	return nil
}

// ClosePayload requests cooperative close. A client-signed channel carries
// the final voucher; an operator-signed channel carries the payer proof.
type ClosePayload struct {
	ChannelID      string                 `json:"channelId"`
	Authentication *SessionAuthentication `json:"authentication,omitempty"`
	Voucher        *SignedVoucher         `json:"voucher,omitempty"`
}

// UnmarshalJSON requires channelId.
func (p *ClosePayload) UnmarshalJSON(data []byte) error {
	var w struct {
		ChannelID      *string                `json:"channelId"`
		Authentication *SessionAuthentication `json:"authentication"`
		Voucher        *SignedVoucher         `json:"voucher"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return err
	}
	if w.ChannelID == nil {
		return fmt.Errorf("missing field channelId")
	}
	*p = ClosePayload{ChannelID: *w.ChannelID, Authentication: w.Authentication, Voucher: w.Voucher}
	return nil
}

// ── Metering ──

// MeteringDirective is the server-issued metering directive attached to a
// delivered message or response.
//
// Clients treat this like an offset in a message log: once the message has
// been processed successfully, ack/commit signs a voucher for Amount and sends
// a CommitPayload back to the server.
type MeteringDirective struct {
	// DeliveryID is the server-generated idempotency key for this delivery.
	DeliveryID string `json:"deliveryId"`
	// SessionID is the channel/session ID this delivery belongs to.
	SessionID string `json:"sessionId"`
	// Amount owed for this delivery in base units.
	Amount string `json:"amount"`
	// Currency/asset identifier.
	Currency string `json:"currency"`
	// Sequence is the monotonic per-session delivery sequence.
	Sequence uint64 `json:"sequence"`
	// ExpiresAt is the Unix timestamp after which this directive should not
	// be committed.
	ExpiresAt int64 `json:"expiresAt"`
	// CommitURL is an optional commit endpoint hint for HTTP transports.
	CommitURL *string `json:"commitUrl,omitempty"`
	// Proof is optional server proof or opaque transport metadata.
	Proof *string `json:"proof,omitempty"`
}

// AmountBaseUnits parses Amount as base units.
func (d MeteringDirective) AmountBaseUnits() (uint64, error) {
	return parseDecimalU64(d.Amount, "metering amount")
}

// Settle returns the directive to commit once the stream reports its final
// usage. The usage must name this delivery and stay within the reserved
// amount, so an endpoint can never raise the charge past the reservation.
func (d MeteringDirective) Settle(usage MeteringUsage) (MeteringDirective, error) {
	if usage.DeliveryID != d.DeliveryID {
		return MeteringDirective{}, fmt.Errorf(
			"usage delivery %s does not match directive %s", usage.DeliveryID, d.DeliveryID)
	}
	reserved, err := d.AmountBaseUnits()
	if err != nil {
		return MeteringDirective{}, err
	}
	used, err := usage.AmountBaseUnits()
	if err != nil {
		return MeteringDirective{}, err
	}
	if used > reserved {
		return MeteringDirective{}, fmt.Errorf(
			"mpp.usage amount %d exceeds the reserved metering amount %d", used, reserved)
	}
	settled := d
	settled.Amount = strconv.FormatUint(used, 10)
	return settled, nil
}

// MeteringUsage is the final usage reported by a streaming response; Amount
// MUST NOT exceed the amount the original directive reserved.
type MeteringUsage struct {
	DeliveryID string `json:"deliveryId"`
	Amount     string `json:"amount"`
}

// AmountBaseUnits parses Amount as base units.
func (u MeteringUsage) AmountBaseUnits() (uint64, error) {
	return parseDecimalU64(u.Amount, "metering usage amount")
}

// MeteredEnvelope pairs a payload with the directive required to
// acknowledge it.
type MeteredEnvelope[T any] struct {
	Payload  T                 `json:"payload"`
	Metering MeteringDirective `json:"metering"`
}

// CommitPayload acknowledges a delivery with the voucher that pays for it.
type CommitPayload struct {
	DeliveryID string        `json:"deliveryId"`
	Voucher    SignedVoucher `json:"voucher"`
}

// CommitReceipt is the result returned after a delivery commit is accepted.
type CommitReceipt struct {
	DeliveryID string       `json:"deliveryId"`
	SessionID  string       `json:"sessionId"`
	Amount     string       `json:"amount"`
	Cumulative string       `json:"cumulative"`
	Status     CommitStatus `json:"status"`
}

// ── Vouchers ──

// VoucherSignatureType is the voucher signature algorithm; the session
// contract permits Ed25519 only.
type VoucherSignatureType string

// VoucherSignatureEd25519 is the only accepted signature type.
const VoucherSignatureEd25519 VoucherSignatureType = "ed25519"

// SignedVoucher authorizes cumulative payment up to Data.CumulativeAmount.
//
// Vouchers are cumulative: the server always uses the latest valid voucher it
// has received. The voucher content travels as "voucher" (mpp-specs e702dd8).
type SignedVoucher struct {
	Data          VoucherData          `json:"voucher"`
	Signer        string               `json:"signer"`
	Signature     string               `json:"signature"`
	SignatureType VoucherSignatureType `json:"signatureType"`
}

// UnmarshalJSON requires every field and the Ed25519 signature type.
func (v *SignedVoucher) UnmarshalJSON(data []byte) error {
	var w struct {
		Voucher       *VoucherData `json:"voucher"`
		Signer        *string      `json:"signer"`
		Signature     *string      `json:"signature"`
		SignatureType *string      `json:"signatureType"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return fmt.Errorf("invalid signed voucher: %w", err)
	}
	if w.Voucher == nil || w.Signer == nil || w.Signature == nil {
		return fmt.Errorf("invalid signed voucher: missing field voucher, signer or signature")
	}
	if w.SignatureType == nil || VoucherSignatureType(*w.SignatureType) != VoucherSignatureEd25519 {
		return fmt.Errorf("invalid signed voucher: signatureType must be %q", VoucherSignatureEd25519)
	}
	*v = SignedVoucher{Data: *w.Voucher, Signer: *w.Signer, Signature: *w.Signature, SignatureType: VoucherSignatureEd25519}
	return nil
}

// VoucherData is the canonical content of a voucher, signed by the voucher
// signer as the on-chain VoucherArgs layout.
type VoucherData struct {
	ChannelID        string `json:"channelId"`
	CumulativeAmount string `json:"cumulativeAmount"`
	// ExpiresAt is the Unix expiry; absent (nil) is never-expires and is
	// signed as 0.
	ExpiresAt *int64 `json:"expiresAt,omitempty"`
}

// UnmarshalJSON requires channelId and a string cumulativeAmount.
func (v *VoucherData) UnmarshalJSON(data []byte) error {
	var w struct {
		ChannelID        *string `json:"channelId"`
		CumulativeAmount *string `json:"cumulativeAmount"`
		ExpiresAt        *int64  `json:"expiresAt"`
	}
	if err := decodeJSON(data, &w, false); err != nil {
		return fmt.Errorf("invalid voucher data: %w", err)
	}
	if w.ChannelID == nil || w.CumulativeAmount == nil {
		return fmt.Errorf("invalid voucher data: missing field channelId or cumulativeAmount")
	}
	*v = VoucherData{ChannelID: *w.ChannelID, CumulativeAmount: *w.CumulativeAmount, ExpiresAt: w.ExpiresAt}
	return nil
}

// ExpiresAtOrZero returns the signed expiry: 0 when absent.
func (v VoucherData) ExpiresAtOrZero() int64 {
	if v.ExpiresAt == nil {
		return 0
	}
	return *v.ExpiresAt
}

// CumulativeBaseUnits parses CumulativeAmount as base units.
func (v VoucherData) CumulativeBaseUnits() (uint64, error) {
	return parseDecimalU64(v.CumulativeAmount, "voucher cumulative")
}

// MessageBytes serializes the voucher to the 50-byte payment-channels
// VoucherArgs bytes signed by Ed25519: magic [0x56, 0x01] || channelId(32) ||
// cumulativeAmount (LE u64) || expiresAt (LE i64). An omitted expiresAt is
// signed as 0, exactly as the wire would encode it.
func (v VoucherData) MessageBytes() ([]byte, error) {
	channelID, err := solana.PublicKeyFromBase58(v.ChannelID)
	if err != nil {
		return nil, fmt.Errorf("invalid channelId %q: %w", v.ChannelID, err)
	}
	cumulative, err := v.CumulativeBaseUnits()
	if err != nil {
		return nil, err
	}
	return paymentchannels.VoucherMessageBytes(channelID, cumulative, v.ExpiresAtOrZero())
}

// SignVoucher signs data with signer and returns the wire voucher.
func SignVoucher(data VoucherData, signer MessageSigner) (SignedVoucher, error) {
	message, err := data.MessageBytes()
	if err != nil {
		return SignedVoucher{}, err
	}
	signature, err := signer.Sign(message)
	if err != nil {
		return SignedVoucher{}, fmt.Errorf("sign voucher: %w", err)
	}
	return SignedVoucher{
		Data:          data,
		Signer:        signer.PublicKey().String(),
		Signature:     signature.String(),
		SignatureType: VoucherSignatureEd25519,
	}, nil
}
