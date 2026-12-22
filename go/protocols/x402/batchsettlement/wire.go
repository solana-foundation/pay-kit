package batchsettlement

import (
	"encoding/json"

	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// Scheme constants (spec §4).
const (
	// Scheme is the batch-settlement scheme identifier.
	Scheme = "batch-settlement"
	// PaymentFlowAuthorization is the only payment flow this scheme resolves to.
	PaymentFlowAuthorization = "authorization"
	// MinWithdrawDelaySeconds is the minimum forced-close grace period (15 minutes).
	MinWithdrawDelaySeconds uint32 = 900
	// MaxWithdrawDelaySeconds is the maximum forced-close grace period (30 days).
	MaxWithdrawDelaySeconds uint32 = 2_592_000
	// MaxClaimsPerBatch is the channels per claim or settle when no capacity
	// is advertised (and per legacy or version-0 redemption).
	MaxClaimsPerBatch = 4
	// V1MaxClaimChannels is the Ed25519 + settle pairs that fit one version-1 redemption.
	V1MaxClaimChannels = 18
	// V1MaxSettleChannels is the distribute instructions that fit one version-1 redemption.
	V1MaxSettleChannels = 13
	// VoucherExpiresAt is the only voucher expiry this scheme permits.
	VoucherExpiresAt int64 = 0
	// X402Version is the only x402 protocol version this scheme speaks.
	X402Version uint64 = 2
)

// ResourceInfo is x402 v2 resource metadata.
type ResourceInfo struct {
	URL         string
	Description *string
	MimeType    *string
}

func parseResourceInfo(value any) (ResourceInfo, error) {
	o, err := asObject(value, "resource")
	if err != nil {
		return ResourceInfo{}, err
	}
	var r ResourceInfo
	if r.URL, err = o.str("url"); err != nil {
		return r, err
	}
	if r.Description, err = o.optStr("description"); err != nil {
		return r, err
	}
	r.MimeType, err = o.optStr("mimeType")
	return r, err
}

func (r ResourceInfo) toMap() map[string]any {
	out := map[string]any{"url": r.URL}
	put(out, "description", r.Description)
	put(out, "mimeType", r.MimeType)
	return out
}

// ChannelStateSnapshot is the onchain channel snapshot in settlement
// responses and corrective challenges.
type ChannelStateSnapshot struct {
	ChannelID               string
	Balance                 string
	TotalClaimed            string
	WithdrawRequestedAt     int64
	ChargedCumulativeAmount *string
}

func parseChannelState(value any) (ChannelStateSnapshot, error) {
	o, err := asObject(value, "channelState")
	if err != nil {
		return ChannelStateSnapshot{}, err
	}
	var s ChannelStateSnapshot
	if s.ChannelID, err = o.str("channelId"); err != nil {
		return s, err
	}
	if s.Balance, err = o.str("balance"); err != nil {
		return s, err
	}
	if s.TotalClaimed, err = o.str("totalClaimed"); err != nil {
		return s, err
	}
	if s.WithdrawRequestedAt, err = o.i64("withdrawRequestedAt"); err != nil {
		return s, err
	}
	s.ChargedCumulativeAmount, err = o.optStr("chargedCumulativeAmount")
	return s, err
}

func (s ChannelStateSnapshot) toMap() map[string]any {
	out := map[string]any{
		"channelId": s.ChannelID, "balance": s.Balance, "totalClaimed": s.TotalClaimed,
		"withdrawRequestedAt": s.WithdrawRequestedAt,
	}
	put(out, "chargedCumulativeAmount", s.ChargedCumulativeAmount)
	return out
}

// VoucherState is the signed voucher proof a corrective 402 carries.
type VoucherState struct {
	SignedMaxClaimable string
	ExpiresAt          int64
	Signature          string
}

func parseVoucherState(value any) (VoucherState, error) {
	o, err := asObject(value, "voucherState")
	if err != nil {
		return VoucherState{}, err
	}
	var s VoucherState
	if s.SignedMaxClaimable, err = o.str("signedMaxClaimable"); err != nil {
		return s, err
	}
	if s.ExpiresAt, err = o.i64("expiresAt"); err != nil {
		return s, err
	}
	s.Signature, err = o.str("signature")
	return s, err
}

func (s VoucherState) toMap() map[string]any {
	return map[string]any{"signedMaxClaimable": s.SignedMaxClaimable, "expiresAt": s.ExpiresAt, "signature": s.Signature}
}

// Extra is the extra object of a batch-settlement requirement. The
// payment-channels program id is deliberately absent: it is a network
// constant, never negotiated from a server-provided field.
type Extra struct {
	PaymentFlow *string
	FeePayer    string
	// TransactionVersions is nil when the field is absent ([0] accepted).
	TransactionVersions *[]txv1.Version
	ReceiverAuthorizer  *string
	WithdrawDelay       uint32
	TokenProgram        string
	Memo                *string
	RecentBlockhash     *string
	RecentSlot          *uint64
	MinDeposit          *string
	VoucherSigner       *string
	Operator            *string
	MaxIdleSecs         *uint64
	MaxClaimChannels    *uint32
	MaxSettleChannels   *uint32
	ChannelState        *ChannelStateSnapshot
	VoucherState        *VoucherState
}

// AcceptedVersions is the set of transaction versions the requirement accepts.
func (e Extra) AcceptedVersions() []txv1.Version {
	if e.TransactionVersions == nil {
		return txv1.AcceptedVersions(nil, false)
	}
	return txv1.AcceptedVersions(*e.TransactionVersions, true)
}

func parseExtra(value any) (Extra, error) {
	o, err := asObject(value, "extra")
	if err != nil {
		return Extra{}, err
	}
	var e Extra
	if e.PaymentFlow, err = o.optStr("paymentFlow"); err != nil {
		return e, err
	}
	if e.FeePayer, err = o.str("feePayer"); err != nil {
		return e, err
	}
	if raw, ok := o.get("transactionVersions"); ok {
		versions, err := transactionVersions(raw)
		if err != nil {
			return e, err
		}
		e.TransactionVersions = &versions
	}
	if e.ReceiverAuthorizer, err = o.optStr("receiverAuthorizer"); err != nil {
		return e, err
	}
	rawDelay, err := o.required("withdrawDelay")
	if err != nil {
		return e, err
	}
	if e.WithdrawDelay, err = withdrawDelay(rawDelay); err != nil {
		return e, err
	}
	if e.TokenProgram, err = o.str("tokenProgram"); err != nil {
		return e, err
	}
	return e, parseExtraOptionals(o, &e)
}

func parseExtraOptionals(o object, e *Extra) error {
	var err error
	for _, field := range []struct {
		key string
		out **string
	}{
		{"memo", &e.Memo}, {"recentBlockhash", &e.RecentBlockhash}, {"minDeposit", &e.MinDeposit},
		{"voucherSigner", &e.VoucherSigner}, {"operator", &e.Operator},
	} {
		if *field.out, err = o.optStr(field.key); err != nil {
			return err
		}
	}
	if e.RecentSlot, err = o.optU64("recentSlot"); err != nil {
		return err
	}
	if e.MaxIdleSecs, err = o.optU64("maxIdleSecs"); err != nil {
		return err
	}
	if e.MaxClaimChannels, err = o.optU32("maxClaimChannels"); err != nil {
		return err
	}
	if e.MaxSettleChannels, err = o.optU32("maxSettleChannels"); err != nil {
		return err
	}
	if e.ChannelState, err = optObject(o, "channelState", parseChannelState); err != nil {
		return err
	}
	e.VoucherState, err = optObject(o, "voucherState", parseVoucherState)
	return err
}

func (e Extra) toMap() map[string]any {
	out := map[string]any{"feePayer": e.FeePayer, "withdrawDelay": e.WithdrawDelay, "tokenProgram": e.TokenProgram}
	put(out, "paymentFlow", e.PaymentFlow)
	if e.TransactionVersions != nil {
		versions := make([]any, len(*e.TransactionVersions))
		for i, v := range *e.TransactionVersions {
			versions[i] = uint8(v)
		}
		out["transactionVersions"] = versions
	}
	put(out, "receiverAuthorizer", e.ReceiverAuthorizer)
	put(out, "memo", e.Memo)
	put(out, "recentBlockhash", e.RecentBlockhash)
	put(out, "recentSlot", e.RecentSlot)
	put(out, "minDeposit", e.MinDeposit)
	put(out, "voucherSigner", e.VoucherSigner)
	put(out, "operator", e.Operator)
	put(out, "maxIdleSecs", e.MaxIdleSecs)
	put(out, "maxClaimChannels", e.MaxClaimChannels)
	put(out, "maxSettleChannels", e.MaxSettleChannels)
	if e.ChannelState != nil {
		out["channelState"] = e.ChannelState.toMap()
	}
	if e.VoucherState != nil {
		out["voucherState"] = e.VoucherState.toMap()
	}
	return out
}

// Requirements is one accepts[] entry of a batch-settlement 402.
type Requirements struct {
	Scheme            string
	Network           string
	Amount            string
	Asset             string
	PayTo             string
	MaxTimeoutSeconds uint64
	Extra             Extra
}

func parseRequirements(value any) (Requirements, error) {
	o, err := asObject(value, "requirements")
	if err != nil {
		return Requirements{}, err
	}
	r := Requirements{Scheme: Scheme}
	if raw, ok := o.get("scheme"); ok {
		scheme, isString := raw.(string)
		if !isString {
			return r, wireErr("requirements.scheme must be a string")
		}
		r.Scheme = scheme
	}
	for _, field := range []struct {
		key string
		out *string
	}{{"network", &r.Network}, {"amount", &r.Amount}, {"asset", &r.Asset}, {"payTo", &r.PayTo}} {
		if *field.out, err = o.str(field.key); err != nil {
			return r, err
		}
	}
	if r.MaxTimeoutSeconds, err = o.u64("maxTimeoutSeconds"); err != nil {
		return r, err
	}
	rawExtra, err := o.required("extra")
	if err != nil {
		return r, err
	}
	r.Extra, err = parseExtra(rawExtra)
	return r, err
}

func (r Requirements) toMap() map[string]any {
	return map[string]any{
		"scheme": r.Scheme, "network": r.Network, "amount": r.Amount, "asset": r.Asset,
		"payTo": r.PayTo, "maxTimeoutSeconds": r.MaxTimeoutSeconds, "extra": r.Extra.toMap(),
	}
}

// AmountUnits is the per-request price in atomic units.
func (r Requirements) AmountUnits() (uint64, error) { return ParseAmount(r.Amount, "amount") }

// MarshalJSON encodes the requirement in its wire form.
func (r Requirements) MarshalJSON() ([]byte, error) { return json.Marshal(r.toMap()) }

// UnmarshalJSON parses the requirement strictly.
func (r *Requirements) UnmarshalJSON(data []byte) error {
	value, err := decodeValue(data)
	if err != nil {
		return err
	}
	parsed, err := parseRequirements(value)
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// RequiredEnvelope is the PAYMENT-REQUIRED envelope of a batch-settlement challenge.
type RequiredEnvelope struct {
	X402Version uint64
	Resource    *ResourceInfo
	Accepts     []Requirements
	Error       *string
}

func parseRequiredEnvelope(value any) (RequiredEnvelope, error) {
	o, err := asObject(value, "paymentRequired")
	if err != nil {
		return RequiredEnvelope{}, err
	}
	var e RequiredEnvelope
	if e.X402Version, err = o.u64("x402Version"); err != nil {
		return e, err
	}
	if e.Resource, err = optObject(o, "resource", parseResourceInfo); err != nil {
		return e, err
	}
	if raw, ok := o.get("accepts"); ok {
		entries, isArray := raw.([]any)
		if !isArray {
			return e, wireErr("paymentRequired.accepts must be an array")
		}
		for _, entry := range entries {
			requirement, err := parseRequirements(entry)
			if err != nil {
				return e, err
			}
			e.Accepts = append(e.Accepts, requirement)
		}
	}
	e.Error, err = o.optStr("error")
	return e, err
}

func (e RequiredEnvelope) toMap() map[string]any {
	accepts := make([]any, len(e.Accepts))
	for i, entry := range e.Accepts {
		accepts[i] = entry.toMap()
	}
	out := map[string]any{"x402Version": e.X402Version, "accepts": accepts}
	if e.Resource != nil {
		out["resource"] = e.Resource.toMap()
	}
	put(out, "error", e.Error)
	return out
}

// MarshalJSON encodes the envelope in its wire form.
func (e RequiredEnvelope) MarshalJSON() ([]byte, error) { return json.Marshal(e.toMap()) }

// UnmarshalJSON parses the envelope strictly.
func (e *RequiredEnvelope) UnmarshalJSON(data []byte) error {
	value, err := decodeValue(data)
	if err != nil {
		return err
	}
	parsed, err := parseRequiredEnvelope(value)
	if err != nil {
		return err
	}
	*e = parsed
	return nil
}
