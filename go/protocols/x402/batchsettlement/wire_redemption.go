package batchsettlement

import (
	"fmt"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

// VoucherClaim is one channel in a claim batch.
type VoucherClaim struct {
	ChannelID     string
	ChannelConfig ChannelConfig
	Voucher       Voucher
}

func parseVoucherClaim(value any) (VoucherClaim, error) {
	o, err := asObject(value, "claim")
	if err != nil {
		return VoucherClaim{}, err
	}
	var c VoucherClaim
	if c.ChannelID, err = o.str("channelId"); err != nil {
		return c, err
	}
	rawConfig, err := o.required("channelConfig")
	if err != nil {
		return c, err
	}
	if c.ChannelConfig, err = parseChannelConfig(rawConfig); err != nil {
		return c, err
	}
	rawVoucher, err := o.required("voucher")
	if err != nil {
		return c, err
	}
	c.Voucher, err = parseVoucher(rawVoucher)
	return c, err
}

func (c VoucherClaim) toMap() map[string]any {
	return map[string]any{"channelId": c.ChannelID, "channelConfig": c.ChannelConfig.toMap(), "voucher": c.Voucher.toMap()}
}

// SettleChannel is one channel in a settle batch.
type SettleChannel struct {
	ChannelID     string
	ChannelConfig ChannelConfig
}

func parseSettleChannel(value any) (SettleChannel, error) {
	o, err := asObject(value, "channel")
	if err != nil {
		return SettleChannel{}, err
	}
	var c SettleChannel
	if c.ChannelID, err = o.str("channelId"); err != nil {
		return c, err
	}
	rawConfig, err := o.required("channelConfig")
	if err != nil {
		return c, err
	}
	c.ChannelConfig, err = parseChannelConfig(rawConfig)
	return c, err
}

func (c SettleChannel) toMap() map[string]any {
	return map[string]any{"channelId": c.ChannelID, "channelConfig": c.ChannelConfig.toMap()}
}

// Redemption is a server-authored claim, settle or seal payload.
type Redemption interface {
	redemptionMap() map[string]any
}

// Claim redeems 1 through V1MaxClaimChannels vouchers (program settle).
type Claim struct{ Claims []VoucherClaim }

// Settle pays out 1 through V1MaxSettleChannels channels (program distribute).
type Settle struct{ Channels []SettleChannel }

// Seal finalizes a Closing channel with the latest voucher.
type Seal struct {
	ChannelID          string
	ChannelConfig      ChannelConfig
	Voucher            Voucher
	CloseAuthorization *CloseAuthorization
}

func (c Claim) redemptionMap() map[string]any {
	claims := make([]any, len(c.Claims))
	for i, entry := range c.Claims {
		claims[i] = entry.toMap()
	}
	return map[string]any{"type": "claim", "claims": claims}
}

func (s Settle) redemptionMap() map[string]any {
	channels := make([]any, len(s.Channels))
	for i, entry := range s.Channels {
		channels[i] = entry.toMap()
	}
	return map[string]any{"type": "settle", "channels": channels}
}

func (s Seal) redemptionMap() map[string]any {
	out := map[string]any{
		"type": "seal", "channelId": s.ChannelID, "channelConfig": s.ChannelConfig.toMap(), "voucher": s.Voucher.toMap(),
	}
	if s.CloseAuthorization != nil {
		out["closeAuthorization"] = s.CloseAuthorization.toMap()
	}
	return out
}

func parseRedemption(value any) (Redemption, error) {
	o, err := asObject(value, "redemption")
	if err != nil {
		return nil, err
	}
	kind, err := o.str("type")
	if err != nil {
		return nil, err
	}
	switch kind {
	case "claim":
		raw, err := o.required("claims")
		if err != nil {
			return nil, err
		}
		claims, err := sizedBatch(raw, "claims", parseVoucherClaim, V1MaxClaimChannels)
		return Claim{Claims: claims}, err
	case "settle":
		raw, err := o.required("channels")
		if err != nil {
			return nil, err
		}
		channels, err := sizedBatch(raw, "channels", parseSettleChannel, V1MaxSettleChannels)
		return Settle{Channels: channels}, err
	case "seal":
		claim, err := parseVoucherClaim(value)
		if err != nil {
			return nil, err
		}
		seal := Seal{ChannelID: claim.ChannelID, ChannelConfig: claim.ChannelConfig, Voucher: claim.Voucher}
		seal.CloseAuthorization, err = optObject(o, "closeAuthorization", parseCloseAuthorization)
		return seal, err
	default:
		return nil, wireErr("unknown variant `%s`, expected one of `claim`, `settle`, `seal`", kind)
	}
}

// SettlementExtra is the scheme fields nested under SettlementResponse.extra.
type SettlementExtra struct {
	CommitmentID  *string
	ChargedAmount *string
	ChannelState  *ChannelStateSnapshot
	Voucher       *Voucher
}

func parseSettlementExtra(value any) (SettlementExtra, error) {
	o, err := asObject(value, "extra")
	if err != nil {
		return SettlementExtra{}, err
	}
	var e SettlementExtra
	if e.CommitmentID, err = o.optStr("commitmentId"); err != nil {
		return e, err
	}
	if e.ChargedAmount, err = o.optStr("chargedAmount"); err != nil {
		return e, err
	}
	if e.ChannelState, err = optObject(o, "channelState", parseChannelState); err != nil {
		return e, err
	}
	e.Voucher, err = optObject(o, "voucher", parseVoucher)
	return e, err
}

func (e SettlementExtra) toMap() map[string]any {
	out := map[string]any{}
	put(out, "commitmentId", e.CommitmentID)
	put(out, "chargedAmount", e.ChargedAmount)
	if e.ChannelState != nil {
		out["channelState"] = e.ChannelState.toMap()
	}
	if e.Voucher != nil {
		out["voucher"] = e.Voucher.toMap()
	}
	return out
}

// SettlementResponse is the PAYMENT-RESPONSE settlement result.
type SettlementResponse struct {
	Success     bool
	ErrorReason *string
	Payer       *string
	Transaction string
	Network     string
	Amount      string
	Extra       *SettlementExtra
}

func parseSettlementResponse(value any) (SettlementResponse, error) {
	o, err := asObject(value, "settlementResponse")
	if err != nil {
		return SettlementResponse{}, err
	}
	var r SettlementResponse
	if r.Success, err = o.boolean("success"); err != nil {
		return r, err
	}
	if r.ErrorReason, err = o.optStr("errorReason"); err != nil {
		return r, err
	}
	if r.Payer, err = o.optStr("payer"); err != nil {
		return r, err
	}
	if r.Transaction, err = o.str("transaction"); err != nil {
		return r, err
	}
	if r.Network, err = o.str("network"); err != nil {
		return r, err
	}
	amount, err := o.optStr("amount")
	if err != nil {
		return r, err
	}
	if amount != nil {
		r.Amount = *amount
	}
	r.Extra, err = optObject(o, "extra", parseSettlementExtra)
	return r, err
}

func (r SettlementResponse) toMap() map[string]any {
	out := map[string]any{"success": r.Success, "transaction": r.Transaction, "network": r.Network, "amount": r.Amount}
	put(out, "errorReason", r.ErrorReason)
	put(out, "payer", r.Payer)
	if r.Extra != nil {
		out["extra"] = r.Extra.toMap()
	}
	return out
}

// WireShape names a batch-settlement wire object.
type WireShape string

// The wire shapes WireRoundTrip parses.
const (
	ShapeRequirements       WireShape = "requirements"
	ShapePaymentPayload     WireShape = "paymentPayload"
	ShapePayload            WireShape = "payload"
	ShapeRedemption         WireShape = "redemption"
	ShapeSettlementResponse WireShape = "settlementResponse"
	ShapePaymentRequired    WireShape = "paymentRequired"
)

// ParseWireShape maps a shape name onto a WireShape.
func ParseWireShape(name string) (WireShape, error) {
	switch shape := WireShape(name); shape {
	case ShapeRequirements, ShapePaymentPayload, ShapePayload, ShapeRedemption, ShapeSettlementResponse, ShapePaymentRequired:
		return shape, nil
	default:
		return "", fmt.Errorf("unknown batch-settlement wire shape %q", name)
	}
}

// WireRoundTrip parses raw JSON as shape and returns its canonical (JCS)
// re-encoding: unknown fields dropped, absent or null optionals omitted.
func WireRoundTrip(shape WireShape, raw []byte) ([]byte, error) {
	value, err := decodeValue(raw)
	if err != nil {
		return nil, err
	}
	encoded, err := reencode(shape, value)
	if err != nil {
		return nil, err
	}
	canonical, err := wire.NewBase64URLJSONValue(encoded)
	if err != nil {
		return nil, err
	}
	return wire.Base64URLDecode(canonical.Raw())
}

func reencode(shape WireShape, value any) (map[string]any, error) {
	switch shape {
	case ShapeRequirements:
		r, err := parseRequirements(value)
		return r.toMap(), err
	case ShapePaymentPayload:
		p, err := parsePaymentPayload(value)
		return p.toMap(), err
	case ShapePayload:
		p, err := parsePayload(value)
		return p.toMap(), err
	case ShapeRedemption:
		r, err := parseRedemption(value)
		if err != nil {
			return nil, err
		}
		return r.redemptionMap(), nil
	case ShapeSettlementResponse:
		r, err := parseSettlementResponse(value)
		return r.toMap(), err
	case ShapePaymentRequired:
		e, err := parseRequiredEnvelope(value)
		return e.toMap(), err
	default:
		return nil, fmt.Errorf("unknown batch-settlement wire shape %q", shape)
	}
}
