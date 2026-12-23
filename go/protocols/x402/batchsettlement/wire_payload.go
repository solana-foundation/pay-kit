package batchsettlement

import (
	"encoding/json"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
)

// ChannelConfig is the channel configuration carried on every client
// payload. Every field is a channel-PDA seed or an immutable channel property.
type ChannelConfig struct {
	Payer              string
	PayerAuthorizer    string
	Receiver           string
	ReceiverAuthorizer *string
	Token              string
	WithdrawDelay      uint32
	Salt               string
	OpenSlot           uint64
	VoucherSigner      *string
}

func parseChannelConfig(value any) (ChannelConfig, error) {
	o, err := asObject(value, "channelConfig")
	if err != nil {
		return ChannelConfig{}, err
	}
	var c ChannelConfig
	for _, field := range []struct {
		key string
		out *string
	}{{"payer", &c.Payer}, {"payerAuthorizer", &c.PayerAuthorizer}, {"receiver", &c.Receiver}, {"token", &c.Token}, {"salt", &c.Salt}} {
		if *field.out, err = o.str(field.key); err != nil {
			return c, err
		}
	}
	if c.ReceiverAuthorizer, err = o.optStr("receiverAuthorizer"); err != nil {
		return c, err
	}
	if c.WithdrawDelay, err = o.u32("withdrawDelay"); err != nil {
		return c, err
	}
	if c.OpenSlot, err = o.u64("openSlot"); err != nil {
		return c, err
	}
	c.VoucherSigner, err = o.optStr("voucherSigner")
	return c, err
}

func (c ChannelConfig) toMap() map[string]any {
	out := map[string]any{
		"payer": c.Payer, "payerAuthorizer": c.PayerAuthorizer, "receiver": c.Receiver, "token": c.Token,
		"withdrawDelay": c.WithdrawDelay, "salt": c.Salt, "openSlot": c.OpenSlot,
	}
	put(out, "receiverAuthorizer", c.ReceiverAuthorizer)
	put(out, "voucherSigner", c.VoucherSigner)
	return out
}

// SaltValue is the channel salt as a u64.
func (c ChannelConfig) SaltValue() (uint64, error) { return ParseAmount(c.Salt, "channelConfig.salt") }

// MarshalJSON encodes the configuration in its wire form.
func (c ChannelConfig) MarshalJSON() ([]byte, error) { return json.Marshal(c.toMap()) }

// UnmarshalJSON parses the configuration strictly.
func (c *ChannelConfig) UnmarshalJSON(data []byte) error {
	value, err := decodeValue(data)
	if err != nil {
		return err
	}
	parsed, err := parseChannelConfig(value)
	if err != nil {
		return err
	}
	*c = parsed
	return nil
}

// Voucher is a signed cumulative voucher: the offchain authorization for
// one request.
type Voucher struct {
	ChannelID          string
	MaxClaimableAmount string
	ExpiresAt          int64
	Signature          string
}

func parseVoucher(value any) (Voucher, error) {
	o, err := asObject(value, "voucher")
	if err != nil {
		return Voucher{}, err
	}
	var v Voucher
	if v.ChannelID, err = o.str("channelId"); err != nil {
		return v, err
	}
	if v.MaxClaimableAmount, err = o.str("maxClaimableAmount"); err != nil {
		return v, err
	}
	if v.ExpiresAt, err = o.i64("expiresAt"); err != nil {
		return v, err
	}
	v.Signature, err = o.str("signature")
	return v, err
}

func (v Voucher) toMap() map[string]any {
	return map[string]any{
		"channelId": v.ChannelID, "maxClaimableAmount": v.MaxClaimableAmount, "expiresAt": v.ExpiresAt, "signature": v.Signature,
	}
}

// MaxClaimable is the cumulative the voucher authorizes.
func (v Voucher) MaxClaimable() (uint64, error) {
	return ParseAmount(v.MaxClaimableAmount, "voucher.maxClaimableAmount")
}

// Authorization is the expiring payer proof of server mode (spec §4.2).
type Authorization struct {
	Type             string
	ChannelID        string
	Payer            string
	RequestID        string
	AuthorizedAmount string
	ExpiresAt        int64
	Signature        string
}

func parseAuthorization(value any) (Authorization, error) {
	o, err := asObject(value, "authorization")
	if err != nil {
		return Authorization{}, err
	}
	var a Authorization
	for _, field := range []struct {
		key string
		out *string
	}{{"type", &a.Type}, {"channelId", &a.ChannelID}, {"payer", &a.Payer}, {"requestId", &a.RequestID}, {"authorizedAmount", &a.AuthorizedAmount}} {
		if *field.out, err = o.str(field.key); err != nil {
			return a, err
		}
	}
	if a.ExpiresAt, err = o.i64("expiresAt"); err != nil {
		return a, err
	}
	a.Signature, err = o.str("signature")
	return a, err
}

func (a Authorization) toMap() map[string]any {
	return map[string]any{
		"type": a.Type, "channelId": a.ChannelID, "payer": a.Payer, "requestId": a.RequestID,
		"authorizedAmount": a.AuthorizedAmount, "expiresAt": a.ExpiresAt, "signature": a.Signature,
	}
}

// CloseAuthorization is the receiver authorizer's signature binding one
// exact cooperative close.
type CloseAuthorization struct {
	ValidBefore int64
	Signature   string
}

func parseCloseAuthorization(value any) (CloseAuthorization, error) {
	o, err := asObject(value, "closeAuthorization")
	if err != nil {
		return CloseAuthorization{}, err
	}
	var c CloseAuthorization
	if c.ValidBefore, err = o.i64("validBefore"); err != nil {
		return c, err
	}
	c.Signature, err = o.str("signature")
	return c, err
}

func (c CloseAuthorization) toMap() map[string]any {
	return map[string]any{"validBefore": c.ValidBefore, "signature": c.Signature}
}

// Deposit is the escrow funding carried on a deposit payload.
type Deposit struct {
	Amount      string
	Transaction string
}

func parseDeposit(value any) (Deposit, error) {
	o, err := asObject(value, "deposit")
	if err != nil {
		return Deposit{}, err
	}
	var d Deposit
	if d.Amount, err = o.str("amount"); err != nil {
		return d, err
	}
	d.Transaction, err = o.str("transaction")
	return d, err
}

func (d Deposit) toMap() map[string]any {
	return map[string]any{"amount": d.Amount, "transaction": d.Transaction}
}

// AmountUnits is the deposit in atomic units.
func (d Deposit) AmountUnits() (uint64, error) { return ParseAmount(d.Amount, "deposit.amount") }

// PayloadType is the tagged-union discriminator of a client payload.
type PayloadType string

// The client payload variants.
const (
	// PayloadDeposit opens or tops up a channel, plus this request's voucher.
	PayloadDeposit PayloadType = "deposit"
	// PayloadVoucher is the steady-state per-request voucher.
	PayloadVoucher PayloadType = "voucher"
	// PayloadAuthorization is the server-mode payer proof.
	PayloadAuthorization PayloadType = "authorization"
	// PayloadRefund closes the channel and returns the unused escrow.
	PayloadRefund PayloadType = "refund"
)

// Payload is the client authorization in PAYMENT-SIGNATURE.payload.
type Payload struct {
	Type          PayloadType
	ChannelConfig ChannelConfig
	Voucher       *Voucher
	Deposit       *Deposit
	Authorization *Authorization
	// Transaction is refund only: a payer-signed request_close (retry after
	// the receiver binding was unavailable).
	Transaction *string
	// CloseAuthorization is refund only: added by the server before
	// forwarding; never client-authored.
	CloseAuthorization *CloseAuthorization
	// Amount is refund only: a partial-refund amount, which this scheme refuses.
	Amount *string
}

func parsePayload(value any) (Payload, error) {
	o, err := asObject(value, "payload")
	if err != nil {
		return Payload{}, err
	}
	kind, err := o.str("type")
	if err != nil {
		return Payload{}, err
	}
	rawConfig, err := o.required("channelConfig")
	if err != nil {
		return Payload{}, err
	}
	config, err := parseChannelConfig(rawConfig)
	if err != nil {
		return Payload{}, err
	}
	p := Payload{Type: PayloadType(kind), ChannelConfig: config}
	switch p.Type {
	case PayloadDeposit:
		return p, parseDepositVariant(o, &p)
	case PayloadVoucher:
		raw, err := o.required("voucher")
		if err != nil {
			return p, err
		}
		voucher, err := parseVoucher(raw)
		p.Voucher = &voucher
		return p, err
	case PayloadAuthorization:
		raw, err := o.required("authorization")
		if err != nil {
			return p, err
		}
		authorization, err := parseAuthorization(raw)
		p.Authorization = &authorization
		return p, err
	case PayloadRefund:
		return p, parseRefundVariant(o, &p)
	default:
		return p, wireErr("unknown variant `%s`, expected one of `deposit`, `voucher`, `authorization`, `refund`", kind)
	}
}

func parseDepositVariant(o object, p *Payload) error {
	var err error
	if p.Voucher, err = optObject(o, "voucher", parseVoucher); err != nil {
		return err
	}
	raw, err := o.required("deposit")
	if err != nil {
		return err
	}
	deposit, err := parseDeposit(raw)
	if err != nil {
		return err
	}
	p.Deposit = &deposit
	p.Authorization, err = optObject(o, "authorization", parseAuthorization)
	return err
}

func parseRefundVariant(o object, p *Payload) error {
	var err error
	if p.Voucher, err = optObject(o, "voucher", parseVoucher); err != nil {
		return err
	}
	if p.Authorization, err = optObject(o, "authorization", parseAuthorization); err != nil {
		return err
	}
	if p.Voucher == nil && p.Authorization == nil {
		return fail(CodePayloadType, "a refund carries the accepted voucher in client mode or the payer "+
			"authorization in server mode, and this one carries neither")
	}
	if p.Voucher != nil && p.Authorization != nil {
		return fail(CodePayloadType, "a refund carries a voucher (client mode) or an authorization (server mode), not both")
	}
	if p.Transaction, err = o.optStr("transaction"); err != nil {
		return err
	}
	if p.CloseAuthorization, err = optObject(o, "closeAuthorization", parseCloseAuthorization); err != nil {
		return err
	}
	p.Amount, err = o.optStr("amount")
	return err
}

func (p Payload) toMap() map[string]any {
	out := map[string]any{"type": string(p.Type), "channelConfig": p.ChannelConfig.toMap()}
	if p.Voucher != nil {
		out["voucher"] = p.Voucher.toMap()
	}
	if p.Deposit != nil {
		out["deposit"] = p.Deposit.toMap()
	}
	if p.Authorization != nil {
		out["authorization"] = p.Authorization.toMap()
	}
	put(out, "transaction", p.Transaction)
	if p.CloseAuthorization != nil {
		out["closeAuthorization"] = p.CloseAuthorization.toMap()
	}
	put(out, "amount", p.Amount)
	return out
}

// PaymentPayload is the PAYMENT-SIGNATURE envelope of a batch-settlement payment.
type PaymentPayload struct {
	X402Version uint64
	Accepted    Requirements
	Payload     Payload
}

func parsePaymentPayload(value any) (PaymentPayload, error) {
	o, err := asObject(value, "paymentPayload")
	if err != nil {
		return PaymentPayload{}, err
	}
	var p PaymentPayload
	if p.X402Version, err = o.u64("x402Version"); err != nil {
		return p, err
	}
	rawAccepted, err := o.required("accepted")
	if err != nil {
		return p, err
	}
	if p.Accepted, err = parseRequirements(rawAccepted); err != nil {
		return p, err
	}
	rawPayload, err := o.required("payload")
	if err != nil {
		return p, err
	}
	p.Payload, err = parsePayload(rawPayload)
	return p, err
}

func (p PaymentPayload) toMap() map[string]any {
	return map[string]any{"x402Version": p.X402Version, "accepted": p.Accepted.toMap(), "payload": p.Payload.toMap()}
}

// MarshalJSON encodes the envelope in its wire form.
func (p PaymentPayload) MarshalJSON() ([]byte, error) { return json.Marshal(p.toMap()) }

// UnmarshalJSON parses the envelope strictly.
func (p *PaymentPayload) UnmarshalJSON(data []byte) error {
	value, err := decodeValue(data)
	if err != nil {
		return err
	}
	parsed, err := parsePaymentPayload(value)
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

// sizedBatch parses a redemption batch of 1 through maximum entries.
func sizedBatch[T any](value any, key string, parse func(any) (T, error), maximum int) ([]T, error) {
	entries, ok := value.([]any)
	if !ok {
		return nil, wireErr("%s must be an array", key)
	}
	if len(entries) < 1 || len(entries) > maximum {
		return nil, wireErr("a redemption batch must carry 1 through %d entries, got %d", maximum, len(entries))
	}
	out := make([]T, 0, len(entries))
	for _, entry := range entries {
		parsed, err := parse(entry)
		if err != nil {
			return nil, err
		}
		out = append(out, parsed)
	}
	return out, nil
}

// MessageBytes is the 50-byte payment-channels voucher message the
// signature covers.
func (v Voucher) MessageBytes() ([]byte, error) {
	channel, err := ParsePubkey(v.ChannelID)
	if err != nil {
		return nil, err
	}
	maxClaimable, err := v.MaxClaimable()
	if err != nil {
		return nil, err
	}
	return paymentchannels.VoucherMessageBytes(channel, maxClaimable, v.ExpiresAt)
}
