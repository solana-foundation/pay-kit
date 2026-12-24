// Client-side session intent implementation (draft-solana-session-00).
//
// ActiveSession tracks an open payment channel and signs cumulative vouchers
// for each metered API call. Vouchers are Ed25519-signed over the on-chain
// voucher layout of the payment-channels program, so the bytes the server
// verifies on the HTTP credential are the bytes the on-chain settle
// instruction consumes.
//
// The challenge-driven open layer (payment_channels.go) derives the channel
// from the session request and builds the payer-signed open transaction the
// server verifies, co-signs when it sponsors fees, and broadcasts.
// Client-signed channels then send cumulative vouchers; operator-signed
// channels send `use` actions carrying the payer's reusable proof.
package client

import (
	"fmt"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// VoucherSigner signs the 50-byte voucher preimage with the session key. It
// is the Ed25519 message-signing surface shared with the charge client
// (solanatx.Signer), so memory signers, hardware wallets and KMS backends
// all work unchanged.
type VoucherSigner = solanatx.Signer

// ActiveSession tracks the client-side state of an active payment session.
//
// It holds the session signing key and advances the cumulative watermark
// with each recorded voucher. Vouchers are cumulative high-water marks: each
// one must strictly exceed the previous.
//
// ActiveSession is not safe for concurrent use; serialize access from one
// goroutine or guard it with a mutex.
type ActiveSession struct {
	// channelID is the on-chain channel PDA the vouchers settle against.
	channelID solana.PublicKey

	// cumulativeBaseUnits is the watermark: the cumulative total covered by
	// the last recorded voucher, not a per-request delta.
	cumulativeBaseUnits uint64

	// expiresAtUnixSeconds is the expiry signed into each new voucher.
	expiresAtUnixSeconds int64

	// signer is the channel's authorizedSigner.
	signer VoucherSigner

	// recorded is the last voucher given to RecordVoucher, nil before one.
	recorded *intents.SignedVoucher
}

// NewActiveSession creates a session tracker for an opened channel, signing
// vouchers that expire at intents.DefaultSessionExpiresAt.
func NewActiveSession(channelID solana.PublicKey, signer VoucherSigner) *ActiveSession {
	return NewActiveSessionWithWatermark(channelID, signer, 0, intents.DefaultSessionExpiresAt)
}

// NewActiveSessionWithWatermark creates a session tracker resumed at a known
// cumulative watermark, e.g. when re-attaching to a channel the server
// already holds vouchers for.
func NewActiveSessionWithWatermark(
	channelID solana.PublicKey,
	signer VoucherSigner,
	cumulativeBaseUnits uint64,
	expiresAtUnixSeconds int64,
) *ActiveSession {
	if signer == nil {
		panic("client: ActiveSession requires a voucher signer")
	}
	return &ActiveSession{
		channelID:            channelID,
		cumulativeBaseUnits:  cumulativeBaseUnits,
		expiresAtUnixSeconds: expiresAtUnixSeconds,
		signer:               signer,
	}
}

// SetExpiresAt updates the expiry signed into subsequent vouchers.
func (s *ActiveSession) SetExpiresAt(expiresAtUnixSeconds int64) {
	s.expiresAtUnixSeconds = expiresAtUnixSeconds
}

// Cumulative returns the current cumulative watermark in base units.
func (s *ActiveSession) Cumulative() uint64 { return s.cumulativeBaseUnits }

// ExpiresAt returns the expiry signed into new vouchers.
func (s *ActiveSession) ExpiresAt() int64 { return s.expiresAtUnixSeconds }

// ChannelID returns the on-chain channel address.
func (s *ActiveSession) ChannelID() solana.PublicKey { return s.channelID }

// ChannelIDString returns the channel address as base58.
func (s *ActiveSession) ChannelIDString() string { return s.channelID.String() }

// AuthorizedSigner returns the session signing key as base58.
func (s *ActiveSession) AuthorizedSigner() string { return s.signer.PublicKey().String() }

// PrepareVoucher signs a voucher for an absolute cumulative amount without
// advancing the watermark, so a failed request can be retried with the same
// voucher. cumulative must strictly exceed the current watermark.
func (s *ActiveSession) PrepareVoucher(cumulativeBaseUnits uint64) (intents.SignedVoucher, error) {
	if cumulativeBaseUnits <= s.cumulativeBaseUnits {
		return intents.SignedVoucher{}, fmt.Errorf(
			"voucher cumulative %d must exceed current watermark %d", cumulativeBaseUnits, s.cumulativeBaseUnits)
	}
	return s.sign(cumulativeBaseUnits)
}

func (s *ActiveSession) sign(cumulativeBaseUnits uint64) (intents.SignedVoucher, error) {
	expiresAt := s.expiresAtUnixSeconds
	data := intents.VoucherData{
		ChannelID:        s.ChannelIDString(),
		CumulativeAmount: formatBaseUnits(cumulativeBaseUnits),
		ExpiresAt:        &expiresAt,
	}
	return intents.SignVoucher(data, s.signer)
}

// PrepareIncrement signs a voucher adding amount to the watermark without
// advancing it.
func (s *ActiveSession) PrepareIncrement(amountBaseUnits uint64) (intents.SignedVoucher, error) {
	next, err := addCumulative(s.cumulativeBaseUnits, amountBaseUnits)
	if err != nil {
		return intents.SignedVoucher{}, err
	}
	return s.PrepareVoucher(next)
}

// RecordVoucher advances the watermark to a prepared voucher the server
// accepted. The voucher must name this channel and strictly exceed the
// watermark.
func (s *ActiveSession) RecordVoucher(voucher intents.SignedVoucher) error {
	if voucher.Data.ChannelID != s.ChannelIDString() {
		return fmt.Errorf("voucher channel %s does not match active session %s",
			voucher.Data.ChannelID, s.ChannelIDString())
	}
	cumulative, err := voucher.Data.CumulativeBaseUnits()
	if err != nil {
		return err
	}
	if cumulative <= s.cumulativeBaseUnits {
		return fmt.Errorf("voucher cumulative %d must exceed current watermark %d", cumulative, s.cumulativeBaseUnits)
	}
	s.cumulativeBaseUnits = cumulative
	s.recorded = &voucher
	return nil
}

// ReconcileSettled moves the watermark up to a server-settled cumulative,
// e.g. the cumulative of a replayed commit receipt. It never regresses, so
// retrying a delivery the server already accepted catches the client up
// without recording the freshly prepared higher voucher.
func (s *ActiveSession) ReconcileSettled(settledBaseUnits uint64) {
	if settledBaseUnits > s.cumulativeBaseUnits {
		s.cumulativeBaseUnits = settledBaseUnits
	}
}

// SignVoucher signs a voucher for an absolute cumulative amount and advances
// the watermark.
func (s *ActiveSession) SignVoucher(cumulativeBaseUnits uint64) (intents.SignedVoucher, error) {
	voucher, err := s.PrepareVoucher(cumulativeBaseUnits)
	if err != nil {
		return intents.SignedVoucher{}, err
	}
	if err := s.RecordVoucher(voucher); err != nil {
		return intents.SignedVoucher{}, err
	}
	return voucher, nil
}

// SignIncrement signs a voucher adding amount to the watermark and advances
// it.
func (s *ActiveSession) SignIncrement(amountBaseUnits uint64) (intents.SignedVoucher, error) {
	next, err := addCumulative(s.cumulativeBaseUnits, amountBaseUnits)
	if err != nil {
		return intents.SignedVoucher{}, err
	}
	return s.SignVoucher(next)
}

// PrepareVoucherAction wraps a prepared increment as a voucher action without
// advancing the watermark. Call RecordVoucher once the server accepts it:
// concurrent prepares sign the same voucher, which the server accepts once,
// so a rejected request never raises the watermark.
func (s *ActiveSession) PrepareVoucherAction(amountBaseUnits uint64) (intents.SessionAction, error) {
	voucher, err := s.PrepareIncrement(amountBaseUnits)
	if err != nil {
		return intents.SessionAction{}, err
	}
	return intents.NewVoucherAction(intents.VoucherPayload{ChannelID: voucher.Data.ChannelID, Voucher: voucher}), nil
}

// VoucherAction signs a fresh increment, advances the watermark and wraps the
// voucher as a voucher action. Requests sharing one session must not be in
// flight concurrently with it; use PrepareVoucherAction for that.
func (s *ActiveSession) VoucherAction(amountBaseUnits uint64) (intents.SessionAction, error) {
	voucher, err := s.SignIncrement(amountBaseUnits)
	if err != nil {
		return intents.SessionAction{}, err
	}
	return intents.NewVoucherAction(intents.VoucherPayload{ChannelID: voucher.Data.ChannelID, Voucher: voucher}), nil
}

// UseAction builds a billable request against an operator-signed channel,
// carrying the payer's reusable proof.
func (s *ActiveSession) UseAction(authentication intents.SessionAuthentication) intents.SessionAction {
	return intents.NewUseAction(intents.UsePayload{ChannelID: s.ChannelIDString(), Authentication: authentication})
}

// TopUpAction builds a top-up action carrying the payer-signed top-up
// transaction (see PaymentChannelOpen.BuildTopUpTransaction).
func (s *ActiveSession) TopUpAction(additionalBaseUnits uint64, transaction string) intents.SessionAction {
	return intents.NewTopUpAction(intents.TopUpPayload{
		ChannelID:        s.ChannelIDString(),
		AdditionalAmount: formatBaseUnits(additionalBaseUnits),
		Transaction:      transaction,
	})
}

// CloseAction builds a cooperative close of a client-signed channel, which
// always carries a voucher. A finalIncrement > 0 signs one last voucher for
// the remaining balance; otherwise the close repeats the voucher at the
// watermark. It fails before the first voucher.
func (s *ActiveSession) CloseAction(finalIncrementBaseUnits uint64) (intents.SessionAction, error) {
	var voucher intents.SignedVoucher
	var err error
	if finalIncrementBaseUnits > 0 {
		voucher, err = s.SignIncrement(finalIncrementBaseUnits)
	} else {
		voucher, err = s.watermarkVoucher()
	}
	if err != nil {
		return intents.SessionAction{}, err
	}
	return intents.NewCloseAction(intents.ClosePayload{ChannelID: s.ChannelIDString(), Voucher: &voucher}), nil
}

// watermarkVoucher returns the voucher at the watermark. The recorded one is
// preferred because the server matches its signature; a resumed or reconciled
// session has none there and signs the same amount again.
func (s *ActiveSession) watermarkVoucher() (intents.SignedVoucher, error) {
	if s.recorded != nil {
		cumulative, err := s.recorded.Data.CumulativeBaseUnits()
		if err == nil && cumulative == s.cumulativeBaseUnits {
			return *s.recorded, nil
		}
	}
	if s.cumulativeBaseUnits == 0 {
		return intents.SignedVoucher{}, fmt.Errorf("close needs a voucher and nothing was spent on this channel yet")
	}
	return s.sign(s.cumulativeBaseUnits)
}

// OperatorCloseAction builds a cooperative close of an operator-signed
// channel: it carries the payer's proof and never a voucher, since the
// operator signs the final voucher itself.
func (s *ActiveSession) OperatorCloseAction(authentication intents.SessionAuthentication) intents.SessionAction {
	return intents.NewCloseAction(intents.ClosePayload{ChannelID: s.ChannelIDString(), Authentication: &authentication})
}

// SerializeSessionCredential builds the Authorization header value for a
// session action: "Payment <base64url(JCS(PaymentCredential))>", echoing the
// challenge.
func SerializeSessionCredential(challenge core.PaymentChallenge, action intents.SessionAction) (string, error) {
	credential, err := core.NewPaymentCredential(challenge.ToEcho(), action)
	if err != nil {
		return "", err
	}
	return core.FormatAuthorization(credential)
}

// ParseSessionChallenge parses a WWW-Authenticate header value into the
// challenge and its session request. Non-session intents are refused so a
// charge challenge is never treated as a session.
func ParseSessionChallenge(header string) (core.PaymentChallenge, intents.SessionRequest, error) {
	challenge, err := core.ParseWWWAuthenticate(header)
	if err != nil {
		return core.PaymentChallenge{}, intents.SessionRequest{}, err
	}
	if !challenge.Intent.IsSession() {
		return core.PaymentChallenge{}, intents.SessionRequest{}, fmt.Errorf(
			"challenge intent %q is not a session", challenge.Intent)
	}
	var request intents.SessionRequest
	if err := challenge.Request.Decode(&request); err != nil {
		return core.PaymentChallenge{}, intents.SessionRequest{}, fmt.Errorf("decode session request: %w", err)
	}
	return challenge, request, nil
}

// addCumulative adds amount to current, refusing u64 overflow so a wrapped
// watermark is never signed.
func addCumulative(currentBaseUnits, amountBaseUnits uint64) (uint64, error) {
	next := currentBaseUnits + amountBaseUnits
	if next < currentBaseUnits {
		return 0, fmt.Errorf("voucher cumulative overflows u64: %d + %d", currentBaseUnits, amountBaseUnits)
	}
	return next, nil
}
