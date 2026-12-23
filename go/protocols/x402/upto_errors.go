package x402

import (
	"errors"
	"fmt"

	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// UptoRejectReason is why an upto authorization or challenge was refused.
// It is the scheme's reject vocabulary (scheme_upto_svm.md §7 plus the open
// acceptance policy), so callers branch on it instead of parsing messages.
type UptoRejectReason uint8

const (
	// UptoRejectInvalidPayload is a malformed or unacceptable payload or
	// open transaction.
	UptoRejectInvalidPayload UptoRejectReason = iota + 1
	// UptoRejectInvalidChallenge is a challenge the client cannot honour.
	UptoRejectInvalidChallenge
	// UptoRejectUnsupportedVersion is an open message version outside the
	// accepted set, or no version both sides can use.
	UptoRejectUnsupportedVersion
	// UptoRejectUnexpectedInstruction is an instruction or signer outside
	// the open acceptance policy.
	UptoRejectUnexpectedInstruction
	// UptoRejectComputeLimitOverCap is a compute unit limit over the ceiling.
	UptoRejectComputeLimitOverCap
	// UptoRejectComputePriceOverCap is a unit price or sponsored priority
	// fee over the ceiling.
	UptoRejectComputePriceOverCap
	// UptoRejectFeePayerNotAuthority is a wrapper instruction naming the
	// fee payer.
	UptoRejectFeePayerNotAuthority
	// UptoRejectOpenBindingMismatch is an open whose accounts or arguments
	// disagree with the payload or the challenge.
	UptoRejectOpenBindingMismatch
	// UptoRejectChannelIDMismatch is a channel that is not the payload's
	// channelId or not the PDA of the open's own seeds.
	UptoRejectChannelIDMismatch
	// UptoRejectAcceptedMismatch is an `accepted` the server did not offer.
	UptoRejectAcceptedMismatch
	// UptoRejectAmountMismatch is a maxAmount other than the offered amount.
	UptoRejectAmountMismatch
	// UptoRejectDepositNotCeiling is a deposit other than maxAmount.
	UptoRejectDepositNotCeiling
	// UptoRejectNotYetActive is now < validAfter.
	UptoRejectNotYetActive
	// UptoRejectVoucherExpired is now >= expiresAt.
	UptoRejectVoucherExpired
	// UptoRejectReceiverAuthorizerMismatch is an authorizedSigner other
	// than the advertised receiver authorizer.
	UptoRejectReceiverAuthorizerMismatch
	// UptoRejectChannelLifetimeExceeded is invalid_upto_svm_payload_channel_lifetime_exceeded.
	UptoRejectChannelLifetimeExceeded
	// UptoRejectExpiresAtMismatch is invalid_upto_svm_payload_expires_at_mismatch.
	UptoRejectExpiresAtMismatch
	// UptoRejectUnexpectedVoucher is invalid_upto_svm_payload_unexpected_voucher.
	UptoRejectUnexpectedVoucher
	// UptoRejectUnexpectedType is invalid_upto_svm_payload_type.
	UptoRejectUnexpectedType
	// UptoRejectChannelAlreadyOpen is invalid_upto_svm_channel_already_open.
	UptoRejectChannelAlreadyOpen
	// UptoRejectUnavailable is a chain read that failed: the authorization
	// is refused without blaming the payload.
	UptoRejectUnavailable
)

// Scheme error codes (scheme_upto_svm.md §7).
const (
	UptoErrorUnexpectedVoucher       = "invalid_upto_svm_payload_unexpected_voucher"
	UptoErrorPayloadType             = "invalid_upto_svm_payload_type"
	UptoErrorChannelLifetimeExceeded = "invalid_upto_svm_payload_channel_lifetime_exceeded"
	UptoErrorExpiresAtMismatch       = "invalid_upto_svm_payload_expires_at_mismatch"
	UptoErrorChannelAlreadyOpen      = "invalid_upto_svm_channel_already_open"
)

// UptoError is a refused upto authorization or challenge.
type UptoError struct {
	Reason  UptoRejectReason
	Message string
}

func (e *UptoError) Error() string { return e.Message }

func uptoFail(reason UptoRejectReason, format string, args ...any) *UptoError {
	return &UptoError{Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// UptoReasonOf returns the reject reason of err, or 0 when err is not an
// UptoError.
func UptoReasonOf(err error) UptoRejectReason {
	var uptoErr *UptoError
	if errors.As(err, &uptoErr) {
		return uptoErr.Reason
	}
	return 0
}

// uptoFromPolicy maps a transaction-version policy refusal onto the upto
// reject vocabulary.
func uptoFromPolicy(err error) error {
	var policy *txv1.Error
	if !errors.As(err, &policy) {
		return uptoFail(UptoRejectInvalidPayload, "invalid transaction: %v", err)
	}
	reason := UptoRejectInvalidPayload
	switch policy.Kind {
	case txv1.KindUnsupportedVersion:
		reason = UptoRejectUnsupportedVersion
	case txv1.KindUnexpectedInstruction:
		reason = UptoRejectUnexpectedInstruction
	case txv1.KindComputeLimitOverCap:
		reason = UptoRejectComputeLimitOverCap
	case txv1.KindComputePriceOverCap:
		reason = UptoRejectComputePriceOverCap
	case txv1.KindInvalid:
	}
	return &UptoError{Reason: reason, Message: policy.Message}
}
