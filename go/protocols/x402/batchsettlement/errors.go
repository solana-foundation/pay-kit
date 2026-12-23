// Package batchsettlement implements the SVM x402 "batch-settlement" scheme
// (x402 specs/schemes/batch-settlement/scheme_batch_settlement_svm.md).
//
// The client deposits once into a payment channel (the same payment-channels
// program and 50-byte voucher as the upto scheme), then signs one cumulative
// Ed25519 voucher per request. The server verifies each voucher offchain,
// serves immediately and redeems the latest voucher onchain later, drawing
// exactly the cumulative it charged.
//
// The package carries the wire types (strict parse, canonical re-encode),
// the stateless checks and digests, the acceptance policy for the client
// transactions the sponsor co-signs, the channel record store, the server's
// verify-and-reserve entry point, and the client builders. It mirrors the
// Rust kit (x402/protocol/schemes/batch_settlement, x402/server and
// x402/client batch_settlement).
package batchsettlement

import "errors"

// Code is a machine-readable batch-settlement failure code: the value a
// server puts in a corrective PaymentRequired.error or a settlement
// errorReason (spec §7). Codes are wire strings shared with every SDK.
type Code string

// Every scheme failure code.
const (
	CodePayloadType                Code = "invalid_batch_settlement_svm_payload_type"
	CodePaymentFlow                Code = "invalid_batch_settlement_svm_payment_flow"
	CodeTokenProgram               Code = "invalid_batch_settlement_svm_token_program"
	CodeVoucherSignature           Code = "invalid_batch_settlement_svm_voucher_signature"
	CodeChannelIDMismatch          Code = "invalid_batch_settlement_svm_channel_id_mismatch"
	CodeFeePayerMismatch           Code = "invalid_batch_settlement_svm_fee_payer_mismatch"
	CodeReceiverAuthorizerMismatch Code = "invalid_batch_settlement_svm_receiver_authorizer_mismatch"
	CodeCloseAuthorization         Code = "invalid_batch_settlement_svm_close_authorization"
	CodeCloseAmountUnsupported     Code = "invalid_batch_settlement_svm_close_amount_unsupported"
	CodeCloseState                 Code = "invalid_batch_settlement_svm_close_state"
	CodeWithdrawDelayMismatch      Code = "invalid_batch_settlement_svm_withdraw_delay_mismatch"
	CodeWithdrawDelayOutOfRange    Code = "invalid_batch_settlement_svm_withdraw_delay_out_of_range"
	CodeCumulativeAmountMismatch   Code = "invalid_batch_settlement_svm_cumulative_amount_mismatch"
	CodeCumulativeExceedsDeposit   Code = "invalid_batch_settlement_svm_cumulative_exceeds_deposit"
	CodeVoucherExpiry              Code = "invalid_batch_settlement_svm_voucher_expiry"
	CodeSetupTransaction           Code = "invalid_batch_settlement_svm_setup_transaction"
	CodeSettlementSimulation       Code = "invalid_batch_settlement_svm_settlement_simulation"
	CodeChannelState               Code = "invalid_batch_settlement_svm_channel_state"
	CodeRefundTransaction          Code = "invalid_batch_settlement_svm_refund_transaction"
	CodeChannelClosing             Code = "invalid_batch_settlement_svm_channel_closing"
	CodeReceiverBindingUnavailable Code = "invalid_batch_settlement_svm_receiver_binding_unavailable"
	CodeX402Version                Code = "invalid_x402_version"
	CodePaymentRequirements        Code = "invalid_payment_requirements"
	CodeUnsupportedTxVersion       Code = "unsupported_transaction_version"
	CodeDuplicateSettlement        Code = "duplicate_settlement"
)

// Error is a batch-settlement failure tagged with its wire code. Error()
// is "<code>: <detail>"; Code goes on the wire, Detail is for logs only.
type Error struct {
	Code   Code
	Detail string
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Detail }

func fail(code Code, detail string) *Error { return &Error{Code: code, Detail: detail} }

// CodeOf returns the scheme code an error carries, and false when it
// carries none (an RPC, decode or store failure).
func CodeOf(err error) (Code, bool) {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Code, true
	}
	return "", false
}

// ErrUnsupportedScheme is wrapped when a payment's accepted.scheme is not
// batch-settlement.
var ErrUnsupportedScheme = errors.New("unsupported scheme")

// ErrInvalidPayment is wrapped when a PAYMENT-SIGNATURE header does not
// decode as a batch-settlement payment.
var ErrInvalidPayment = errors.New("invalid batch-settlement payment")

// ErrInvalidChallenge is wrapped when a client refuses a challenge's terms
// for a reason that carries no scheme code (a malformed or untrusted offer).
var ErrInvalidChallenge = errors.New("invalid batch-settlement challenge")
