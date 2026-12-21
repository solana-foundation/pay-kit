package server

import (
	"errors"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// VerifyChargeTransactionPreBroadcast runs the RPC-free pre-broadcast
// verification a charge server applies to a credential transaction before it
// co-signs, simulates, or broadcasts. It is the deterministic half of
// [Mpp.VerifyCredentialWithExpected]: the same split-count, address-lookup-table,
// compute-budget, network-blockhash, and transfer/memo/allowlist checks that
// run in verifyTransaction up to the simulate/send boundary, with no HMAC
// challenge step and no live RPC.
//
// It exists so the cross-SDK conformance harness can exercise the verifier's
// accept/reject decision against a fixed transaction without surfpool. The
// caller supplies the decoded charge request and method details (the same
// values the challenge would carry) plus the network slug used for the
// Surfpool wrong-cluster guard. A nil return means the transaction conforms;
// a non-nil error carries the structured rejection code.
func VerifyChargeTransactionPreBroadcast(
	transactionBase64 string,
	request intents.ChargeRequest,
	details paycore.MethodDetails,
	network string,
) error {
	if transactionBase64 == "" {
		return core.NewError(core.ErrCodeMissingTransaction, "missing transaction data in credential payload")
	}
	if err := validateSplitsCount(details.Splits); err != nil {
		return err
	}
	tx, err := decodeCredentialTransaction(transactionBase64)
	if err != nil {
		return err
	}
	feeSponsored := details.FeePayer != nil && *details.FeePayer
	if err := verifyChargeEnvelope(tx, request.Currency, details, feeSponsored); err != nil {
		return err
	}
	if err := CheckNetworkBlockhash(network, tx.Message.RecentBlockhash.String()); err != nil {
		return err
	}
	amount, err := request.ParseAmount()
	if err != nil {
		return err
	}
	recipient, err := solana.PublicKeyFromBase58(request.Recipient)
	if err != nil {
		return core.WrapError(core.ErrCodeInvalidConfig, "invalid recipient", err)
	}
	if err := verifyTransfersAgainstChallenge(tx.SolanaView(), amount, request.Currency, recipient, request.ExternalID, details); err != nil {
		return err
	}
	var serverFeePayer *solana.PublicKey
	if feeSponsored {
		serverFeePayer = feePayerKey(details)
		if serverFeePayer == nil {
			return core.NewError(core.ErrCodeInvalidPayload, "fee-sponsored challenge carries no valid feePayerKey")
		}
	}
	return verifyClientSignatures(tx, serverFeePayer)
}

// verifyClientSignatures refuses a credential transaction whose signature
// list is not exactly the message's required count, or whose client
// signatures do not verify over the message, before the server claims,
// co-signs or sends it (RULINGS SIG1). serverFeePayer is the server's own
// fee-payer key when it sponsors fees: it must be account zero, whose slot
// the server overwrites when it co-signs. Both the pre-broadcast verifier
// and the live verifyTransaction call it.
func verifyClientSignatures(tx *txv1.Transaction, serverFeePayer *solana.PublicKey) error {
	if err := tx.VerifyClientSignatures(serverFeePayer); err != nil {
		return core.WrapError(core.ErrCodeInvalidPayload, "invalid payload: verify client signatures", err)
	}
	return nil
}

// decodeCredentialTransaction decodes a client-supplied credential
// transaction of any message version; verifyChargeEnvelope admits it.
// Every decode failure is reported as an invalid payload.
func decodeCredentialTransaction(transactionBase64 string) (*txv1.Transaction, error) {
	tx, err := txv1.DecodeBase64(transactionBase64)
	if err != nil {
		return nil, &core.Error{Code: core.ErrCodeInvalidPayload, Message: err.Error(), Err: err}
	}
	return tx, nil
}

// verifyChargeEnvelope runs the checks that precede the instruction walk
// (Rust verify_versioned_transaction_pre_broadcast). Envelope first: a
// message version the challenge advertises in
// methodDetails.transactionVersions ([0] when absent; a legacy message is
// refused outright: "servers MUST NOT advertise \"legacy\" and MUST reject
// a legacy message"), no address lookup tables, and the version's size,
// account, instruction and signature limits. Then the compute budget where
// the version carries it: ComputeBudget instructions on version 0, the
// header on version 1 held to the same caps (and with the maximum
// loaded-account data budget the kit builds). Last, ataCreationRequired is
// only meaningful on an SPL charge.
func verifyChargeEnvelope(tx *txv1.Transaction, currency string, details paycore.MethodDetails, feeSponsored bool) error {
	accepted := txv1.Accepted(details.TransactionVersions)
	if tx.Message.Format == txv1.FormatLegacy {
		return core.NewError(paycore.ErrCodeUnsupportedTxVersion,
			"legacy transaction version is not accepted; servers MUST reject a legacy message")
	}
	if _, err := txv1.CheckEnvelope(tx, accepted); err != nil {
		if errors.Is(err, txv1.ErrVersionNotAccepted) {
			return core.WrapError(paycore.ErrCodeUnsupportedTxVersion, "unsupported transaction version", err)
		}
		return core.WrapError(core.ErrCodeInvalidPayload, "invalid payload", err)
	}
	priceCap := maxComputeUnitPriceMicroLamports
	if feeSponsored {
		priceCap = maxComputeUnitPriceMicroLamportsFeeSponsored
	}
	if tx.Message.Format == txv1.FormatV1 {
		if err := txv1.RejectV1HeapRequest(&tx.Message); err != nil {
			return core.WrapError(core.ErrCodeInvalidPayload, "invalid payload", err)
		}
		if err := txv1.CheckV1BudgetCaps(&tx.Message, maxComputeUnitLimit, priceCap, txv1.LoadedMaximum); err != nil {
			return core.WrapError(core.ErrCodeComputeBudgetExceeded, "invalid payload", err)
		}
	} else if err := validateComputeBudgetInstructions(tx.SolanaView(), feeSponsored); err != nil {
		return err
	}
	if isNativeSOL(currency) {
		for _, split := range details.Splits {
			if split.AtaCreationRequired != nil && *split.AtaCreationRequired {
				return core.NewError(core.ErrCodeInvalidPayload, "ataCreationRequired requires an SPL token charge")
			}
		}
	}
	return nil
}
