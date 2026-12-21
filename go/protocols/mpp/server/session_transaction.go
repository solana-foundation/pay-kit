package server

// Client-built session transactions of either accepted message version
// (mpp-specs-txv1): decoding, envelope and budget admission, signature
// checks over the exact signed bytes, the sponsor's co-signature, and the
// wire bytes to broadcast.

import (
	"context"
	"encoding/base64"
	"fmt"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// maxV0TransactionBytes is the version-0 wire size limit.
const maxV0TransactionBytes = 1232

// SessionTransaction is a decoded open or top-up transaction.
type SessionTransaction struct {
	// Tx is the structural view (header, account keys, blockhash,
	// instructions, signatures) every check reads; for version 1 it shares
	// V1's message and signatures.
	Tx *solana.Transaction
	// V1 is the version-1 form; nil for a version-0 transaction.
	V1 *txv1.Transaction
}

// Version is the transaction's message version.
func (t *SessionTransaction) Version() intents.TransactionVersion {
	if t.V1 != nil {
		return intents.TransactionVersionV1
	}
	return intents.TransactionVersionV0
}

// MessageBytes are the exact bytes the signatures cover.
func (t *SessionTransaction) MessageBytes() ([]byte, error) {
	if t.V1 != nil {
		return t.V1.MessageBytes()
	}
	return t.Tx.Message.MarshalBinary()
}

// MarshalBinary is the wire transaction.
func (t *SessionTransaction) MarshalBinary() ([]byte, error) {
	if t.V1 != nil {
		return t.V1.MarshalBinary()
	}
	return t.Tx.MarshalBinary()
}

// DecodeSessionTransaction decodes a base64 session transaction and admits
// its envelope: an accepted version (legacy never), static accounts, the
// version's size limit, and a compute budget within the caps (the price
// cap lower when the server sponsors fees): ComputeBudget instructions
// leading a version-0 message, the header config of a version-1 one.
func DecodeSessionTransaction(encoded, label string, accepted []intents.TransactionVersion, sponsored bool) (*SessionTransaction, error) {
	wire, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid payload: decode %s transaction: %w", label, err)
	}
	if txv1.IsVersionOne(wire) {
		if !acceptsVersion(accepted, intents.TransactionVersionV1) {
			return nil, fmt.Errorf("transaction version 1 is not accepted; accepted versions: %v", accepted)
		}
		v1, err := txv1.Decode(wire)
		if err != nil {
			return nil, fmt.Errorf("invalid payload: decode %s transaction: %w", label, err)
		}
		session := &SessionTransaction{Tx: &solana.Transaction{Message: v1.Message, Signatures: v1.Signatures}, V1: v1}
		return session, checkV1Budget(session, sponsored)
	}
	tx, err := solanatx.DecodeTransaction(wire)
	if err != nil {
		return nil, fmt.Errorf("invalid payload: decode %s transaction: %w", label, err)
	}
	if tx.Message.GetVersion() == solana.MessageVersionLegacy {
		return nil, fmt.Errorf("legacy transaction version is not accepted; accepted versions: %v", accepted)
	}
	if !acceptsVersion(accepted, intents.TransactionVersionV0) {
		return nil, fmt.Errorf("transaction version 0 is not accepted; accepted versions: %v", accepted)
	}
	if len(tx.Message.AddressTableLookups) > 0 {
		return nil, fmt.Errorf("invalid payload: %s transaction must not use address lookup tables", label)
	}
	if len(wire) > maxV0TransactionBytes {
		return nil, fmt.Errorf("invalid payload: %s transaction exceeds the %d-byte limit", label, maxV0TransactionBytes)
	}
	if err := validateComputeBudgetInstructions(tx, sponsored); err != nil {
		return nil, err
	}
	if err := requireBudgetPrefix(tx); err != nil {
		return nil, err
	}
	return &SessionTransaction{Tx: tx}, nil
}

// checkV1Budget admits a version-1 header budget: no ComputeBudget
// instructions, a positive unit limit within the cap, a priority fee whose
// implied unit price is within the cap, and the maximum loaded-accounts
// data size.
func checkV1Budget(session *SessionTransaction, sponsored bool) error {
	for _, ix := range session.Tx.Message.Instructions {
		program, err := resolveProgramID(session.Tx, ix.ProgramIDIndex)
		if err != nil {
			return err
		}
		if program.Equals(computeBudgetProgramID) {
			return fmt.Errorf("unexpected instruction: version 1 transactions must not contain ComputeBudget instructions")
		}
	}
	config := session.V1.Config
	if config.ComputeUnitLimit == nil || *config.ComputeUnitLimit == 0 {
		return fmt.Errorf("invalid payload: version 1 transaction config must set a positive computeUnitLimit")
	}
	limit := *config.ComputeUnitLimit
	if limit > maxComputeUnitLimit {
		return fmt.Errorf("compute unit limit %d exceeds maximum %d", limit, maxComputeUnitLimit)
	}
	priceCap := maxComputeUnitPriceMicroLamports
	if sponsored {
		priceCap = maxComputeUnitPriceMicroLamportsFeeSponsored
	}
	if fee := config.PriorityFeeLamports; fee != nil {
		if price := txv1.UnitPriceMicroLamports(*fee, limit); price > priceCap {
			return fmt.Errorf("compute unit price %d exceeds maximum %d", price, priceCap)
		}
	}
	loaded := config.LoadedAccountsDataSizeLimitBytes
	if loaded == nil || *loaded != txv1.MaxLoadedAccountsDataSizeBytes {
		return fmt.Errorf("invalid payload: version 1 loaded accounts data size limit must be %d", txv1.MaxLoadedAccountsDataSizeBytes)
	}
	return nil
}

// verifySessionSigners requires the channel payer's signature and every
// other client signature over the exact signed bytes; only the sponsor's
// slot 0 may still be empty.
func verifySessionSigners(session *SessionTransaction, payer solana.PublicKey, sponsored bool, label string) error {
	tx := session.Tx
	required := int(tx.Message.Header.NumRequiredSignatures)
	if required == 0 || len(tx.Signatures) != required || len(tx.Message.AccountKeys) < required {
		return fmt.Errorf("invalid payload: %s transaction signature verification failed: %d signatures for %d required signers",
			label, len(tx.Signatures), required)
	}
	payerIndex := -1
	for index := 0; index < required; index++ {
		if tx.Message.AccountKeys[index].Equals(payer) {
			payerIndex = index
		}
	}
	if payerIndex < 0 {
		return fmt.Errorf("invalid payload: channel payer is not a required %s transaction signer", label)
	}
	if tx.Signatures[payerIndex].IsZero() {
		return fmt.Errorf("invalid payload: channel payer signature is missing from the %s transaction", label)
	}
	message, err := session.MessageBytes()
	if err != nil {
		return fmt.Errorf("invalid payload: serialize %s transaction: %w", label, err)
	}
	for index := 0; index < required; index++ {
		if sponsored && index == 0 {
			continue
		}
		if !tx.Signatures[index].Verify(tx.Message.AccountKeys[index], message) {
			return fmt.Errorf("invalid payload: %s transaction signature verification failed for required signer %s",
				label, tx.Message.AccountKeys[index])
		}
	}
	return nil
}

// cosignSessionTransaction fills the sponsor's slot-0 signature on a
// verified client-signed session transaction.
func cosignSessionTransaction(session *SessionTransaction, feePayer solanatx.Signer) error {
	tx := session.Tx
	if len(tx.Message.AccountKeys) == 0 || !tx.Message.AccountKeys[0].Equals(feePayer.PublicKey()) {
		return fmt.Errorf("session fee payer is not the transaction fee payer")
	}
	message, err := session.MessageBytes()
	if err != nil {
		return fmt.Errorf("serialize session transaction: %w", err)
	}
	signature, err := feePayer.Sign(message)
	if err != nil {
		return fmt.Errorf("co-sign session transaction: %w", err)
	}
	tx.Signatures[0] = signature
	return nil
}

// rawTransactionSender broadcasts wire bytes; version-1 transactions need
// it because solana-go's transaction type has no version-1 encoding.
type rawTransactionSender interface {
	SendRawTransactionWithOpts(ctx context.Context, wire []byte, opts rpc.TransactionOpts) (solana.Signature, error)
}

// sendSessionTransaction broadcasts a fully signed session transaction.
func sendSessionTransaction(ctx context.Context, rpcClient solanatx.RPCClient, session *SessionTransaction) error {
	if session.V1 == nil {
		_, err := solanatx.SendTransaction(ctx, rpcClient, session.Tx)
		return err
	}
	sender, ok := rpcClient.(rawTransactionSender)
	if !ok {
		return fmt.Errorf("the RPC client cannot broadcast a version 1 transaction")
	}
	wire, err := session.MarshalBinary()
	if err != nil {
		return err
	}
	_, err = sender.SendRawTransactionWithOpts(ctx, wire, rpc.TransactionOpts{PreflightCommitment: rpc.CommitmentConfirmed})
	return err
}

// topUpTransactionSignature is the transaction id of a base64 top-up, the
// dedupe key for exactly-once crediting; "" when undecodable (the verifier
// refuses those before any state changes).
func topUpTransactionSignature(encoded string) string {
	wire, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return ""
	}
	if txv1.IsVersionOne(wire) {
		v1, err := txv1.Decode(wire)
		if err != nil || len(v1.Signatures) == 0 {
			return ""
		}
		return v1.Signatures[0].String()
	}
	tx, err := solanatx.DecodeTransaction(wire)
	if err != nil || len(tx.Signatures) == 0 {
		return ""
	}
	return tx.Signatures[0].String()
}
