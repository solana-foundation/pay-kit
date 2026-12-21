package server

// Client-built session transactions of either accepted message version
// (mpp-specs-txv1): decoding, envelope and budget admission, signature
// checks over the exact signed bytes, the sponsor's co-signature, and the
// wire bytes to broadcast. The codec and the version policy are the shared
// paycore/txv1 package; this file maps its refusals onto the session's
// messages.

import (
	"context"
	"fmt"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// SessionTransaction is a decoded, admitted open or top-up transaction.
type SessionTransaction struct {
	// Tx is the read-only solana-go view (header, account keys,
	// blockhash, instructions, signatures) the structural checks walk, for
	// every version. It refuses to serialize: the wire is Wire().Bytes().
	Tx   *solana.Transaction
	wire *txv1.Transaction
}

func newSessionTransaction(wire *txv1.Transaction) *SessionTransaction {
	return &SessionTransaction{Tx: wire.SolanaView(), wire: wire}
}

// Version is the transaction's message version.
func (t *SessionTransaction) Version() txv1.Version { return t.wire.Message.PolicyVersion() }

// Wire is the transaction in its own wire format, as it is broadcast.
func (t *SessionTransaction) Wire() *txv1.Transaction { return t.wire }

// DecodeSessionTransaction decodes a base64 session transaction and admits
// its envelope (check_envelope_without_legacy): an accepted version, never
// legacy, static accounts and the version's limits. Then the compute budget
// within the caps, the price cap lower when the server sponsors fees:
// ComputeBudget instructions leading a version-0 message, the header config
// of a version-1 one.
func DecodeSessionTransaction(encoded, label string, accepted []txv1.Version, sponsored bool) (*SessionTransaction, error) {
	wire, err := txv1.DecodeBase64(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid payload: decode %s transaction: %w", label, err)
	}
	if wire.Message.Format == txv1.FormatLegacy {
		return nil, fmt.Errorf("legacy transaction version is not accepted; accepted versions: %v", accepted)
	}
	if _, err := txv1.CheckEnvelope(wire, accepted); err != nil {
		return nil, sessionPolicyError(label, err)
	}
	session := newSessionTransaction(wire)
	if wire.Message.Format == txv1.FormatV1 {
		priceCap := maxComputeUnitPriceMicroLamports
		if sponsored {
			priceCap = maxComputeUnitPriceMicroLamportsFeeSponsored
		}
		if err := txv1.CheckV1BudgetCaps(&wire.Message, maxComputeUnitLimit, priceCap, txv1.LoadedMaximum); err != nil {
			return nil, sessionPolicyError(label, err)
		}
		return session, nil
	}
	if err := validateComputeBudgetInstructions(session.Tx, sponsored); err != nil {
		return nil, err
	}
	if err := requireBudgetPrefix(session.Tx); err != nil {
		return nil, err
	}
	return session, nil
}

// sessionPolicyError words a txv1 refusal the way the session reports it:
// the version and cap refusals keep their own text, a budget the policy
// does not admit is an unexpected instruction, and anything else an invalid
// payload.
func sessionPolicyError(label string, err error) error {
	switch {
	case txv1.IsKind(err, txv1.KindUnsupportedVersion),
		txv1.IsKind(err, txv1.KindComputeLimitOverCap),
		txv1.IsKind(err, txv1.KindComputePriceOverCap):
		return err
	case txv1.IsKind(err, txv1.KindUnexpectedInstruction):
		return fmt.Errorf("unexpected instruction: %s transaction: %w", label, err)
	default:
		return fmt.Errorf("invalid payload: %s transaction: %w", label, err)
	}
}

// verifySessionSigners requires the channel payer's signature and every
// other client signature over the exact signed bytes; only the sponsor's
// slot 0 may still be empty.
func verifySessionSigners(session *SessionTransaction, payer solana.PublicKey, sponsored bool, label string) error {
	tx := session.Tx
	required := int(tx.Message.Header.NumRequiredSignatures)
	payerIndex := -1
	for index := 0; index < required && index < len(tx.Message.AccountKeys); index++ {
		if tx.Message.AccountKeys[index].Equals(payer) {
			payerIndex = index
		}
	}
	if payerIndex < 0 {
		return fmt.Errorf("invalid payload: channel payer is not a required %s transaction signer", label)
	}
	if payerIndex >= len(tx.Signatures) || tx.Signatures[payerIndex].IsZero() {
		return fmt.Errorf("invalid payload: channel payer signature is missing from the %s transaction", label)
	}
	var unsigned *solana.PublicKey
	if sponsored {
		unsigned = &tx.Message.AccountKeys[0]
	}
	if err := session.wire.VerifyClientSignatures(unsigned); err != nil {
		return fmt.Errorf("invalid payload: %s transaction signature verification failed: %w", label, err)
	}
	return nil
}

// cosignSessionTransaction fills the sponsor's slot-0 signature on a
// verified client-signed session transaction, in its own wire format.
func cosignSessionTransaction(session *SessionTransaction, feePayer solanatx.Signer) error {
	keys := session.wire.Message.AccountKeys
	if len(keys) == 0 || !keys[0].Equals(feePayer.PublicKey()) {
		return fmt.Errorf("session fee payer is not the transaction fee payer")
	}
	signature, err := feePayer.Sign(session.wire.Message.SignedBytes())
	if err != nil {
		return fmt.Errorf("co-sign session transaction: %w", err)
	}
	cosigned, err := session.wire.WithSignature(0, signature)
	if err != nil {
		return fmt.Errorf("co-sign session transaction: %w", err)
	}
	*session = *newSessionTransaction(cosigned)
	return nil
}

// sendSessionTransaction broadcasts a fully signed transaction in its own
// message version.
func sendSessionTransaction(ctx context.Context, rpcClient solanatx.RPCClient, wire *txv1.Transaction) error {
	_, err := txv1.Send(ctx, rpcClient, wire)
	return err
}

// topUpTransactionSignature is the transaction id of a base64 top-up, the
// dedupe key for exactly-once crediting; "" when undecodable (the verifier
// refuses those before any state changes).
func topUpTransactionSignature(encoded string) string {
	wire, err := txv1.DecodeBase64(encoded)
	if err != nil || len(wire.Signatures) == 0 {
		return ""
	}
	return wire.Signatures[0].String()
}
