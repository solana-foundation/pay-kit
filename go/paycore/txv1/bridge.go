package txv1

import (
	"context"
	"errors"
	"fmt"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
)

// The bridge between this package and the rest of the SDK: the wire
// advertisement type (paycore.TxVersion, parsed strictly from challenges and
// offers), the signature checks and co-signing every verifier runs, and a
// read-only solana-go view for the instruction walks written against
// solana-go types.

// Accepted resolves an advertised transactionVersions list (nil: absent) to
// the accepted set: [0] only when absent; a present, empty list accepts
// nothing (RULINGS T2).
func Accepted(advertised *[]paycore.TxVersion) []Version {
	if advertised == nil {
		return AcceptedVersions(nil, false)
	}
	versions := make([]Version, len(*advertised))
	for i, version := range *advertised {
		versions[i] = Version(version)
	}
	return AcceptedVersions(versions, true)
}

// NegotiateAdvertised picks the version a client builds: the highest
// advertised version the signer can sign (maxSignable nil: every version).
// A refusal carries paycore.ErrCodeUnsupportedTxVersion ("Clients MUST
// build one of the advertised versions").
func NegotiateAdvertised(advertised *[]paycore.TxVersion, maxSignable *paycore.TxVersion) (Version, error) {
	var max *Version
	if maxSignable != nil {
		value := Version(*maxSignable)
		max = &value
	}
	version, err := Negotiate(Accepted(advertised), max)
	if err != nil {
		return 0, paycore.WrapError(paycore.ErrCodeUnsupportedTxVersion, "unsupported transaction version", err)
	}
	return version, nil
}

// v1ViewTemplate is a solana-go message whose private version field holds
// an unknown version, so a view built from it refuses to serialize: the
// view is for reading, the wire is Transaction.Bytes.
var v1ViewTemplate = func() solana.Message {
	stub := make([]byte, 0, 1+3+1+32+1+1)
	stub = append(stub, v1Prefix, 0, 0, 0, 0)
	stub = append(stub, make([]byte, 32)...)
	stub = append(stub, 0, 0)
	var message solana.Message
	if err := message.UnmarshalWithDecoder(bin.NewBinDecoder(stub)); err != nil {
		panic(fmt.Sprintf("txv1: view template: %v", err))
	}
	if _, err := message.MarshalBinary(); err == nil {
		panic("txv1: the view template must not serialize through solana-go")
	}
	return message
}()

// SolanaView is a read-only solana-go view of the transaction (header,
// static keys, blockhash, instructions, signatures) for verifiers written
// against solana-go types. It refuses to serialize; use Bytes.
func (t *Transaction) SolanaView() *solana.Transaction {
	message := v1ViewTemplate
	message.Header = t.Message.Header
	message.AccountKeys = append(solana.PublicKeySlice(nil), t.Message.AccountKeys...)
	message.RecentBlockhash = t.Message.RecentBlockhash
	message.Instructions = make([]solana.CompiledInstruction, len(t.Message.Instructions))
	for i, ix := range t.Message.Instructions {
		accounts := make([]uint16, len(ix.Accounts))
		for j, index := range ix.Accounts {
			accounts[j] = uint16(index)
		}
		message.Instructions[i] = solana.CompiledInstruction{
			ProgramIDIndex: uint16(ix.ProgramIDIndex),
			Accounts:       accounts,
			Data:           append([]byte(nil), ix.Data...),
		}
	}
	return &solana.Transaction{Message: message, Signatures: append([]solana.Signature(nil), t.Signatures...)}
}

// Sendable returns the solana-go transaction for RPC calls that take one.
// solana-go serializes legacy and version 0 only, so version 1 has none.
func (t *Transaction) Sendable() (*solana.Transaction, error) {
	if t.Message.Format == FormatV1 {
		return nil, fmt.Errorf("version-1 transactions cannot be sent through a solana-go transaction")
	}
	return solanatx.DecodeTransaction(t.wire)
}

// RawSender is the RPC surface that submits wire bytes. A version-1
// transaction needs it: solana-go's typed transaction cannot encode one.
type RawSender interface {
	SendRawTransactionWithOpts(ctx context.Context, wire []byte, opts rpc.TransactionOpts) (solana.Signature, error)
}

// ErrNoRawSender refuses a version-1 broadcast over an RPC client that only
// sends solana-go transactions.
var ErrNoRawSender = errors.New("the RPC client cannot submit a version-1 transaction")

// Send broadcasts a fully signed transaction with a confirmed-commitment
// preflight, the way solanatx.SendTransaction does: legacy and version 0
// through the typed send, version 1 as its wire bytes through RawSender.
func Send(ctx context.Context, rpcClient solanatx.RPCClient, tx *Transaction) (solana.Signature, error) {
	if tx.Message.Format != FormatV1 {
		sendable, err := tx.Sendable()
		if err != nil {
			return solana.Signature{}, err
		}
		return solanatx.SendTransaction(ctx, rpcClient, sendable)
	}
	sender, ok := rpcClient.(RawSender)
	if !ok {
		return solana.Signature{}, ErrNoRawSender
	}
	return sender.SendRawTransactionWithOpts(ctx, tx.Bytes(), rpc.TransactionOpts{PreflightCommitment: rpc.CommitmentConfirmed})
}

// VerifyClientSignatures is solanatx.VerifyClientSignatures over the bytes
// this transaction's version signs: exactly the required count, every slot
// verifying except account zero when it is the server fee payer (which the
// server overwrites when it co-signs).
func (t *Transaction) VerifyClientSignatures(serverFeePayer *solana.PublicKey) error {
	required := int(t.Message.Header.NumRequiredSignatures)
	keys := t.Message.AccountKeys
	if required == 0 || len(t.Signatures) != required || len(keys) < required {
		return fmt.Errorf("%w: message requires %d signatures, transaction carries %d",
			solanatx.ErrSignatureVerification, required, len(t.Signatures))
	}
	for index, signature := range t.Signatures {
		key := keys[index]
		if serverFeePayer != nil && index == 0 {
			if !key.Equals(*serverFeePayer) {
				return fmt.Errorf("%w: account zero %s is not the server fee payer %s",
					solanatx.ErrSignatureVerification, key, *serverFeePayer)
			}
			continue
		}
		if !signature.Verify(key, t.Message.SignedBytes()) {
			return fmt.Errorf("%w: invalid client transaction signature for required signer %s",
				solanatx.ErrSignatureVerification, key)
		}
	}
	return nil
}

// VerifiedSignature is the transaction's identity, its first signature,
// only once every required signature verifies (solanatx.VerifiedSignature).
func (t *Transaction) VerifiedSignature() (solana.Signature, error) {
	if err := t.VerifyClientSignatures(nil); err != nil {
		return solana.Signature{}, err
	}
	return t.Signatures[0], nil
}

// Cosign returns a copy signed by signer in its required slot, re-encoded
// in the transaction's own wire format.
func (t *Transaction) Cosign(signer solanatx.Signer) (*Transaction, error) {
	required := int(t.Message.Header.NumRequiredSignatures)
	for i := 0; i < required && i < len(t.Message.AccountKeys); i++ {
		if !t.Message.AccountKeys[i].Equals(signer.PublicKey()) {
			continue
		}
		signature, err := signer.Sign(t.Message.SignedBytes())
		if err != nil {
			return nil, err
		}
		return t.WithSignature(i, signature)
	}
	return nil, fmt.Errorf("signer %s is not required by transaction", signer.PublicKey())
}
