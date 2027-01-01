// Package solanatx holds the protocol-agnostic Solana-toolchain glue
// shared by every protocol: a minimal Signer interface, an RPCClient
// interface mirroring the subset of gagliardetto's solana-go RPC client
// the SDK depends on, plus helpers to build SOL / SPL transfer /
// associated-token-account / compute-budget / memo instructions, decode
// transactions, split amounts, and run the simulate-broadcast-confirm
// sequence. It is a PayCore primitive and imports no protocol package;
// the public SDK surface lives in the protocols/* and pay-kit packages.
package solanatx

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/bits"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	computebudget "github.com/gagliardetto/solana-go/programs/compute-budget"
	"github.com/gagliardetto/solana-go/programs/system"
	"github.com/gagliardetto/solana-go/programs/token"
	token2022 "github.com/gagliardetto/solana-go/programs/token-2022"
	"github.com/gagliardetto/solana-go/rpc"
	"github.com/gagliardetto/solana-go/rpc/jsonrpc"

	"github.com/solana-foundation/pay-kit/go/paycore"
)

// Signer is the minimal signer surface shared by the client and server packages.
type Signer interface {
	PublicKey() solana.PublicKey
	Sign(payload []byte) (solana.Signature, error)
}

// RPCClient captures the RPC methods used by the SDK.
type RPCClient interface {
	GetAccountInfoWithOpts(context.Context, solana.PublicKey, *rpc.GetAccountInfoOpts) (*rpc.GetAccountInfoResult, error)
	GetLatestBlockhash(context.Context, rpc.CommitmentType) (*rpc.GetLatestBlockhashResult, error)
	GetSignatureStatuses(context.Context, bool, ...solana.Signature) (*rpc.GetSignatureStatusesResult, error)
	GetTransaction(context.Context, solana.Signature, *rpc.GetTransactionOpts) (*rpc.GetTransactionResult, error)
	SendTransactionWithOpts(context.Context, *solana.Transaction, rpc.TransactionOpts) (solana.Signature, error)
	SimulateTransactionWithOpts(context.Context, *solana.Transaction, *rpc.SimulateTransactionOpts) (*rpc.SimulateTransactionResponse, error)
}

// BuildSOLTransfer appends a native SOL transfer.
func BuildSOLTransfer(from, to solana.PublicKey, lamports uint64) (solana.Instruction, error) {
	return system.NewTransferInstruction(lamports, from, to).ValidateAndBuild()
}

// BuildComputeUnitLimit appends a compute budget limit instruction.
func BuildComputeUnitLimit(units uint32) (solana.Instruction, error) {
	return computebudget.NewSetComputeUnitLimitInstruction(units).ValidateAndBuild()
}

// BuildComputeUnitPrice appends a compute budget price instruction.
func BuildComputeUnitPrice(microLamports uint64) (solana.Instruction, error) {
	return computebudget.NewSetComputeUnitPriceInstruction(microLamports).ValidateAndBuild()
}

// BuildMemoInstruction builds a Solana Memo Program instruction.
func BuildMemoInstruction(memo string) (solana.Instruction, error) {
	if len([]byte(memo)) > 566 {
		return nil, fmt.Errorf("memo cannot exceed 566 bytes")
	}
	programID, err := solana.PublicKeyFromBase58(paycore.MemoProgram)
	if err != nil {
		return nil, err
	}
	return solana.NewInstruction(programID, solana.AccountMetaSlice{}, []byte(memo)), nil
}

// BuildCreateAssociatedTokenAccount creates an idempotent ATA create instruction.
func BuildCreateAssociatedTokenAccount(payer, wallet, mint, tokenProgram solana.PublicKey) (solana.Instruction, error) {
	ata, err := FindAssociatedTokenAddressWithProgram(wallet, mint, tokenProgram)
	if err != nil {
		return nil, err
	}
	return solana.NewInstruction(
		solana.SPLAssociatedTokenAccountProgramID,
		solana.AccountMetaSlice{
			solana.Meta(payer).WRITE().SIGNER(),
			solana.Meta(ata).WRITE(),
			solana.Meta(wallet),
			solana.Meta(mint),
			solana.Meta(solana.SystemProgramID),
			solana.Meta(tokenProgram),
		},
		[]byte{1},
	), nil
}

// BuildTransferChecked builds a token transfer checked instruction.
func BuildTransferChecked(amount uint64, decimals uint8, source, mint, destination, owner, tokenProgram solana.PublicKey) (solana.Instruction, error) {
	if tokenProgram.Equals(solana.TokenProgramID) {
		return token.NewTransferCheckedInstruction(amount, decimals, source, mint, destination, owner, nil).ValidateAndBuild()
	}
	if tokenProgram.Equals(solana.MustPublicKeyFromBase58(paycore.Token2022Program)) {
		return token2022.NewTransferCheckedInstruction(amount, decimals, source, mint, destination, owner, nil).ValidateAndBuild()
	}
	return nil, fmt.Errorf("unsupported token program %s", tokenProgram)
}

// FindAssociatedTokenAddress derives the ATA for a wallet and mint.
func FindAssociatedTokenAddress(wallet, mint solana.PublicKey) (solana.PublicKey, error) {
	ata, _, err := solana.FindAssociatedTokenAddress(wallet, mint)
	return ata, err
}

// FindAssociatedTokenAddressWithProgram derives an ATA for either Token or Token-2022.
func FindAssociatedTokenAddressWithProgram(wallet, mint, tokenProgram solana.PublicKey) (solana.PublicKey, error) {
	if tokenProgram.Equals(solana.TokenProgramID) {
		return FindAssociatedTokenAddress(wallet, mint)
	}
	address, _, err := solana.FindProgramAddress([][]byte{
		wallet[:],
		tokenProgram[:],
		mint[:],
	}, solana.SPLAssociatedTokenAccountProgramID)
	return address, err
}

// NewV0Transaction assembles a version 0 transaction with only static
// account keys (no address-table lookups). Clients never build legacy
// messages, so every client path builds through here; servers still accept
// legacy from pre-cutover clients (see DecodeTransaction).
func NewV0Transaction(instructions []solana.Instruction, recentBlockhash solana.Hash, opts ...solana.TransactionOption) (*solana.Transaction, error) {
	tx, err := solana.NewTransaction(instructions, recentBlockhash, opts...)
	if err != nil {
		return nil, err
	}
	tx.Message.SetVersion(solana.MessageVersionV0)
	return tx, nil
}

// EncodeTransactionBase64 returns a base64 wire transaction.
func EncodeTransactionBase64(tx *solana.Transaction) (string, error) {
	wire, err := tx.MarshalBinary()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(wire), nil
}

// DecodeTransaction decodes a wire transaction supplied by a client and
// enforces the message-version policy every server verifier shares: version
// 0 and legacy (unprefixed) messages are accepted, and any other version
// (version 1 is not implemented in Go) is rejected cleanly. A legacy message
// is policed exactly like version 0 (same size limit, ComputeBudget
// instructions in the body, no address lookup tables) and is kept only for
// existing clients: pay-kit clients never build one.
func DecodeTransaction(wire []byte) (*solana.Transaction, error) {
	tx := new(solana.Transaction)
	if err := tx.UnmarshalWithDecoder(bin.NewBinDecoder(wire)); err != nil {
		return nil, err
	}
	switch version := tx.Message.GetVersion(); version {
	case solana.MessageVersionLegacy, solana.MessageVersionV0:
		return tx, nil
	default:
		// solana-go stores the prefix byte minus 0x7f, so v0 is 1 and v1 is 2.
		return nil, fmt.Errorf("unsupported transaction message version %d", int(version)-1)
	}
}

// DecodeTransactionBase64 decodes a base64 wire transaction through
// DecodeTransaction.
func DecodeTransactionBase64(encoded string) (*solana.Transaction, error) {
	wire, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	return DecodeTransaction(wire)
}

// ErrMissingTransactionVersion is returned by CheckReportedVersion when a
// getTransaction result carries no version field; the text matches the Rust
// server (core::tx::check_reported_version).
var ErrMissingTransactionVersion = errors.New("RPC did not report the transaction version")

// CheckReportedVersion enforces the message-version policy on the version
// field of a getTransaction result, so signature-credential server paths
// apply the same policy as DecodeTransaction before consuming a landed
// transaction. version is the field as reported: nil when absent, "legacy"
// for a legacy message, or the numeric message version
// (rpc.TransactionVersion from a typed result, float64 from raw JSON).
// Legacy, 0 and 1 are accepted; a missing version is not, since nodes report
// one for every transaction once asked.
func CheckReportedVersion(version any) error {
	switch v := version.(type) {
	case nil:
		return ErrMissingTransactionVersion
	case rpc.TransactionVersion:
		if v == rpc.LegacyTransactionVersion || v == 0 || v == 1 {
			return nil
		}
	case float64:
		if v == 0 || v == 1 {
			return nil
		}
	case string:
		if v == "legacy" {
			return nil
		}
	}
	return fmt.Errorf("unsupported transaction version %v", version)
}

// SignTransaction signs a transaction for a single signer without requiring a solana.PrivateKey getter.
func SignTransaction(tx *solana.Transaction, signer Signer) error {
	message, err := tx.Message.MarshalBinary()
	if err != nil {
		return err
	}
	signature, err := signer.Sign(message)
	if err != nil {
		return err
	}
	signers := tx.Message.Signers()
	if len(tx.Signatures) != len(signers) {
		tx.Signatures = make([]solana.Signature, len(signers))
	}
	index := -1
	for i, key := range signers {
		if key.Equals(signer.PublicKey()) {
			index = i
			break
		}
	}
	if index < 0 {
		return fmt.Errorf("signer %s is not required by transaction", signer.PublicKey())
	}
	tx.Signatures[index] = signature
	return nil
}

// ErrSignatureVerification is wrapped by VerifyClientSignatures and
// VerifiedSignature when a transaction carries the wrong number of
// signatures or one that does not verify.
var ErrSignatureVerification = errors.New("transaction signature verification failed")

// VerifyClientSignatures checks the signatures a client placed on a
// transaction before the server claims, co-signs, simulates or sends it.
// The signature list must have exactly header.num_required_signatures
// entries. When serverFeePayer is non-nil it must be account key zero, and
// that one slot is not checked: the server always overwrites it with its
// own signature when it co-signs, so whatever the client put there
// (normally nothing) never names the payment. Every other required
// signature must verify against the exact message. A signature that does
// not verify names some other transaction, so a refusal here is definite:
// nothing was claimed and nothing was sent.
//
// It is the single signature check of every server verify path; the
// post-cosign VerifiedSignature is this check with no server slot.
func VerifyClientSignatures(tx *solana.Transaction, serverFeePayer *solana.PublicKey) error {
	required := int(tx.Message.Header.NumRequiredSignatures)
	keys := tx.Message.AccountKeys
	if required == 0 || len(tx.Signatures) != required || len(keys) < required {
		return fmt.Errorf("%w: message requires %d signatures, transaction carries %d",
			ErrSignatureVerification, required, len(tx.Signatures))
	}
	message, err := tx.Message.MarshalBinary()
	if err != nil {
		return fmt.Errorf("%w: serialize message: %w", ErrSignatureVerification, err)
	}
	for index, signature := range tx.Signatures {
		key := keys[index]
		if serverFeePayer != nil && index == 0 {
			if !key.Equals(*serverFeePayer) {
				return fmt.Errorf("%w: account zero %s is not the server fee payer %s",
					ErrSignatureVerification, key, *serverFeePayer)
			}
			continue
		}
		if !signature.Verify(key, message) {
			return fmt.Errorf("%w: invalid client transaction signature for required signer %s",
				ErrSignatureVerification, key)
		}
	}
	return nil
}

// VerifiedSignature returns the transaction's identity, its first signature,
// only once every signature the message requires is present and verifies
// against the exact message. Call it after the server has co-signed its own
// slot: it is the only source of the key a settlement claims, so nothing can
// be claimed, recorded pending or sent on a signature that does not belong
// to this message. A forged slot-0 signature copied from a landed
// transaction would otherwise name the payment, and a retry would be
// reconciled on that other transaction's status. A refusal here is definite:
// nothing was claimed and nothing was sent.
func VerifiedSignature(tx *solana.Transaction) (solana.Signature, error) {
	if err := VerifyClientSignatures(tx, nil); err != nil {
		return solana.Signature{}, err
	}
	return tx.Signatures[0], nil
}

// ResolveTokenProgram resolves the mint owner into the token program ID.
func ResolveTokenProgram(ctx context.Context, rpcClient RPCClient, mint solana.PublicKey, tokenProgramHint string) (solana.PublicKey, error) {
	if tokenProgramHint != "" {
		return solana.PublicKeyFromBase58(tokenProgramHint)
	}
	account, err := rpcClient.GetAccountInfoWithOpts(ctx, mint, &rpc.GetAccountInfoOpts{
		Commitment: rpc.CommitmentConfirmed,
		Encoding:   solana.EncodingBase64,
	})
	if err != nil {
		return solana.PublicKey{}, err
	}
	if account.Value == nil {
		return solana.PublicKey{}, fmt.Errorf("mint account not found")
	}
	switch account.Value.Owner.String() {
	case paycore.TokenProgram:
		return solana.TokenProgramID, nil
	case paycore.Token2022Program:
		return solana.MustPublicKeyFromBase58(paycore.Token2022Program), nil
	default:
		return solana.PublicKey{}, fmt.Errorf("unsupported mint owner %s", account.Value.Owner)
	}
}

// MintInfo is the subset of an SPL mint account a payment builder or
// verifier needs: the owning token program and the mint's decimals.
type MintInfo struct {
	TokenProgram solana.PublicKey
	Decimals     uint8
}

// mintAccountSize is the base SPL mint layout length (Token-2022 mints may
// carry extensions after it); decimals live at byte 44 and is_initialized
// at byte 45.
const mintAccountSize = 82

// FetchMint reads a mint account and returns its token program and
// decimals. It fails when the account does not exist, is owned by neither
// the Token nor the Token-2022 program, or is not an initialized mint, so
// callers never fall back to a guessed program or decimals.
func FetchMint(ctx context.Context, rpcClient RPCClient, mint solana.PublicKey) (MintInfo, error) {
	account, err := rpcClient.GetAccountInfoWithOpts(ctx, mint, &rpc.GetAccountInfoOpts{
		Commitment: rpc.CommitmentConfirmed,
		Encoding:   solana.EncodingBase64,
	})
	if err != nil {
		return MintInfo{}, err
	}
	if account == nil || account.Value == nil {
		return MintInfo{}, fmt.Errorf("mint account not found")
	}
	var program solana.PublicKey
	switch account.Value.Owner.String() {
	case paycore.TokenProgram:
		program = solana.TokenProgramID
	case paycore.Token2022Program:
		program = solana.MustPublicKeyFromBase58(paycore.Token2022Program)
	default:
		return MintInfo{}, fmt.Errorf("unsupported mint owner %s", account.Value.Owner)
	}
	var data []byte
	if account.Value.Data != nil {
		data = account.Value.Data.GetBinary()
	}
	if len(data) < mintAccountSize || data[45] != 1 {
		return MintInfo{}, fmt.Errorf("account %s is not an initialized mint", mint)
	}
	return MintInfo{TokenProgram: program, Decimals: data[44]}, nil
}

// ResolveRecentBlockhash returns the provided blockhash or fetches one from RPC.
func ResolveRecentBlockhash(ctx context.Context, rpcClient RPCClient, provided string) (solana.Hash, error) {
	if provided != "" {
		return solana.HashFromBase58(provided)
	}
	out, err := rpcClient.GetLatestBlockhash(ctx, rpc.CommitmentConfirmed)
	if err != nil {
		return solana.Hash{}, err
	}
	return out.Value.Blockhash, nil
}

// WaitForConfirmation polls the RPC until a signature reaches confirmed/finalized.
func WaitForConfirmation(ctx context.Context, rpcClient RPCClient, signature solana.Signature) error {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		out, err := rpcClient.GetSignatureStatuses(ctx, true, signature)
		if err == nil && out != nil && len(out.Value) > 0 && out.Value[0] != nil {
			status := out.Value[0]
			if status.Err != nil {
				return fmt.Errorf("transaction failed on-chain: %v", status.Err)
			}
			if status.ConfirmationStatus == rpc.ConfirmationStatusConfirmed || status.ConfirmationStatus == rpc.ConfirmationStatusFinalized || status.Confirmations == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// SimulateTransaction runs preflight simulation.
func SimulateTransaction(ctx context.Context, rpcClient RPCClient, tx *solana.Transaction) error {
	out, err := rpcClient.SimulateTransactionWithOpts(ctx, tx, &rpc.SimulateTransactionOpts{
		Commitment: rpc.CommitmentConfirmed,
		SigVerify:  true,
	})
	if err != nil {
		return err
	}
	if out != nil && out.Value != nil && out.Value.Err != nil {
		return fmt.Errorf("simulation failed: %v", out.Value.Err)
	}
	return nil
}

// SendTransaction submits the transaction to the cluster.
func SendTransaction(ctx context.Context, rpcClient RPCClient, tx *solana.Transaction) (solana.Signature, error) {
	var asked, connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { asked.Store(true) },
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	})
	signature, err := rpcClient.SendTransactionWithOpts(ctx, tx, rpc.TransactionOpts{
		SkipPreflight:       false,
		PreflightCommitment: rpc.CommitmentConfirmed,
	})
	if err != nil && asked.Load() && !connected.Load() {
		err = &noConnectionError{err}
	}
	return signature, err
}

// noConnectionError marks a send that ended before it had a connection. The
// error itself does not tell: a deadline that ends the connect reads like one
// that ends the wait for the answer.
type noConnectionError struct{ error }

func (e *noConnectionError) Unwrap() error { return e.error }

// sendPreflightFailureCode is the JSON-RPC error code a node returns when
// sendTransaction's preflight simulation rejects the transaction.
const sendPreflightFailureCode = -32002

// IsPreflightRejection reports whether a sendTransaction error is a
// preflight rejection: the one send failure that proves the node did not
// forward the transaction. Any other error (a lost response, a timeout, a
// 5xx from a proxy that already forwarded it) leaves the outcome unknown.
func IsPreflightRejection(err error) bool {
	var rpcErr *jsonrpc.RPCError
	return errors.As(err, &rpcErr) && rpcErr.Code == sendPreflightFailureCode
}

// IsRefused reports whether a sendTransaction error is a node's verdict on the
// transaction itself: preflight (see [IsPreflightRejection]), signature
// verification or decoding failed. It was not forwarded, and sending the same
// bytes again does not help. A node that already processed the transaction
// also answers with the preflight code; that is not a refusal.
func IsRefused(err error) bool {
	var rpcErr *jsonrpc.RPCError
	if !errors.As(err, &rpcErr) || isAlreadyProcessed(rpcErr) {
		return false
	}
	switch rpcErr.Code {
	case sendPreflightFailureCode, -32003, -32602:
		return true
	}
	return false
}

// IsNotSent reports whether an error of [SendTransaction] proves that no node took
// the transaction: a refusal (see [IsRefused]), a denied or rate-limited
// request, an unhealthy node, or a connection that was never made. Any other
// error leaves it open.
func IsNotSent(err error) bool {
	if IsRefused(err) {
		return true
	}
	var httpErr *jsonrpc.HTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.Code {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
			return true
		}
		return false
	}
	var rpcErr *jsonrpc.RPCError
	if errors.As(err, &rpcErr) {
		switch rpcErr.Code {
		case http.StatusTooManyRequests, -32429, -32005:
			return true
		}
		return isRateLimit(rpcErr)
	}
	var noConnection *noConnectionError
	return errors.As(err, &noConnection)
}

// isRateLimit reads the message: the client drops the HTTP status of an answer
// with a JSON-RPC body, and providers use codes of their own.
func isRateLimit(err *jsonrpc.RPCError) bool {
	message := strings.ToLower(err.Message)
	return strings.Contains(message, "rate limit") || strings.Contains(message, "request limit") ||
		strings.Contains(message, "too many requests")
}

func isAlreadyProcessed(err *jsonrpc.RPCError) bool {
	message := strings.ToLower(err.Message)
	return strings.Contains(message, "already been processed") || strings.Contains(message, "already processed")
}

// FetchTransaction reads a confirmed transaction back by signature and
// returns it decoded plus meta. The version the RPC reports is checked with
// CheckReportedVersion and the returned wire bytes go through
// DecodeTransaction, so a landed transaction is held to the same version
// policy as client-supplied bytes.
func FetchTransaction(ctx context.Context, rpcClient RPCClient, signature solana.Signature) (*solana.Transaction, *rpc.TransactionMeta, error) {
	maxVersion := uint64(1)
	result, err := rpcClient.GetTransaction(ctx, signature, &rpc.GetTransactionOpts{
		Commitment:                     rpc.CommitmentConfirmed,
		Encoding:                       solana.EncodingBase64,
		MaxSupportedTransactionVersion: &maxVersion,
	})
	if err != nil {
		return nil, nil, err
	}
	if result == nil || result.Transaction == nil {
		return nil, nil, errors.New("RPC returned no transaction")
	}
	// solana-go decodes an absent version field as 0; the wire decode below
	// still applies the version policy to the bytes themselves.
	if err := CheckReportedVersion(result.Version); err != nil {
		return nil, nil, err
	}
	tx, err := DecodeTransaction(result.Transaction.GetBinary())
	if err != nil {
		return nil, nil, err
	}
	return tx, result.Meta, nil
}

// MaxSplits is the spec's bound: "at most 8 additional payment splits".
const MaxSplits = 8

// SplitAmounts computes the primary transfer amount and validates the split set.
func SplitAmounts(total uint64, splits []paycore.Split) (uint64, error) {
	if len(splits) > MaxSplits {
		return 0, paycore.NewError(paycore.ErrCodeTooManySplits, fmt.Sprintf("splits exceed maximum of %d entries", MaxSplits))
	}
	var splitTotal uint64
	for _, split := range splits {
		amount, err := strconv.ParseUint(split.Amount, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid split amount %q", split.Amount)
		}
		sum, carry := bits.Add64(splitTotal, amount, 0)
		if carry != 0 {
			return 0, paycore.NewError(paycore.ErrCodeSplitsExceed, "splits consume the entire amount")
		}
		splitTotal = sum
	}
	if splitTotal >= total {
		return 0, paycore.NewError(paycore.ErrCodeSplitsExceed, "splits consume the entire amount")
	}
	return total - splitTotal, nil
}
