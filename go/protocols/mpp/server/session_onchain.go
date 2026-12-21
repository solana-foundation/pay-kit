package server

// On-chain verification for the session intent: the pre-broadcast checks on
// client-built open and top-up transactions, the co-signature of a sponsored
// transaction, and the verifiers that broadcast, confirm and compare the
// confirmed channel account before local state changes.
//
// Funding verification fails closed. Each transaction must be an accepted
// message version with static accounts, use the challenged blockhash (open),
// name the expected fee payer, contain exactly the declared channel
// instruction (plus bounded ComputeBudget instructions), grant no account a
// privilege that instruction does not use, and carry every client signature.

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// versionedMessagePrefix marks a versioned message; the low bits carry the
// version.
const versionedMessagePrefix byte = 0x80

// maxV0TransactionBytes is the version-0 wire size limit.
const maxV0TransactionBytes = 1232

// openDataPrefixBytes is [discriminator u8][salt u64][deposit u64]
// [gracePeriod u32][openSlot u64], shared by the V1 and hooked opens.
const openDataPrefixBytes = 1 + 8 + 8 + 4 + 8

// openAccountMinimum is the account count up to the token program slot.
const openAccountMinimum = 9

// decodeSessionTransaction decodes a base64 session transaction and admits
// its envelope: an accepted version (legacy never), static accounts, the
// size limit, and a compute budget within the caps (the price cap lower
// when the server sponsors fees).
func decodeSessionTransaction(encoded, label string, accepted []intents.TransactionVersion, sponsored bool) (*solana.Transaction, error) {
	wire, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid payload: decode %s transaction: %w", label, err)
	}
	// A version-1 transaction (SIMD-0385) leads with its version byte; this
	// server accepts version 0 only, so it is refused by version, not as an
	// undecodable payload.
	if len(wire) > 0 && wire[0] == versionedMessagePrefix|1 {
		return nil, fmt.Errorf("transaction version 1 is not accepted; accepted versions: %v", accepted)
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
	return tx, nil
}

func acceptsVersion(accepted []intents.TransactionVersion, version intents.TransactionVersion) bool {
	for _, v := range accepted {
		if v == version {
			return true
		}
	}
	return false
}

// requireBudgetPrefix requires ComputeBudget instructions to lead the
// message, at most one of each operation, a positive unit limit, and the
// unit limit before the unit price.
func requireBudgetPrefix(tx *solana.Transaction) error {
	var seen [256]bool
	leading := true
	for _, ix := range tx.Message.Instructions {
		program, err := resolveProgramID(tx, ix.ProgramIDIndex)
		if err != nil {
			return err
		}
		if !program.Equals(computeBudgetProgramID) {
			leading = false
			continue
		}
		if !leading {
			return fmt.Errorf("unexpected instruction: ComputeBudget instructions must lead the transaction")
		}
		operation := ix.Data[0]
		if seen[operation] {
			return fmt.Errorf("unexpected instruction: duplicate ComputeBudget operation %d", operation)
		}
		seen[operation] = true
		if operation == computeUnitLimitTag && binary.LittleEndian.Uint32(ix.Data[1:5]) == 0 {
			return fmt.Errorf("invalid payload: compute unit limit must be positive")
		}
	}
	if seen[computeUnitLimitTag] && seen[computeUnitPriceTag] && !isComputeUnitLimit(tx, tx.Message.Instructions[0]) {
		return fmt.Errorf("unexpected instruction: SetComputeUnitLimit must precede SetComputeUnitPrice")
	}
	return nil
}

const (
	computeUnitLimitTag byte = 2
	computeUnitPriceTag byte = 3
)

func isComputeUnitLimit(tx *solana.Transaction, ix solana.CompiledInstruction) bool {
	program, err := resolveProgramID(tx, ix.ProgramIDIndex)
	return err == nil && program.Equals(computeBudgetProgramID) && len(ix.Data) > 0 && ix.Data[0] == computeUnitLimitTag
}

// channelInstruction finds the single non-ComputeBudget instruction, which
// must target program with discriminator; anything else is refused.
func channelInstruction(tx *solana.Transaction, program solana.PublicKey, discriminator byte, label string) (solana.CompiledInstruction, error) {
	var found *solana.CompiledInstruction
	for i := range tx.Message.Instructions {
		ix := tx.Message.Instructions[i]
		target, err := resolveProgramID(tx, ix.ProgramIDIndex)
		if err != nil {
			return solana.CompiledInstruction{}, err
		}
		if target.Equals(computeBudgetProgramID) {
			continue
		}
		if !target.Equals(program) || len(ix.Data) == 0 || ix.Data[0] != discriminator || found != nil {
			return solana.CompiledInstruction{}, fmt.Errorf("unexpected instruction: %s transaction must contain exactly one %s instruction", label, label)
		}
		found = &ix
	}
	if found == nil {
		return solana.CompiledInstruction{}, fmt.Errorf("unexpected instruction: no payment-channels %s instruction found", label)
	}
	return *found, nil
}

// instructionAccounts resolves an instruction's account indexes.
func instructionAccounts(tx *solana.Transaction, ix solana.CompiledInstruction) ([]solana.PublicKey, error) {
	keys := tx.Message.AccountKeys
	out := make([]solana.PublicKey, 0, len(ix.Accounts))
	for _, index := range ix.Accounts {
		if int(index) >= len(keys) {
			return nil, fmt.Errorf("invalid payload: instruction account index %d out of range", index)
		}
		out = append(out, keys[index])
	}
	return out, nil
}

// VerifyOpenTx checks a client-built open transaction against the open the
// server accepts (ValidateOpenRequest's params) and the challenged
// blockhash. It returns the decoded transaction, ready to co-sign.
func (s *SessionServer) VerifyOpenTx(payload *intents.OpenPayload, params paymentchannels.OpenChannelParams, recentBlockhash string) (*solana.Transaction, error) {
	sponsored := s.config.FeePayer != nil
	tx, err := decodeSessionTransaction(payload.Transaction, "open", s.acceptedVersions(), sponsored)
	if err != nil {
		return nil, err
	}
	if tx.Message.RecentBlockhash.String() != recentBlockhash {
		return nil, fmt.Errorf("open transaction does not use the challenged recentBlockhash")
	}
	feePayer := params.RentPayer
	if len(tx.Message.AccountKeys) == 0 || !tx.Message.AccountKeys[0].Equals(feePayer) {
		return nil, fmt.Errorf("transaction fee payer does not match the challenge policy")
	}
	expected, err := s.expectedOpenInstruction(params)
	if err != nil {
		return nil, err
	}
	expectedData, err := expected.Data()
	if err != nil {
		return nil, err
	}
	open, err := channelInstruction(tx, params.ProgramID, expectedData[0], "open")
	if err != nil {
		return nil, err
	}
	if err := checkOpenInstruction(tx, open, payload, params, expected, expectedData); err != nil {
		return nil, err
	}
	// Privileges after the instruction allowlist, so an unexpected
	// instruction is reported as one rather than by the accounts it adds.
	if err := verifyChannelPrivileges(tx, expected, feePayer); err != nil {
		return nil, err
	}
	if err := verifySessionSigners(tx, params.Payer, sponsored, "open"); err != nil {
		return nil, err
	}
	return tx, nil
}

// checkOpenInstruction binds the open instruction's accounts and arguments
// to the declared terms, slot by slot (so each mismatch is named), then
// requires the instruction to be exactly the expected one.
func checkOpenInstruction(tx *solana.Transaction, open solana.CompiledInstruction, payload *intents.OpenPayload,
	params paymentchannels.OpenChannelParams, expected solana.Instruction, expectedData []byte) error {
	accounts, err := instructionAccounts(tx, open)
	if err != nil {
		return err
	}
	if len(accounts) < openAccountMinimum || len(open.Data) < openDataPrefixBytes {
		return fmt.Errorf("open instruction is truncated (%d accounts, %d data bytes)", len(accounts), len(open.Data))
	}
	named := []struct {
		got, want solana.PublicKey
		name      string
	}{
		{accounts[0], params.Payer, "payer"},
		{accounts[1], params.RentPayer, "rentPayer"},
		{accounts[2], params.Payee, "payee"},
		{accounts[3], params.Mint, "mint"},
		{accounts[4], params.AuthorizedSigner, "authorizedSigner"},
		{accounts[8], params.TokenProgram, "tokenProgram"},
	}
	for _, slot := range named {
		if !slot.got.Equals(slot.want) {
			return fmt.Errorf("open instruction %s %s does not match the declared %s", slot.name, slot.got, slot.want)
		}
	}
	if err := checkOpenArguments(open.Data, payload); err != nil {
		return err
	}
	derived, _, err := paymentchannels.FindChannelPDAForProgram(accounts[0], accounts[2], accounts[3], accounts[4],
		binary.LittleEndian.Uint64(open.Data[1:9]), binary.LittleEndian.Uint64(open.Data[21:29]), params.ProgramID)
	if err != nil {
		return err
	}
	if !derived.Equals(accounts[5]) || accounts[5].String() != payload.ChannelID {
		return fmt.Errorf("open instruction channel %s does not match the derived channel PDA %s", accounts[5], derived)
	}
	if !sameAccounts(accounts, expected.Accounts()) || string(open.Data) != string(expectedData) {
		return fmt.Errorf("open instruction does not exactly match the declared channel terms")
	}
	return nil
}

// checkOpenArguments binds the instruction arguments to the payload.
func checkOpenArguments(data []byte, payload *intents.OpenPayload) error {
	deposit, err := payload.DepositBaseUnits()
	if err != nil {
		return err
	}
	switch {
	case binary.LittleEndian.Uint64(data[9:17]) != deposit:
		return fmt.Errorf("open instruction deposit does not match depositAmount")
	case binary.LittleEndian.Uint64(data[1:9]) != uint64(payload.Salt):
		return fmt.Errorf("open instruction salt does not match the payload salt")
	case binary.LittleEndian.Uint32(data[17:21]) != payload.GracePeriodSeconds:
		return fmt.Errorf("open instruction gracePeriod does not match gracePeriodSeconds")
	case binary.LittleEndian.Uint64(data[21:29]) != uint64(payload.OpenSlot):
		return fmt.Errorf("open instruction openSlot does not match the payload openSlot")
	}
	return nil
}

func sameAccounts(actual []solana.PublicKey, expected []*solana.AccountMeta) bool {
	if len(actual) != len(expected) {
		return false
	}
	for i, meta := range expected {
		if !actual[i].Equals(meta.PublicKey) {
			return false
		}
	}
	return true
}

// verifyChannelPrivileges requires every account's signer and writable
// flags to be exactly what the fee payer and the expected channel
// instruction need, so the message grants no unused privilege.
func verifyChannelPrivileges(tx *solana.Transaction, expected solana.Instruction, feePayer solana.PublicKey) error {
	header := tx.Message.Header
	keys := tx.Message.AccountKeys
	required := int(header.NumRequiredSignatures)
	writableSigned := required - int(header.NumReadonlySignedAccounts)
	writableUnsignedEnd := len(keys) - int(header.NumReadonlyUnsignedAccounts)
	for index, key := range keys {
		signer := index < required
		writable := index < writableUnsignedEnd
		if signer {
			writable = index < writableSigned
		}
		expectedSigner, expectedWritable := key.Equals(feePayer), key.Equals(feePayer)
		for _, meta := range expected.Accounts() {
			if meta.PublicKey.Equals(key) {
				expectedSigner = expectedSigner || meta.IsSigner
				expectedWritable = expectedWritable || meta.IsWritable
			}
		}
		if signer != expectedSigner || writable != expectedWritable {
			return fmt.Errorf("channel transaction account privileges do not match committed policy")
		}
	}
	return nil
}

// verifySessionSigners requires the channel payer's signature and every
// other client signature; only the sponsor's slot 0 may still be empty.
func verifySessionSigners(tx *solana.Transaction, payer solana.PublicKey, sponsored bool, label string) error {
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
	if err := solanatx.VerifyClientSignatures(tx, unsigned); err != nil {
		return fmt.Errorf("invalid payload: %s transaction signature verification failed: %w", label, err)
	}
	return nil
}

// cosignSessionTransaction fills the sponsor's slot-0 signature on a
// verified client-signed session transaction.
func cosignSessionTransaction(tx *solana.Transaction, feePayer solanatx.Signer) error {
	if len(tx.Message.AccountKeys) == 0 || !tx.Message.AccountKeys[0].Equals(feePayer.PublicKey()) {
		return fmt.Errorf("session fee payer is not the transaction fee payer")
	}
	message, err := tx.Message.MarshalBinary()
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

// PrepareOpenTransaction runs the transaction half of the open checks and
// co-signs a sponsored open in memory; it returns what the server would
// broadcast.
func (s *SessionServer) PrepareOpenTransaction(payload *intents.OpenPayload, params paymentchannels.OpenChannelParams, recentBlockhash string) (*solana.Transaction, error) {
	tx, err := s.VerifyOpenTx(payload, params, recentBlockhash)
	if err != nil {
		return nil, err
	}
	if s.config.FeePayer != nil {
		if err := cosignSessionTransaction(tx, s.config.FeePayer); err != nil {
			return nil, err
		}
	}
	return tx, nil
}

// VerifyOpenPreBroadcast runs every check ProcessOpen makes on an open
// credential before it broadcasts: the credential against the challenge,
// then the transaction. The window against the live cluster slot needs RPC
// and is not part of it.
func (s *SessionServer) VerifyOpenPreBroadcast(payload *intents.OpenPayload, open SessionOpenContext) (*solana.Transaction, error) {
	validated, err := s.ValidateOpenRequest(payload, open)
	if err != nil {
		return nil, err
	}
	return s.PrepareOpenTransaction(payload, validated.Params, open.RecentBlockhash)
}

// VerifyOpenTransactionPreBroadcast checks the open parameters the payload
// declares, then the transaction against challengedBlockhash.
func (s *SessionServer) VerifyOpenTransactionPreBroadcast(payload *intents.OpenPayload, challengedBlockhash string) (*solana.Transaction, error) {
	params, err := s.PaymentChannelOpenParams(payload)
	if err != nil {
		return nil, err
	}
	return s.PrepareOpenTransaction(payload, params, challengedBlockhash)
}

// PrepareTopUpTransaction runs every check on a topUp transaction before it
// broadcasts: an accepted envelope, the fee payer the stored channel
// implies (its sponsor rent payer, else the payer), exactly the top-up for
// amount with matching privileges, and the client's signatures. A
// sponsored top-up is co-signed in memory.
func (s *SessionServer) PrepareTopUpTransaction(payload *intents.TopUpPayload, state ChannelState, amount uint64) (*solana.Transaction, error) {
	payer, err := parseSessionPubkey(state.Payer, "payer")
	if err != nil {
		return nil, err
	}
	feePayer, signer, err := s.topUpFeePayer(state, payer)
	if err != nil {
		return nil, err
	}
	expected, err := s.expectedTopUpInstruction(payload, payer, amount)
	if err != nil {
		return nil, err
	}
	tx, err := decodeSessionTransaction(payload.Transaction, "top-up", s.acceptedVersions(), signer != nil)
	if err != nil {
		return nil, err
	}
	if len(tx.Message.AccountKeys) == 0 || !tx.Message.AccountKeys[0].Equals(feePayer) {
		return nil, fmt.Errorf("top-up transaction fee payer does not match the challenge policy")
	}
	if err := checkTopUpInstruction(tx, expected); err != nil {
		return nil, err
	}
	if err := verifyChannelPrivileges(tx, expected, feePayer); err != nil {
		return nil, err
	}
	if err := verifySessionSigners(tx, payer, signer != nil, "top-up"); err != nil {
		return nil, err
	}
	if signer != nil {
		if err := cosignSessionTransaction(tx, signer); err != nil {
			return nil, err
		}
	}
	return tx, nil
}

// topUpFeePayer is the fee payer the stored channel implies, and the
// server signer that must co-sign when it is the sponsor.
func (s *SessionServer) topUpFeePayer(state ChannelState, payer solana.PublicKey) (solana.PublicKey, solanatx.Signer, error) {
	sponsor := s.config.FeePayer
	if sponsor != nil && sponsor.PublicKey().Equals(payer) {
		return solana.PublicKey{}, nil, fmt.Errorf("payment-channel payer must differ from the sponsored fee payer")
	}
	rentPayer := state.RentPayer
	if rentPayer == "" {
		rentPayer = state.Payer
	}
	stored, err := parseSessionPubkey(rentPayer, "rentPayer")
	if err != nil {
		return solana.PublicKey{}, nil, err
	}
	switch {
	case sponsor != nil && sponsor.PublicKey().Equals(stored):
		return stored, sponsor, nil
	case stored.Equals(payer):
		return payer, nil, nil
	case sponsor != nil:
		return solana.PublicKey{}, nil, fmt.Errorf("configured session fee payer does not match the channel rentPayer")
	default:
		return solana.PublicKey{}, nil, fmt.Errorf("sponsored session top-up requires the channel fee-payer signer")
	}
}

func (s *SessionServer) expectedTopUpInstruction(payload *intents.TopUpPayload, payer solana.PublicKey, amount uint64) (solana.Instruction, error) {
	channel, err := parseSessionPubkey(payload.ChannelID, "channelId")
	if err != nil {
		return nil, err
	}
	mint, err := s.mint()
	if err != nil {
		return nil, err
	}
	tokenProgram, err := s.tokenProgram()
	if err != nil {
		return nil, err
	}
	deployment, err := s.deployment()
	if err != nil {
		return nil, err
	}
	params := paymentchannels.TopUpParams{
		Payer: payer, Channel: channel, Mint: mint, Amount: amount,
		TokenProgram: tokenProgram, ProgramID: deployment.ProgramID(),
	}
	if deployment.Version() == paymentchannels.ChannelVersion2 {
		return paymentchannels.BuildTopUpWithHooksInstruction(params, *s.config.ChannelHooks)
	}
	return paymentchannels.BuildTopUpInstruction(params)
}

// checkTopUpInstruction requires exactly the expected top-up instruction.
func checkTopUpInstruction(tx *solana.Transaction, expected solana.Instruction) error {
	data, err := expected.Data()
	if err != nil {
		return err
	}
	topUp, err := channelInstruction(tx, expected.ProgramID(), data[0], "top-up")
	if err != nil {
		return err
	}
	accounts, err := instructionAccounts(tx, topUp)
	if err != nil {
		return err
	}
	if !sameAccounts(accounts, expected.Accounts()) {
		return fmt.Errorf("top-up transaction accounts do not match the stored channel")
	}
	if string(topUp.Data) != string(data) {
		return fmt.Errorf("top-up transaction amount does not match additionalAmount")
	}
	return nil
}

// VerifyTopUpPreBroadcast runs every check ProcessTopUp makes before it
// broadcasts: a positive additionalAmount for a stored open channel, then
// the transaction (co-signed in memory when sponsored).
func (s *SessionServer) VerifyTopUpPreBroadcast(ctx context.Context, payload *intents.TopUpPayload) (*solana.Transaction, error) {
	state, amount, err := s.TopUpChannel(ctx, payload)
	if err != nil {
		return nil, err
	}
	return s.PrepareTopUpTransaction(payload, state, amount)
}

// topUpTransactionSignature is the transaction id of a base64 top-up, the
// dedupe key for exactly-once crediting; "" when undecodable (the verifier
// refuses those before any state changes).
func topUpTransactionSignature(encoded string) string {
	tx, err := solanatx.DecodeTransactionBase64(encoded)
	if err != nil || len(tx.Signatures) == 0 {
		return ""
	}
	return tx.Signatures[0].String()
}
