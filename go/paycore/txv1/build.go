package txv1

import (
	"errors"
	"fmt"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
)

// BuildPartiallySigned compiles instructions with feePayer as the fee payer,
// signs signer's slot and leaves every other required signature zeroed (the
// sponsor co-signs later). Version 0 carries its compute budget as
// ComputeBudget instructions inside instructions; version 1 carries it in
// config, so instructions must not include any.
func BuildPartiallySigned(
	version Version,
	feePayer solana.PublicKey,
	instructions []solana.Instruction,
	blockhash solana.Hash,
	config Config,
	signer solanatx.Signer,
) (*Transaction, error) {
	switch version {
	case V0:
		return buildV0(feePayer, instructions, blockhash, signer)
	case V1:
		return buildV1(feePayer, instructions, blockhash, config, signer)
	default:
		return nil, fmt.Errorf("cannot build transaction version %d", version)
	}
}

func buildV0(feePayer solana.PublicKey, instructions []solana.Instruction, blockhash solana.Hash, signer solanatx.Signer) (*Transaction, error) {
	tx, err := solanatx.NewV0Transaction(instructions, blockhash, solana.TransactionPayer(feePayer))
	if err != nil {
		return nil, fmt.Errorf("compile version-0 transaction: %w", err)
	}
	if err := solanatx.SignTransaction(tx, signer); err != nil {
		return nil, err
	}
	wire, err := tx.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("encode version-0 transaction: %w", err)
	}
	decoded, err := Decode(wire)
	if err != nil {
		return nil, err
	}
	if err := CheckLimits(decoded, V0); err != nil {
		return nil, err
	}
	return decoded, nil
}

// buildV1 compiles like v1::Message::try_compile_with_config: key ordering
// is CompiledKeys::compile, which the legacy compiler shares, so the legacy
// message supplies header, keys and indexes.
func buildV1(feePayer solana.PublicKey, instructions []solana.Instruction, blockhash solana.Hash, config Config, signer solanatx.Signer) (*Transaction, error) {
	legacy, err := solana.NewTransaction(instructions, blockhash, solana.TransactionPayer(feePayer))
	if err != nil {
		return nil, fmt.Errorf("compile version-1 transaction: %w", err)
	}
	if len(legacy.Message.Instructions) > V1MaxInstructions || len(legacy.Message.AccountKeys) > V1MaxAddresses {
		return nil, errors.New("version-1 transaction exceeds the instruction or address limit")
	}
	message := Message{
		Format: FormatV1, Header: legacy.Message.Header, Config: config,
		RecentBlockhash: blockhash, AccountKeys: legacy.Message.AccountKeys,
	}
	for _, ix := range legacy.Message.Instructions {
		accounts := make([]uint8, len(ix.Accounts))
		for i, index := range ix.Accounts {
			accounts[i] = uint8(index) // bounded: at most V1MaxAddresses keys
		}
		message.Instructions = append(message.Instructions, Instruction{
			ProgramIDIndex: uint8(ix.ProgramIDIndex), Accounts: accounts, Data: []byte(ix.Data),
		})
	}
	for _, ix := range message.Instructions {
		if isComputeBudget(&message, ix) {
			return nil, errors.New("version-1 transactions carry their compute budget in the header, not as instructions")
		}
	}
	message.signed = encodeV1Message(&message)
	required := int(message.Header.NumRequiredSignatures)
	signatures := make([]solana.Signature, required)
	slot := -1
	for i := 0; i < required; i++ {
		if message.AccountKeys[i].Equals(signer.PublicKey()) {
			slot = i
		}
	}
	if slot < 0 {
		return nil, fmt.Errorf("signer %s is not a required signer of the transaction", signer.PublicKey())
	}
	signature, err := signer.Sign(message.signed)
	if err != nil {
		return nil, fmt.Errorf("sign version-1 transaction: %w", err)
	}
	signatures[slot] = signature
	wire := append([]byte{}, message.signed...)
	for _, sig := range signatures {
		wire = append(wire, sig[:]...)
	}
	tx := &Transaction{Message: message, Signatures: signatures, wire: wire}
	if err := CheckLimits(tx, V1); err != nil {
		return nil, err
	}
	return tx, nil
}
