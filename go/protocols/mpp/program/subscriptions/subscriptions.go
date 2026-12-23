// Package subscriptions holds the typed helpers for the subscriptions
// program the MPP subscription intent (draft-solana-subscription-00) runs
// on: the program id, PDA derivations, instruction discriminators, the
// #[repr(C, packed)] instruction-data encoders, the instruction builders an
// activation transaction is made of, and the account decoders the client
// (Plan, SubscriptionAuthority) and server (SubscriptionDelegation,
// SubscriptionAuthority) read.
//
// It mirrors rust/crates/kit/src/mpp/program/subscriptions.rs. Every integer
// is little-endian with no padding. There is no generated Go client for this
// program: the account metas below are written by hand from the program,
// not the vendored IDL, which marks the cancel subscriber read-only although
// the program refunds rent to it (see BuildCancelSubscription).
package subscriptions

import (
	"encoding/binary"
	"fmt"

	solana "github.com/gagliardetto/solana-go"
)

// ProgramID is the canonical deployment of the subscriptions program.
const ProgramID = "De1egAFMkMWZSN5rYXRj9CAdheBamobVNubTsi9avR44"

// Program ids the activation transaction references.
const (
	AssociatedTokenProgramID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
	SystemProgramID          = "11111111111111111111111111111111"
	MemoProgramID            = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
	ComputeBudgetProgramID   = "ComputeBudget111111111111111111111111111111"
)

// PDA seeds.
var (
	seedSubscriptionAuthority  = []byte("SubscriptionAuthority")
	seedSubscriptionDelegation = []byte("subscription")
	seedPlan                   = []byte("plan")
	seedEventAuthority         = []byte("event_authority")
)

// Single-byte instruction discriminators of the subscriptions program.
const (
	InstructionInitializeSubscriptionAuthority byte = 0
	InstructionTransferSubscription            byte = 10
	InstructionSubscribe                       byte = 11
	InstructionCancelSubscription              byte = 12
)

// Instruction data lengths, discriminator included.
const (
	SubscribeDataLen = 1 + 8 + 1 + 32 + 8 + 8 + 8 + 8
	TransferDataLen  = 1 + 8 + 32 + 32
)

// Account layouts.
const (
	// SubscriptionAuthorityLen is discriminator(1) + user(32) + token_mint(32)
	// + payer(32) + bump(1) + init_id(8).
	SubscriptionAuthorityLen          = 106
	subscriptionAuthorityInitIDOffset = 98
	// SubscriptionDelegationLen is header(107) + terms(24) + pulled(8) +
	// current_period_start_ts(8) + expires_at_ts(8).
	SubscriptionDelegationLen           = 155
	SubscriptionDelegationDiscriminator = 4
	SubscriptionDelegationVersion       = 1
	// PlanDiscriminator and PlanStatusActive identify a live Plan account.
	PlanDiscriminator = 1
	PlanStatusActive  = 1
	// MaxPlanDestinations and MaxPlanPullers size the Plan's fixed whitelists.
	MaxPlanDestinations = 4
	MaxPlanPullers      = 4
	planMetadataURILen  = 128
	// PlanAccountMinLen is discriminator + owner + bump + status + PlanData
	// (plan_id, mint, terms, end_ts, destinations, pullers, metadata_uri).
	PlanAccountMinLen = 1 + 32 + 1 + 1 + 8 + 32 + 24 + 8 + 32*MaxPlanDestinations + 32*MaxPlanPullers + planMetadataURILen
)

// DefaultProgramID returns the canonical program id.
func DefaultProgramID() solana.PublicKey { return solana.MustPublicKeyFromBase58(ProgramID) }

// ParsePubkey parses a base58 public key, naming field in the error.
func ParsePubkey(value, field string) (solana.PublicKey, error) {
	key, err := solana.PublicKeyFromBase58(value)
	if err != nil {
		return solana.PublicKey{}, fmt.Errorf("invalid %s pubkey: %w", field, err)
	}
	return key, nil
}

func findPDA(seeds [][]byte, program solana.PublicKey) (solana.PublicKey, uint8) {
	address, bump, err := solana.FindProgramAddress(seeds, program)
	if err != nil {
		// A 32-byte program id with at most three 32-byte seeds always has
		// a bump; failing here means the seeds broke the derivation contract.
		panic(fmt.Sprintf("subscriptions: no PDA for seeds: %v", err))
	}
	return address, bump
}

// FindSubscriptionAuthorityPDA is the SubscriptionAuthority PDA of
// (subscriber, mint).
func FindSubscriptionAuthorityPDA(subscriber, mint, program solana.PublicKey) (solana.PublicKey, uint8) {
	return findPDA([][]byte{seedSubscriptionAuthority, subscriber[:], mint[:]}, program)
}

// PlanIDSeed is the 8-byte little-endian plan_id seed.
func PlanIDSeed(planID uint64) []byte {
	return binary.LittleEndian.AppendUint64(nil, planID)
}

// FindPlanPDA is the Plan PDA of (owner, plan_id).
func FindPlanPDA(owner solana.PublicKey, planID uint64, program solana.PublicKey) (solana.PublicKey, uint8) {
	return findPDA([][]byte{seedPlan, owner[:], PlanIDSeed(planID)}, program)
}

// FindEventAuthorityPDA is the program's self-CPI event_authority PDA.
func FindEventAuthorityPDA(program solana.PublicKey) solana.PublicKey {
	address, _ := findPDA([][]byte{seedEventAuthority}, program)
	return address
}

// FindSubscriptionPDA is the SubscriptionDelegation PDA of (plan, subscriber).
func FindSubscriptionPDA(plan, subscriber, program solana.PublicKey) (solana.PublicKey, uint8) {
	return findPDA([][]byte{seedSubscriptionDelegation, plan[:], subscriber[:]}, program)
}

// FindAssociatedTokenAddress is owner's associated token account for mint
// under tokenProgram.
func FindAssociatedTokenAddress(owner, mint, tokenProgram solana.PublicKey) solana.PublicKey {
	ata := solana.MustPublicKeyFromBase58(AssociatedTokenProgramID)
	address, _ := findPDA([][]byte{owner[:], tokenProgram[:], mint[:]}, ata)
	return address
}

// SubscribeData is the wire shape of Subscribe instruction data.
type SubscribeData struct {
	PlanID                              uint64
	PlanBump                            uint8
	ExpectedMint                        solana.PublicKey
	ExpectedAmount                      uint64
	ExpectedPeriodHours                 uint64
	ExpectedCreatedAt                   int64
	ExpectedSubscriptionAuthorityInitID int64
}

// Bytes encodes the discriminator-prefixed instruction data.
func (d SubscribeData) Bytes() []byte {
	out := make([]byte, 0, SubscribeDataLen)
	out = append(out, InstructionSubscribe)
	out = binary.LittleEndian.AppendUint64(out, d.PlanID)
	out = append(out, d.PlanBump)
	out = append(out, d.ExpectedMint[:]...)
	out = binary.LittleEndian.AppendUint64(out, d.ExpectedAmount)
	out = binary.LittleEndian.AppendUint64(out, d.ExpectedPeriodHours)
	out = binary.LittleEndian.AppendUint64(out, uint64(d.ExpectedCreatedAt))
	out = binary.LittleEndian.AppendUint64(out, uint64(d.ExpectedSubscriptionAuthorityInitID))
	if len(out) != SubscribeDataLen {
		panic("subscriptions: SubscribeData length drifted")
	}
	return out
}

// TransferData is the wire shape of TransferSubscription instruction data.
type TransferData struct {
	Amount    uint64
	Delegator solana.PublicKey
	Mint      solana.PublicKey
}

// Bytes encodes the discriminator-prefixed TransferSubscription data.
func (d TransferData) Bytes() []byte {
	out := make([]byte, 0, TransferDataLen)
	out = append(out, InstructionTransferSubscription)
	out = binary.LittleEndian.AppendUint64(out, d.Amount)
	out = append(out, d.Delegator[:]...)
	out = append(out, d.Mint[:]...)
	if len(out) != TransferDataLen {
		panic("subscriptions: TransferData length drifted")
	}
	return out
}

// DecodeTransferData decodes discriminator-prefixed transfer data of
// exactly TransferDataLen bytes.
func DecodeTransferData(data []byte) (TransferData, error) {
	if len(data) != TransferDataLen {
		return TransferData{}, fmt.Errorf("transfer data is %d bytes, expected %d", len(data), TransferDataLen)
	}
	return TransferData{
		Amount:    binary.LittleEndian.Uint64(data[1:9]),
		Delegator: solana.PublicKeyFromBytes(data[9:41]),
		Mint:      solana.PublicKeyFromBytes(data[41:73]),
	}, nil
}
