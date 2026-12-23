package subscriptions

import (
	solana "github.com/gagliardetto/solana-go"
)

// SubscribeAccounts are the accounts of a Subscribe instruction.
type SubscribeAccounts struct {
	Subscriber            solana.PublicKey
	Merchant              solana.PublicKey
	Plan                  solana.PublicKey
	Subscription          solana.PublicKey
	SubscriptionAuthority solana.PublicKey
	EventAuthority        solana.PublicKey
	// Payer is the optional rent payer (the fee sponsor), appended as a
	// trailing writable signer; nil means the subscriber pays.
	Payer *solana.PublicKey
}

// BuildSubscribe builds a Subscribe instruction.
func BuildSubscribe(program solana.PublicKey, accounts SubscribeAccounts, data SubscribeData) solana.Instruction {
	metas := solana.AccountMetaSlice{
		solana.NewAccountMeta(accounts.Subscriber, true, true),
		solana.NewAccountMeta(accounts.Merchant, false, false),
		solana.NewAccountMeta(accounts.Plan, false, false),
		solana.NewAccountMeta(accounts.Subscription, true, false),
		solana.NewAccountMeta(accounts.SubscriptionAuthority, false, false),
		solana.NewAccountMeta(solana.MustPublicKeyFromBase58(SystemProgramID), false, false),
		solana.NewAccountMeta(accounts.EventAuthority, false, false),
		solana.NewAccountMeta(program, false, false),
	}
	if accounts.Payer != nil {
		metas = append(metas, solana.NewAccountMeta(*accounts.Payer, true, true))
	}
	return solana.NewInstruction(program, metas, data.Bytes())
}

// TransferSubscriptionAccounts are the accounts of a TransferSubscription
// instruction; Caller is the signing puller.
type TransferSubscriptionAccounts struct {
	Subscription          solana.PublicKey
	Plan                  solana.PublicKey
	SubscriptionAuthority solana.PublicKey
	DelegatorATA          solana.PublicKey
	ReceiverATA           solana.PublicKey
	Caller                solana.PublicKey
	Mint                  solana.PublicKey
	TokenProgram          solana.PublicKey
	EventAuthority        solana.PublicKey
}

// BuildTransferSubscription builds a TransferSubscription instruction.
func BuildTransferSubscription(program solana.PublicKey, accounts TransferSubscriptionAccounts, data TransferData) solana.Instruction {
	metas := solana.AccountMetaSlice{
		solana.NewAccountMeta(accounts.Subscription, true, false),
		solana.NewAccountMeta(accounts.Plan, false, false),
		solana.NewAccountMeta(accounts.SubscriptionAuthority, false, false),
		solana.NewAccountMeta(accounts.DelegatorATA, true, false),
		solana.NewAccountMeta(accounts.ReceiverATA, true, false),
		solana.NewAccountMeta(accounts.Caller, false, true),
		solana.NewAccountMeta(accounts.Mint, false, false),
		solana.NewAccountMeta(accounts.TokenProgram, false, false),
		solana.NewAccountMeta(accounts.EventAuthority, false, false),
		solana.NewAccountMeta(program, false, false),
	}
	return solana.NewInstruction(program, metas, data.Bytes())
}

// InitializeSubscriptionAuthorityAccounts are the accounts of an
// InitSubscriptionAuthority instruction; Owner funds the rent.
type InitializeSubscriptionAuthorityAccounts struct {
	Owner                 solana.PublicKey
	SubscriptionAuthority solana.PublicKey
	Mint                  solana.PublicKey
	UserATA               solana.PublicKey
	TokenProgram          solana.PublicKey
}

// BuildInitializeSubscriptionAuthority builds an InitSubscriptionAuthority
// instruction (discriminator only).
func BuildInitializeSubscriptionAuthority(program solana.PublicKey, accounts InitializeSubscriptionAuthorityAccounts) solana.Instruction {
	metas := solana.AccountMetaSlice{
		solana.NewAccountMeta(accounts.Owner, true, true),
		solana.NewAccountMeta(accounts.SubscriptionAuthority, true, false),
		solana.NewAccountMeta(accounts.Mint, false, false),
		solana.NewAccountMeta(accounts.UserATA, true, false),
		solana.NewAccountMeta(solana.MustPublicKeyFromBase58(SystemProgramID), false, false),
		solana.NewAccountMeta(accounts.TokenProgram, false, false),
	}
	return solana.NewInstruction(program, metas, []byte{InstructionInitializeSubscriptionAuthority})
}

// CancelSubscriptionAccounts are the accounts of a CancelSubscription
// instruction.
type CancelSubscriptionAccounts struct {
	Subscriber     solana.PublicKey
	Plan           solana.PublicKey
	Subscription   solana.PublicKey
	EventAuthority solana.PublicKey
}

// BuildCancelSubscription builds a CancelSubscription instruction.
//
// The subscriber is a writable signer. The vendored subscriptions IDL marks
// it read-only, but the program refunds the delegation's rent to it, so a
// builder generated from the IDL would break the refund. The Rust and
// TypeScript kits hand-write this instruction for the same reason.
func BuildCancelSubscription(program solana.PublicKey, accounts CancelSubscriptionAccounts) solana.Instruction {
	metas := solana.AccountMetaSlice{
		solana.NewAccountMeta(accounts.Subscriber, true, true),
		solana.NewAccountMeta(accounts.Plan, false, false),
		solana.NewAccountMeta(accounts.Subscription, true, false),
		solana.NewAccountMeta(accounts.EventAuthority, false, false),
		solana.NewAccountMeta(program, false, false),
	}
	return solana.NewInstruction(program, metas, []byte{InstructionCancelSubscription})
}

// BuildCreateIdempotentATA builds an Associated Token Program
// CreateIdempotent instruction (discriminator 1).
func BuildCreateIdempotentATA(funder, ata, wallet, mint, tokenProgram solana.PublicKey) solana.Instruction {
	metas := solana.AccountMetaSlice{
		solana.NewAccountMeta(funder, true, true),
		solana.NewAccountMeta(ata, true, false),
		solana.NewAccountMeta(wallet, false, false),
		solana.NewAccountMeta(mint, false, false),
		solana.NewAccountMeta(solana.MustPublicKeyFromBase58(SystemProgramID), false, false),
		solana.NewAccountMeta(tokenProgram, false, false),
	}
	return solana.NewInstruction(solana.MustPublicKeyFromBase58(AssociatedTokenProgramID), metas, []byte{1})
}

// BuildMemo builds an SPL Memo instruction carrying memo with no signer
// accounts.
func BuildMemo(memo string) solana.Instruction {
	return solana.NewInstruction(solana.MustPublicKeyFromBase58(MemoProgramID), solana.AccountMetaSlice{}, []byte(memo))
}
