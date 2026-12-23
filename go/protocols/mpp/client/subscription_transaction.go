package client

import (
	"context"
	"fmt"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
)

// subscriptionAccounts are the addresses an activation derives from the
// subscriber and the verified plan.
type subscriptionAccounts struct {
	subscriber            solana.PublicKey
	subscriptionAuthority solana.PublicKey
	subscription          solana.PublicKey
	eventAuthority        solana.PublicKey
	subscriberATA         solana.PublicKey
	recipientATA          solana.PublicKey
}

func deriveSubscriptionAccounts(plan VerifiedPlan, subscriber solana.PublicKey) subscriptionAccounts {
	terms := plan.terms
	program := terms.SubscriptionProgram
	authority, _ := subscriptions.FindSubscriptionAuthorityPDA(subscriber, terms.Mint, program)
	subscription, _ := subscriptions.FindSubscriptionPDA(terms.PlanAddress, subscriber, program)
	return subscriptionAccounts{
		subscriber:            subscriber,
		subscriptionAuthority: authority,
		subscription:          subscription,
		eventAuthority:        subscriptions.FindEventAuthorityPDA(program),
		subscriberATA:         subscriptions.FindAssociatedTokenAddress(subscriber, terms.Mint, terms.TokenProgram),
		recipientATA:          subscriptions.FindAssociatedTokenAddress(terms.Recipient, terms.Mint, terms.TokenProgram),
	}
}

// BuildSubscriptionActivationTransaction builds and signs the activation
// transaction and returns it as standard base64. When the challenge sets
// feePayer the transaction is partially signed: the server completes the
// fee-payer signature, and the puller signs at settlement.
func BuildSubscriptionActivationTransaction(ctx context.Context, signer solanatx.Signer, rpcClient solanatx.RPCClient, plan VerifiedPlan, options BuildSubscriptionActivationOptions) (string, error) {
	terms := plan.terms
	accounts := deriveSubscriptionAccounts(plan, signer.PublicKey())
	blockhash, err := activationBlockhash(ctx, rpcClient, plan)
	if err != nil {
		return "", err
	}
	initID, err := resolveAuthorityInitID(ctx, signer, rpcClient, plan, accounts, blockhash, options)
	if err != nil {
		return "", err
	}
	feePayer := accounts.subscriber
	if terms.FeePayer != nil {
		feePayer = *terms.FeePayer
	}
	instructions, err := activationBudget(options)
	if err != nil {
		return "", err
	}
	instructions = append(instructions, activationInstructions(plan, accounts, feePayer, initID)...)
	tx, err := solanatx.NewV0Transaction(instructions, blockhash, solana.TransactionPayer(feePayer))
	if err != nil {
		return "", fmt.Errorf("failed to assemble the activation transaction: %w", err)
	}
	if err := solanatx.SignTransaction(tx, signer); err != nil {
		return "", fmt.Errorf("subscriber signature failed: %w", err)
	}
	return solanatx.EncodeTransactionBase64(tx)
}

func activationBlockhash(ctx context.Context, rpcClient solanatx.RPCClient, plan VerifiedPlan) (solana.Hash, error) {
	if plan.terms.RecentBlockhash != nil {
		return *plan.terms.RecentBlockhash, nil
	}
	latest, err := rpcClient.GetLatestBlockhash(ctx, rpc.CommitmentConfirmed)
	if err != nil {
		return solana.Hash{}, fmt.Errorf("failed to fetch a recent blockhash: %w", err)
	}
	return latest.Value.Blockhash, nil
}

func activationBudget(options BuildSubscriptionActivationOptions) ([]solana.Instruction, error) {
	limit, price := DefaultSubscriptionComputeUnitLimit, DefaultSubscriptionComputeUnitPrice
	if options.ComputeUnitLimit != nil {
		limit = *options.ComputeUnitLimit
	}
	if options.ComputeUnitPrice != nil {
		price = *options.ComputeUnitPrice
	}
	limitIx, err := solanatx.BuildComputeUnitLimit(limit)
	if err != nil {
		return nil, err
	}
	priceIx, err := solanatx.BuildComputeUnitPrice(price)
	if err != nil {
		return nil, err
	}
	return []solana.Instruction{limitIx, priceIx}, nil
}

// activationInstructions are the ATA bootstrap, subscribe,
// transfer_subscription and the optional externalId memo. CreateIdempotent
// is a no-op when the subscriber's ATA exists; the sponsor pays its rent
// and the delegation's when fees are sponsored.
func activationInstructions(plan VerifiedPlan, accounts subscriptionAccounts, feePayer solana.PublicKey, initID int64) []solana.Instruction {
	terms := plan.terms
	program := terms.SubscriptionProgram
	instructions := []solana.Instruction{
		subscriptions.BuildCreateIdempotentATA(feePayer, accounts.subscriberATA, accounts.subscriber, terms.Mint, terms.TokenProgram),
		subscriptions.BuildSubscribe(program, subscriptions.SubscribeAccounts{
			Subscriber:            accounts.subscriber,
			Merchant:              plan.owner,
			Plan:                  terms.PlanAddress,
			Subscription:          accounts.subscription,
			SubscriptionAuthority: accounts.subscriptionAuthority,
			EventAuthority:        accounts.eventAuthority,
			Payer:                 terms.FeePayer,
		}, subscriptions.SubscribeData{
			PlanID:                              plan.planID,
			PlanBump:                            plan.bump,
			ExpectedMint:                        terms.Mint,
			ExpectedAmount:                      terms.Amount,
			ExpectedPeriodHours:                 terms.PeriodHours,
			ExpectedCreatedAt:                   plan.createdAt,
			ExpectedSubscriptionAuthorityInitID: initID,
		}),
		subscriptions.BuildTransferSubscription(program, subscriptions.TransferSubscriptionAccounts{
			Subscription:          accounts.subscription,
			Plan:                  terms.PlanAddress,
			SubscriptionAuthority: accounts.subscriptionAuthority,
			DelegatorATA:          accounts.subscriberATA,
			ReceiverATA:           accounts.recipientATA,
			Caller:                terms.Puller,
			Mint:                  terms.Mint,
			TokenProgram:          terms.TokenProgram,
			EventAuthority:        accounts.eventAuthority,
		}, subscriptions.TransferData{Amount: terms.Amount, Delegator: accounts.subscriber, Mint: terms.Mint}),
	}
	if terms.ExternalID != nil {
		instructions = append(instructions, subscriptions.BuildMemo(*terms.ExternalID))
	}
	return instructions
}

// resolveAuthorityInitID returns the SubscriptionAuthority init_id the
// activation must pin. Subscribe binds the subscriber's signature to it,
// and the program sets it from the landing slot, so a missing authority is
// initialized and confirmed in its own subscriber-paid transaction first.
func resolveAuthorityInitID(ctx context.Context, signer solanatx.Signer, rpcClient solanatx.RPCClient, plan VerifiedPlan, accounts subscriptionAccounts, blockhash solana.Hash, options BuildSubscriptionActivationOptions) (int64, error) {
	if options.SubscriptionAuthorityInitID != nil {
		return *options.SubscriptionAuthorityInitID, nil
	}
	program := plan.terms.SubscriptionProgram
	data, owner, found, err := getAccount(ctx, rpcClient, accounts.subscriptionAuthority)
	if err != nil {
		return 0, fmt.Errorf("failed to fetch the SubscriptionAuthority account: %w", err)
	}
	if !found {
		if err := initializeSubscriptionAuthority(ctx, signer, rpcClient, plan, accounts, blockhash); err != nil {
			return 0, err
		}
		data, owner, found, err = getAccount(ctx, rpcClient, accounts.subscriptionAuthority)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch the SubscriptionAuthority account: %w", err)
		}
		if !found {
			return 0, fmt.Errorf("subscriptionAuthority still missing after init broadcast")
		}
	}
	if !owner.Equals(program) {
		return 0, invalidSubscriptionChallenge(fmt.Sprintf(
			"SubscriptionAuthority %s is not owned by the subscriptions program", accounts.subscriptionAuthority))
	}
	initID, err := subscriptions.ParseSubscriptionAuthorityInitID(data)
	if err != nil {
		return 0, invalidSubscriptionChallenge(err.Error())
	}
	return initID, nil
}

func initializeSubscriptionAuthority(ctx context.Context, signer solanatx.Signer, rpcClient solanatx.RPCClient, plan VerifiedPlan, accounts subscriptionAccounts, blockhash solana.Hash) error {
	terms := plan.terms
	init := subscriptions.BuildInitializeSubscriptionAuthority(terms.SubscriptionProgram, subscriptions.InitializeSubscriptionAuthorityAccounts{
		Owner:                 accounts.subscriber,
		SubscriptionAuthority: accounts.subscriptionAuthority,
		Mint:                  terms.Mint,
		UserATA:               accounts.subscriberATA,
		TokenProgram:          terms.TokenProgram,
	})
	tx, err := solanatx.NewV0Transaction([]solana.Instruction{init}, blockhash, solana.TransactionPayer(accounts.subscriber))
	if err != nil {
		return fmt.Errorf("failed to assemble the SubscriptionAuthority init: %w", err)
	}
	if err := solanatx.SignTransaction(tx, signer); err != nil {
		return fmt.Errorf("subscriber signature failed: %w", err)
	}
	signature, err := solanatx.SendTransaction(ctx, rpcClient, tx)
	if err != nil {
		return fmt.Errorf("failed to broadcast SubscriptionAuthority init: %w", err)
	}
	if err := solanatx.WaitForConfirmation(ctx, rpcClient, signature); err != nil {
		return fmt.Errorf("failed to confirm SubscriptionAuthority init: %w", err)
	}
	return nil
}
