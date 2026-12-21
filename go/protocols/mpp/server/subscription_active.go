package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
)

const secondsPerHour = 3600

// VerifyActiveSubscription checks on-chain, at now, that subscriber holds a
// live, paid subscription to this route's plan at amountBaseUnits per
// period: the delegation exists, its authority is current, the current
// period is paid, and neither cancellation nor the configured expiry has
// taken effect. Run it after an identity-only check before serving
// subscription-gated work.
func (s *SubscriptionServer) VerifyActiveSubscription(ctx context.Context, subscriber solana.PublicKey, amountBaseUnits string, now time.Time) (subscriptions.SubscriptionDelegation, error) {
	amount, err := intents.ParsePositiveInteger(amountBaseUnits, "amount")
	if err != nil {
		return subscriptions.SubscriptionDelegation{}, subscriptionInvalid("Subscription amount must be an unsigned integer: " + err.Error())
	}
	route := s.route
	address, _ := subscriptions.FindSubscriptionPDA(route.plan, subscriber, route.program)
	delegation, err := s.fetchSubscriptionDelegation(ctx, address)
	if err != nil {
		return subscriptions.SubscriptionDelegation{}, err
	}
	if !delegation.Plan.Equals(route.plan) || !delegation.Subscriber.Equals(subscriber) {
		return subscriptions.SubscriptionDelegation{}, subscriptionMismatch("SubscriptionDelegation does not match the bound plan and payer")
	}
	if err := s.ensureCurrentAuthority(ctx, subscriber, delegation); err != nil {
		return subscriptions.SubscriptionDelegation{}, err
	}
	if err := s.ensureLiveDelegation(delegation, amount, now.Unix()); err != nil {
		return subscriptions.SubscriptionDelegation{}, err
	}
	return delegation, nil
}

// ensureLiveDelegation requires the delegation to be paid for the period
// containing now and not cancelled or expired.
func (s *SubscriptionServer) ensureLiveDelegation(delegation subscriptions.SubscriptionDelegation, amount uint64, nowSeconds int64) error {
	periodHours := s.route.periodHours
	periodEnd := delegation.CurrentPeriodStartTS + int64(periodHours)*secondsPerHour
	if nowSeconds < delegation.CurrentPeriodStartTS ||
		delegation.AmountPerPeriod != amount ||
		delegation.PeriodHours != periodHours ||
		delegation.AmountPulledInPeriod != amount ||
		nowSeconds >= periodEnd {
		return subscriptionFailed("Subscription is not paid for the current billing period")
	}
	if delegation.ExpiresAtTS != 0 && nowSeconds >= delegation.ExpiresAtTS {
		return subscriptionFailed("Subscription cancellation has taken effect")
	}
	if expires := s.config.SubscriptionExpires; expires != nil {
		expiresAt, err := time.Parse(time.RFC3339, *expires)
		if err != nil {
			return subscriptionInvalid("Invalid subscriptionExpires: " + err.Error())
		}
		if expiresAt.Unix() <= nowSeconds {
			return subscriptionFailed("Subscription has expired")
		}
	}
	return nil
}

func (s *SubscriptionServer) ensureCurrentAuthority(ctx context.Context, subscriber solana.PublicKey, delegation subscriptions.SubscriptionDelegation) error {
	route := s.route
	address, _ := subscriptions.FindSubscriptionAuthorityPDA(subscriber, route.mint, route.program)
	data, err := s.readProgramAccount(ctx, address, "SubscriptionAuthority")
	if err != nil {
		return err
	}
	initID, err := subscriptions.DecodeSubscriptionAuthorityInitID(data)
	if err != nil {
		return core.NewError(core.ErrCodeInvalidConfig, err.Error())
	}
	if initID != delegation.AuthorityInitID {
		return subscriptionMismatch("Subscription authority has been invalidated")
	}
	return nil
}

func (s *SubscriptionServer) fetchSubscriptionDelegation(ctx context.Context, address solana.PublicKey) (subscriptions.SubscriptionDelegation, error) {
	data, err := s.readProgramAccount(ctx, address, "SubscriptionDelegation")
	if err != nil {
		return subscriptions.SubscriptionDelegation{}, err
	}
	delegation, err := subscriptions.DecodeSubscriptionDelegation(data)
	if err != nil {
		return subscriptions.SubscriptionDelegation{}, core.NewError(core.ErrCodeInvalidConfig, err.Error())
	}
	return delegation, nil
}

// readProgramAccount reads an account that must exist and be owned by the
// route's subscriptions program.
func (s *SubscriptionServer) readProgramAccount(ctx context.Context, address solana.PublicKey, kind string) ([]byte, error) {
	result, err := s.config.RPC.GetAccountInfoWithOpts(ctx, address, &rpc.GetAccountInfoOpts{
		Commitment: rpc.CommitmentConfirmed,
		Encoding:   solana.EncodingBase64,
	})
	if errors.Is(err, rpc.ErrNotFound) || (err == nil && (result == nil || result.Value == nil)) {
		return nil, core.NewError(core.ErrCodeTransactionNotFound, fmt.Sprintf("%s account %s not found: AccountNotFound", kind, address))
	}
	if err != nil {
		return nil, core.WrapError(core.ErrCodeRPC, fmt.Sprintf("Failed to fetch the %s account", kind), err)
	}
	if !result.Value.Owner.Equals(s.route.program) {
		return nil, subscriptionMismatch(fmt.Sprintf("%s owner mismatch: expected %s, got %s", kind, s.programText, result.Value.Owner))
	}
	if result.Value.Data == nil {
		return nil, nil
	}
	return result.Value.Data.GetBinary(), nil
}
