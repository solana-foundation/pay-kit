package batchsettlement

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	solana "github.com/gagliardetto/solana-go"
)

// AccessKind is what the caller must do with a verified request.
type AccessKind uint8

const (
	// AccessServe is reserved: run the handler exactly once, then commit or release.
	AccessServe AccessKind = iota
	// AccessResume is an earlier attempt whose handler succeeded: finish the
	// commit, never re-run the handler.
	AccessResume
	// AccessReplay is already committed: answer with Response; never run the handler.
	AccessReplay
	// AccessInProgress is owned by another in-flight request: answer 409.
	AccessInProgress
	// AccessControl is a payment-control operation (refund): bypass the handler.
	AccessControl
)

// Access is the result of VerifyAndReservePayment.
type Access struct {
	Kind     AccessKind
	Outcome  *Outcome
	Response *SettlementResponse
}

// VerifyAndReservePayment verifies a payment and durably reserves its
// authorization before the resource handler runs. It is the entry point a
// gate uses. On AccessServe and AccessResume the outcome keeps the channel's
// in-flight slot; every other result has released it.
func (s *Server) VerifyAndReservePayment(ctx context.Context, header, price string) (Access, error) {
	outcome, err := s.VerifyPayment(ctx, header, price)
	if err != nil {
		return Access{}, err
	}
	if outcome.authorization == nil {
		return Access{Kind: AccessControl, Outcome: outcome}, nil
	}
	access, err := s.reserveVerified(ctx, outcome)
	if err != nil || (access.Kind != AccessServe && access.Kind != AccessResume) {
		outcome.Release()
	}
	return access, err
}

func (s *Server) reserveVerified(ctx context.Context, outcome *Outcome) (Access, error) {
	if err := s.reconcileChannel(ctx, outcome.ChannelID); err != nil {
		return Access{}, err
	}
	if err := s.completeBinding(ctx, outcome); err != nil {
		return Access{}, err
	}
	if outcome.Replay {
		response, err := s.replayResponse(ctx, outcome)
		return Access{Kind: AccessReplay, Outcome: outcome, Response: response}, err
	}
	reservation, token, err := s.reserve(ctx, outcome)
	if err != nil {
		return Access{}, err
	}
	switch reservation {
	case ReservationReserved:
		outcome.reservation = &token
		return Access{Kind: AccessServe, Outcome: outcome}, nil
	case ReservationHandlerSucceeded:
		outcome.reservation = &token
		return Access{Kind: AccessResume, Outcome: outcome}, nil
	case ReservationCommitted:
		response, err := s.replayResponse(ctx, outcome)
		return Access{Kind: AccessReplay, Outcome: outcome, Response: response}, err
	case ReservationInProgress:
		return Access{Kind: AccessInProgress, Outcome: outcome}, nil
	case ReservationClosing:
		return Access{}, fail(CodeChannelClosing, fmt.Sprintf("channel %s is closing; no new charge may be reserved", outcome.ChannelID))
	case ReservationStale:
		return Access{}, fail(CodeCumulativeAmountMismatch, fmt.Sprintf(
			"voucher authorizes %d, which no longer steps from the channel's watermark", outcome.MaxClaimable))
	case ReservationConflict:
		return Access{}, fail(CodeDuplicateSettlement, fmt.Sprintf("authorization %s is held by a different request", outcome.authorization.id))
	default:
		return Access{}, fail(CodeChannelState, fmt.Sprintf(
			"channel %s holds an authorization abandoned while it may have been served; open a new channel", outcome.ChannelID))
	}
}

func (s *Server) seedRecord(outcome *Outcome) *ChannelRecord {
	config := outcome.Payload.ChannelConfig
	binding := s.Binding()
	openSlot, grace := config.OpenSlot, config.WithdrawDelay
	seed := &ChannelRecord{
		ChannelID: outcome.ChannelID, PayerAuthorizer: config.PayerAuthorizer, Payer: config.Payer,
		RentPayer: s.feePayer.String(), OpenSlot: &openSlot, LastActivityAtSeconds: s.clock(),
		Binding: &binding, GracePeriodSeconds: &grace,
	}
	if outcome.OpensChannel {
		bound := s.receiverAuthorizer.String()
		seed.ReceiverBinding = &bound
	}
	return seed
}

// reserve takes the authorization's reservation in one store transition.
func (s *Server) reserve(ctx context.Context, outcome *Outcome) (Reservation, ReservationToken, error) {
	now := s.clock()
	lease := s.leaseSeconds()
	var setup *PendingSetup
	if outcome.DepositSignature != nil && outcome.Payload.Deposit != nil {
		amount, err := outcome.Payload.Deposit.AmountUnits()
		if err != nil {
			return 0, ReservationToken{}, err
		}
		setup = &PendingSetup{PayerSignature: *outcome.DepositSignature, Deposit: amount, OpensChannel: outcome.OpensChannel, ExpiresAtSeconds: now + lease}
	}
	var seed *ChannelRecord
	if outcome.Payload.Type == PayloadDeposit {
		seed = s.seedRecord(outcome)
	}
	request := AuthorizationRequest{
		AuthorizationID: outcome.authorization.id, RequestFingerprint: outcome.authorization.fingerprint,
		Amount: outcome.ChargedAmount, Cumulative: outcome.MaxClaimable, LeaseSeconds: lease, NowSeconds: now,
	}
	binding, withdrawDelay := s.Binding(), s.cfg.WithdrawDelay
	result, token := ReservationReserved, ReservationToken{}
	_, err := s.store.Update(ctx, outcome.ChannelID, func(current *ChannelRecord) (*ChannelRecord, error) {
		record := current
		if record == nil {
			record = seed
		}
		if record == nil {
			return nil, storeErr("channel %s not found", outcome.ChannelID)
		}
		if refused, ok := record.refuseReservation(request); ok {
			result = refused
			if refused == ReservationHandlerSucceeded {
				token, _ = record.tokenForPending(request.AuthorizationID)
			}
			return current, nil
		}
		if err := record.checkBindingComplete(binding); err != nil {
			return nil, err
		}
		if err := record.checkGracePeriod(withdrawDelay); err != nil {
			return nil, err
		}
		if setup != nil {
			if record.PendingSetup != nil && record.PendingSetup.PayerSignature != setup.PayerSignature {
				return nil, storeErr("channel %s already has a pending setup transaction", record.ChannelID)
			}
			record.PendingSetup = setup
		}
		token = record.takeReservation(request)
		return record, nil
	})
	if err != nil {
		return 0, ReservationToken{}, storeCheck(err)
	}
	return result, token, nil
}

// errChannelNotFound refuses a transition on a record that vanished.
var errChannelNotFound = errors.New("channel not found")

// completeBinding completes the deployment binding (and grace period) of a
// record that predates it, from a confirmed read of its channel.
func (s *Server) completeBinding(ctx context.Context, outcome *Outcome) error {
	current := s.Binding()
	record, err := s.store.Get(ctx, outcome.ChannelID)
	if err != nil || record == nil {
		return err
	}
	if err := storeCheck(record.CheckBinding(current)); err != nil {
		return err
	}
	if record.GracePeriodSeconds != nil {
		if err := storeCheck(record.checkGracePeriod(s.cfg.WithdrawDelay)); err != nil {
			return err
		}
		if record.Binding != nil && *record.Binding == current && current.IsComplete() {
			return nil
		}
	}
	onchain, err := s.lookupChannel(ctx, solana.MustPublicKeyFromBase58(outcome.ChannelID))
	if err != nil {
		return err
	}
	if onchain == nil {
		return fail(CodeChannelState, fmt.Sprintf("channel %s has no complete deployment binding and is not onchain to complete it from", outcome.ChannelID))
	}
	if err := s.checkChannelBindings(onchain, outcome.Payload.ChannelConfig, 0); err != nil {
		return err
	}
	grace := onchain.GracePeriod
	_, err = s.store.Update(ctx, outcome.ChannelID, func(record *ChannelRecord) (*ChannelRecord, error) {
		if record == nil {
			return nil, errChannelNotFound
		}
		if err := record.CheckBinding(current); err != nil {
			return nil, err
		}
		record.adoptBinding(current)
		record.GracePeriodSeconds = &grace
		return record, nil
	})
	return storeCheck(err)
}

// reconcileChannel refreshes a record from confirmed chain state before it
// authorizes anything, unless the snapshot is younger than the configured age.
func (s *Server) reconcileChannel(ctx context.Context, channelID string) error {
	now := s.clock()
	record, err := s.store.Get(ctx, channelID)
	if err != nil || record == nil || record.isEmptyTombstone() {
		return err
	}
	if now-record.ObservedAtSeconds < s.snapshotMaxAge {
		return nil
	}
	pendingOpen := record.PendingSetup != nil && record.PendingSetup.OpensChannel && record.PendingSetup.ExpiresAtSeconds >= now
	observed, err := s.observeChannel(ctx, solana.MustPublicKeyFromBase58(channelID), record.ObservedSlot)
	if err != nil {
		return err
	}
	onchain := observed.channel
	if onchain == nil {
		if pendingOpen {
			return nil
		}
		return fail(CodeChannelState, fmt.Sprintf("channel %s no longer exists onchain", channelID))
	}
	closing := onchain.Status != channelStatusOpen || onchain.ClosureStartedAt != 0
	lifecycle, startedAt := LifecycleOpen, (*int64)(nil)
	if closing {
		started := now
		if onchain.ClosureStartedAt > 0 {
			started = onchain.ClosureStartedAt
		}
		started = max(started, 1)
		startedAt, lifecycle = &started, LifecycleClosing
	}
	if onchain.Status != channelStatusOpen && onchain.Status != channelStatusClosing {
		lifecycle = LifecycleTerminal
	}
	fresh := false
	_, err = s.store.Update(ctx, channelID, func(record *ChannelRecord) (*ChannelRecord, error) {
		if record == nil {
			return nil, errChannelNotFound
		}
		record.Deposit = max(record.Deposit, onchain.Deposit)
		record.SettledOnChain = max(record.SettledOnChain, onchain.Settlement.Settled)
		record.DistributedOnChain = max(record.DistributedOnChain, onchain.Settlement.PayoutWatermark)
		slot := observed.slot
		fresh = record.recordObservation(lifecycle, startedAt, &slot, now)
		return record, nil
	})
	if err != nil {
		return fmt.Errorf("store error: %w", err)
	}
	if !fresh {
		return fmt.Errorf("channel account read at slot %d is behind the recorded slot", observed.slot)
	}
	if closing {
		return fail(CodeChannelClosing, fmt.Sprintf("channel %s is closing or closed onchain", channelID))
	}
	return nil
}

// Snapshot is the channel state a response or corrective challenge carries.
func Snapshot(record *ChannelRecord) ChannelStateSnapshot {
	charged := strconv.FormatUint(record.Cumulative, 10)
	var requested int64
	if record.CloseRequestedAtSeconds != nil {
		requested = *record.CloseRequestedAtSeconds
	}
	return ChannelStateSnapshot{
		ChannelID: record.ChannelID, Balance: strconv.FormatUint(record.Deposit, 10),
		TotalClaimed: strconv.FormatUint(record.SettledOnChain, 10), WithdrawRequestedAt: requested,
		ChargedCumulativeAmount: &charged,
	}
}

func (s *Server) acceptedResponse(outcome *Outcome, commitmentID, transaction, amount string, record *ChannelRecord) SettlementResponse {
	charged := strconv.FormatUint(outcome.ChargedAmount, 10)
	snapshot := Snapshot(record)
	payer := outcome.Payer
	return SettlementResponse{
		Success: true, Payer: &payer, Transaction: transaction, Network: outcome.Requirements.Network, Amount: amount,
		Extra: &SettlementExtra{CommitmentID: &commitmentID, ChargedAmount: &charged, ChannelState: &snapshot},
	}
}

// replayResponse is the accepted settlement response for an idempotent
// retry. No resource body is ever replayed.
func (s *Server) replayResponse(ctx context.Context, outcome *Outcome) (*SettlementResponse, error) {
	record, err := s.store.Get(ctx, outcome.ChannelID)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, fail(CodeChannelState, "channel vanished")
	}
	if committed := record.committedAuthorization(outcome.authorization.id); committed != nil {
		if committed.RequestFingerprint != outcome.authorization.fingerprint {
			return nil, fail(CodeCumulativeAmountMismatch, fmt.Sprintf(
				"authorization %s was committed for different payment requirements", outcome.authorization.id))
		}
		if committed.Response != nil {
			response := *committed.Response
			return &response, nil
		}
	}
	replay := *outcome
	if replay.ChargedAmount, err = outcome.Requirements.AmountUnits(); err != nil {
		return nil, err
	}
	response := s.acceptedResponse(&replay, fmt.Sprintf("%s:%d", outcome.ChannelID, outcome.MaxClaimable), "", "", record)
	return &response, nil
}

// MarkHandlerSucceeded records that the handler succeeded: past this, a
// retry only finishes the charge.
func (s *Server) MarkHandlerSucceeded(ctx context.Context, outcome *Outcome) error {
	if outcome.reservation == nil {
		return fail(CodePayloadType, "payment was not reserved; only a reserved authorization commits")
	}
	token := *outcome.reservation
	_, err := s.store.Update(ctx, outcome.ChannelID, func(record *ChannelRecord) (*ChannelRecord, error) {
		if record == nil {
			return nil, errChannelNotFound
		}
		return record, record.markHandlerSucceeded(token)
	})
	return err
}

// ReleaseAuthorization releases an authorization whose handler failed, so
// the client may retry it, and frees the channel's in-flight slot.
func (s *Server) ReleaseAuthorization(ctx context.Context, outcome *Outcome) error {
	defer outcome.Release()
	if outcome.authorization == nil {
		return fail(CodePayloadType, "payload reserves no authorization")
	}
	authorization := *outcome.authorization
	deposit := outcome.DepositSignature
	_, err := s.store.Update(ctx, outcome.ChannelID, func(record *ChannelRecord) (*ChannelRecord, error) {
		if record == nil {
			return nil, errChannelNotFound
		}
		if err := record.releaseAuthorization(authorization.id, authorization.fingerprint); err != nil {
			return nil, err
		}
		if deposit != nil && record.PendingSetup != nil && record.PendingSetup.PayerSignature == *deposit {
			record.PendingSetup = nil
		}
		return record, nil
	})
	return err
}
