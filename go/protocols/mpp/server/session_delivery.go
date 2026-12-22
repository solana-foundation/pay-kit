package server

// Metered deliveries: a server reserves capacity for a delivered message and
// the client commits it with a voucher once processed.

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// BeginDelivery reserves capacity for a delivered message/response and
// returns the metering directive the client must commit after processing it.
//
// The reservation requires cumulative + pendingTotal + amount <= deposit,
// assigns the next sequence, and defaults the delivery id to
// "<sessionId>:<sequence>".
func (s *SessionServer) BeginDelivery(ctx context.Context, request DeliveryRequest) (intents.MeteringDirective, error) {
	if request.Amount == 0 {
		return intents.MeteringDirective{}, fmt.Errorf("delivery amount must be greater than zero")
	}

	sessionID := request.SessionID
	amount := request.Amount
	expiresAt := request.ExpiresAt
	if expiresAt == 0 {
		expiresAt = intents.DefaultSessionExpiresAt
	}

	var directive intents.MeteringDirective
	_, err := s.store.UpdateChannel(ctx, sessionID, func(current *ChannelState) (ChannelState, error) {
		if current == nil {
			return ChannelState{}, fmt.Errorf("channel %s not found", sessionID)
		}
		if current.Sealed {
			return ChannelState{}, fmt.Errorf("channel %s is already sealed", sessionID)
		}
		if current.CloseRequestedAt != nil {
			return ChannelState{}, fmt.Errorf("channel %s close is pending; no further deliveries accepted", sessionID)
		}
		pendingTotal := uint64(0)
		for _, delivery := range current.PendingDeliveries {
			pendingTotal += delivery.Amount
		}
		if !fitsInDeposit(current.Cumulative, pendingTotal, amount, current.Deposit) {
			return ChannelState{}, fmt.Errorf("delivery amount %d exceeds available deposit", amount)
		}

		sequence := current.NextDeliverySequence + 1
		deliveryID := request.DeliveryID
		if deliveryID == "" {
			deliveryID = fmt.Sprintf("%s:%d", sessionID, sequence)
		}
		for _, delivery := range current.PendingDeliveries {
			if delivery.DeliveryID == deliveryID {
				return ChannelState{}, fmt.Errorf("delivery %s already exists", deliveryID)
			}
		}
		for _, delivery := range current.CommittedDeliveries {
			if delivery.DeliveryID == deliveryID {
				return ChannelState{}, fmt.Errorf("delivery %s already exists", deliveryID)
			}
		}

		next := *current
		next.NextDeliverySequence = sequence
		next.PendingDeliveries = append(next.PendingDeliveries, PendingDelivery{
			DeliveryID: deliveryID,
			Amount:     amount,
			Sequence:   sequence,
			ExpiresAt:  expiresAt,
		})

		directive = intents.MeteringDirective{
			DeliveryID: deliveryID,
			SessionID:  sessionID,
			Amount:     strconv.FormatUint(amount, 10),
			Currency:   s.config.Currency,
			Sequence:   sequence,
			ExpiresAt:  expiresAt,
		}
		if request.CommitURL != "" {
			commitURL := request.CommitURL
			directive.CommitURL = &commitURL
		}
		if request.Proof != "" {
			proof := request.Proof
			directive.Proof = &proof
		}
		return next, nil
	})
	if err != nil {
		return intents.MeteringDirective{}, err
	}
	return directive, nil
}

// fitsInDeposit reports whether cumulative + pendingTotal + amount <= deposit
// without overflowing u64; any overflow is treated as exceeding the deposit.
func fitsInDeposit(cumulative, pendingTotal, amount, deposit uint64) bool {
	if pendingTotal > math.MaxUint64-cumulative {
		return false
	}
	reserved := cumulative + pendingTotal
	if amount > math.MaxUint64-reserved {
		return false
	}
	return reserved+amount <= deposit
}

// ProcessCommit commits a reserved delivery by verifying the attached
// voucher and advancing the settled watermark. Replaying a commit for an
// already-committed delivery (same cumulative and same signature) returns the
// cached receipt with status replayed after re-verifying the voucher
// signature.
func (s *SessionServer) ProcessCommit(ctx context.Context, payload *intents.CommitPayload) (intents.CommitReceipt, error) {
	channelID := payload.Voucher.Data.ChannelID
	newCumulative, err := payload.Voucher.Data.CumulativeBaseUnits()
	if err != nil {
		return intents.CommitReceipt{}, fmt.Errorf("invalid cumulative in commit voucher: %s", payload.Voucher.Data.CumulativeAmount)
	}

	state, err := s.store.GetChannel(ctx, channelID)
	if err != nil {
		return intents.CommitReceipt{}, err
	}
	if state == nil {
		return intents.CommitReceipt{}, fmt.Errorf("channel %s not found", channelID)
	}

	// Preflight outside the lock.
	if committed := findCommitted(state.CommittedDeliveries, payload.DeliveryID); committed != nil {
		if committed.Cumulative == newCumulative && committed.VoucherSignature == payload.Voucher.Signature {
			if err := verifySessionVoucher(payload.Voucher, state.AuthorizedSigner, s.settlementWindow()); err != nil {
				return intents.CommitReceipt{}, err
			}
			return commitReceipt(payload.DeliveryID, channelID, committed.Amount, committed.Cumulative, intents.CommitStatusReplayed), nil
		}
		return intents.CommitReceipt{}, fmt.Errorf("delivery %s was already committed with different voucher", payload.DeliveryID)
	}
	pending := findPending(state.PendingDeliveries, payload.DeliveryID)
	if pending == nil {
		return intents.CommitReceipt{}, fmt.Errorf("delivery %s not found", payload.DeliveryID)
	}
	now := time.Now().Unix()
	if pending.ExpiresAt <= now {
		return intents.CommitReceipt{}, fmt.Errorf("delivery %s has expired", payload.DeliveryID)
	}
	if newCumulative <= state.Cumulative {
		return intents.CommitReceipt{}, fmt.Errorf("commit cumulative %d must exceed watermark %d", newCumulative, state.Cumulative)
	}
	if err := verifySessionVoucher(payload.Voucher, state.AuthorizedSigner, s.settlementWindow()); err != nil {
		return intents.CommitReceipt{}, err
	}

	deliveryID := payload.DeliveryID
	signature := payload.Voucher.Signature
	voucherExpiresAt := payload.Voucher.Data.ExpiresAtOrZero()

	var receiptAmount, receiptCumulative uint64
	var receiptStatus intents.CommitStatus
	_, err = s.store.UpdateChannel(ctx, channelID, func(current *ChannelState) (ChannelState, error) {
		if current == nil {
			return ChannelState{}, fmt.Errorf("channel %s not found", channelID)
		}
		if current.Sealed {
			return ChannelState{}, fmt.Errorf("channel %s is already sealed", channelID)
		}
		if current.CloseRequestedAt != nil {
			return ChannelState{}, fmt.Errorf("channel %s close is pending; no further commits accepted", channelID)
		}
		if committed := findCommitted(current.CommittedDeliveries, deliveryID); committed != nil {
			if committed.Cumulative == newCumulative && committed.VoucherSignature == signature {
				receiptAmount, receiptCumulative = committed.Amount, committed.Cumulative
				receiptStatus = intents.CommitStatusReplayed
				return *current, nil
			}
			return ChannelState{}, fmt.Errorf("delivery %s was already committed with different voucher", deliveryID)
		}
		pendingIndex := -1
		for i, delivery := range current.PendingDeliveries {
			if delivery.DeliveryID == deliveryID {
				pendingIndex = i
				break
			}
		}
		if pendingIndex < 0 {
			return ChannelState{}, fmt.Errorf("delivery %s not found", deliveryID)
		}
		reserved := current.PendingDeliveries[pendingIndex]
		if reserved.ExpiresAt <= now {
			return ChannelState{}, fmt.Errorf("delivery %s has expired", deliveryID)
		}
		if newCumulative <= current.Cumulative {
			return ChannelState{}, fmt.Errorf("commit cumulative %d must exceed watermark %d", newCumulative, current.Cumulative)
		}
		actualAmount := newCumulative - current.Cumulative
		if actualAmount > reserved.Amount {
			return ChannelState{}, fmt.Errorf("commit amount %d exceeds reserved amount %d", actualAmount, reserved.Amount)
		}

		next := *current
		next.PendingDeliveries = append(
			append([]PendingDelivery(nil), current.PendingDeliveries[:pendingIndex]...),
			current.PendingDeliveries[pendingIndex+1:]...,
		)
		next.Cumulative = newCumulative
		next.HighestVoucherSignature = &signature
		next.HighestVoucherExpiresAt = &voucherExpiresAt
		next.SpentAmount += actualAmount
		next.LastActivityAtMs = time.Now().UnixMilli()
		next.CommittedDeliveries = append(append([]CommittedDelivery(nil), current.CommittedDeliveries...), CommittedDelivery{
			DeliveryID:       deliveryID,
			Amount:           actualAmount,
			Cumulative:       newCumulative,
			VoucherSignature: signature,
		})
		receiptAmount, receiptCumulative = actualAmount, newCumulative
		receiptStatus = intents.CommitStatusCommitted
		return next, nil
	})
	if err != nil {
		return intents.CommitReceipt{}, err
	}
	return commitReceipt(deliveryID, channelID, receiptAmount, receiptCumulative, receiptStatus), nil
}

// commitReceipt builds a CommitReceipt with stringified amounts.
func commitReceipt(deliveryID, sessionID string, amount, cumulative uint64, status intents.CommitStatus) intents.CommitReceipt {
	return intents.CommitReceipt{
		DeliveryID: deliveryID,
		SessionID:  sessionID,
		Amount:     strconv.FormatUint(amount, 10),
		Cumulative: strconv.FormatUint(cumulative, 10),
		Status:     status,
	}
}

// findPending returns the pending delivery with the given id, or nil.
func findPending(deliveries []PendingDelivery, deliveryID string) *PendingDelivery {
	for i := range deliveries {
		if deliveries[i].DeliveryID == deliveryID {
			return &deliveries[i]
		}
	}
	return nil
}

// findCommitted returns the committed delivery with the given id, or nil.
func findCommitted(deliveries []CommittedDelivery, deliveryID string) *CommittedDelivery {
	for i := range deliveries {
		if deliveries[i].DeliveryID == deliveryID {
			return &deliveries[i]
		}
	}
	return nil
}
