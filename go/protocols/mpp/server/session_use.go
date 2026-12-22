package server

// Operator-signed sessions (voucherSigner operator): each request presents
// the payer proof bound at open; the operator meters the request and signs
// the cumulative voucher itself. A request is charged at most once per
// (challengeId, Idempotency-Key).

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

const (
	// MaxIdempotencyKeyBytes bounds an operator-signed use's
	// Idempotency-Key.
	MaxIdempotencyKeyBytes = 255
	// MaxProcessedUses bounds the requests a channel remembers for replay.
	MaxProcessedUses = 256
	// operatorChargeAttempts bounds the retries of a charge whose
	// watermark moved concurrently.
	operatorChargeAttempts = 8
)

// errWatermarkMoved marks a charge attempt whose watermark moved; the
// caller retries from a fresh read.
var errWatermarkMoved = errors.New("operator charge watermark moved")

// AuthenticatedUse is a request authenticated by AuthenticateUse, not yet
// charged.
type AuthenticatedUse struct {
	ChannelID      string
	Authentication intents.SessionAuthentication
	ChallengeID    string
	IdempotencyKey string
}

// OperatorCharge is the outcome of ChargeOperatorRequest.
type OperatorCharge struct {
	Voucher            intents.SignedVoucher
	PreviousCumulative uint64
	Cumulative         uint64
	// Charged is what this call charged: 0 on a replay.
	Charged uint64
	// RequestTotal is the request's charged total after this call.
	RequestTotal uint64
	Replay       bool
}

// ProcessUse charges one operator-signed use at price, the amount of the
// challenge the credential answers (draft-solana-session-00 §Debit
// Processing: "Compute `cost` from the challenged `amount`").
func (s *SessionServer) ProcessUse(ctx context.Context, payload *intents.UsePayload, challengeID, idempotencyKey string, price uint64) (OperatorCharge, error) {
	if s.config.OperatorSigner == nil {
		return OperatorCharge{}, fmt.Errorf("use is only valid for an operator-signed channel with a configured operator signer")
	}
	authenticated, err := s.AuthenticateUse(ctx, payload, challengeID, idempotencyKey)
	if err != nil {
		return OperatorCharge{}, err
	}
	return s.ChargeOperatorRequest(ctx, authenticated, s.config.OperatorSigner, price)
}

// AuthenticateUse authenticates a request with its use proof without
// charging it. Hosts whose price is known only after serving authenticate,
// serve, then call ChargeOperatorRequest with the metered total.
func (s *SessionServer) AuthenticateUse(ctx context.Context, payload *intents.UsePayload, challengeID, idempotencyKey string) (AuthenticatedUse, error) {
	if err := checkIdempotencyKey(idempotencyKey); err != nil {
		return AuthenticatedUse{}, err
	}
	if s.voucherSigner() != intents.SessionVoucherSignerOperator {
		return AuthenticatedUse{}, fmt.Errorf("use is only valid for an operator-signed channel")
	}
	state, err := s.store.GetChannel(ctx, payload.ChannelID)
	if err != nil {
		return AuthenticatedUse{}, err
	}
	if state == nil {
		return AuthenticatedUse{}, fmt.Errorf("channel %s not found", payload.ChannelID)
	}
	if state.Sealed || state.CloseRequestedAt != nil {
		return AuthenticatedUse{}, fmt.Errorf("channel is closed or close is pending")
	}
	if err := checkUseBinding(state, payload); err != nil {
		return AuthenticatedUse{}, err
	}
	return AuthenticatedUse{
		ChannelID: payload.ChannelID, Authentication: payload.Authentication,
		ChallengeID: challengeID, IdempotencyKey: idempotencyKey,
	}, nil
}

// ChargeOperatorRequest charges an authenticated request up to
// requestTotal, its metered cost so far. The voucher covers the accepted
// cumulative plus what the request has not yet been charged; voucher,
// cumulative and spent amount persist in one store update. A retry asking
// for a total already reached answers with the recorded voucher.
func (s *SessionServer) ChargeOperatorRequest(ctx context.Context, authenticated AuthenticatedUse, signer solanatx.Signer, requestTotal uint64) (OperatorCharge, error) {
	if requestTotal == 0 {
		return OperatorCharge{}, fmt.Errorf("operator charge amount must be positive")
	}
	if s.voucherSigner() != intents.SessionVoucherSignerOperator {
		return OperatorCharge{}, fmt.Errorf("operator charges are only valid for an operator-signed channel")
	}
	operator := signer.PublicKey().String()
	if operator != s.config.Operator {
		return OperatorCharge{}, fmt.Errorf("operator signer does not match configured operator")
	}
	for attempt := 0; attempt < operatorChargeAttempts; attempt++ {
		charge, err := s.chargeOnce(ctx, authenticated, signer, requestTotal)
		if errors.Is(err, errWatermarkMoved) {
			continue
		}
		return charge, err
	}
	return OperatorCharge{}, fmt.Errorf("channel %s kept advancing concurrently; retry the request", authenticated.ChannelID)
}

// chargeOnce signs a voucher from one read and commits it only if the
// watermark and the request's record are still the ones it was signed from.
func (s *SessionServer) chargeOnce(ctx context.Context, authenticated AuthenticatedUse, signer solanatx.Signer, requestTotal uint64) (OperatorCharge, error) {
	operator := signer.PublicKey().String()
	state, err := s.store.GetChannel(ctx, authenticated.ChannelID)
	if err != nil {
		return OperatorCharge{}, err
	}
	recorded, err := chargeableUse(state, authenticated)
	if err != nil {
		return OperatorCharge{}, err
	}
	chargedBefore := recordedTotal(recorded)
	if recorded != nil && chargedBefore >= requestTotal {
		return replayedCharge(authenticated.ChannelID, operator, *recorded), nil
	}
	delta, base := requestTotal-chargedBefore, state.Cumulative
	if delta > math.MaxUint64-base {
		return OperatorCharge{}, fmt.Errorf("session cumulative overflow")
	}
	cumulative := base + delta
	if cumulative > state.Deposit {
		return OperatorCharge{}, fmt.Errorf("insufficient channel availability")
	}
	voucher, err := intents.SignVoucher(intents.VoucherData{
		ChannelID: authenticated.ChannelID, CumulativeAmount: fmt.Sprint(cumulative),
	}, signer)
	if err != nil {
		return OperatorCharge{}, fmt.Errorf("operator voucher signing failed: %w", err)
	}
	var replayed *ProcessedUse
	_, err = s.store.UpdateChannel(ctx, authenticated.ChannelID, func(current *ChannelState) (ChannelState, error) {
		entry, err := chargeableUse(current, authenticated)
		if err != nil {
			return ChannelState{}, err
		}
		if entry != nil && recordedTotal(entry) >= requestTotal {
			replayed = entry
			return *current, nil
		}
		if current.Cumulative != base || recordedTotal(entry) != chargedBefore {
			return ChannelState{}, errWatermarkMoved
		}
		return recordCharge(current, authenticated, voucher, cumulative, delta, requestTotal), nil
	})
	if err != nil {
		return OperatorCharge{}, err
	}
	if replayed != nil {
		return replayedCharge(authenticated.ChannelID, operator, *replayed), nil
	}
	return OperatorCharge{
		Voucher: voucher, PreviousCumulative: base, Cumulative: cumulative,
		Charged: delta, RequestTotal: requestTotal,
	}, nil
}

// chargeableUse checks that a channel may be charged for the request and
// returns the request's record, if any.
func chargeableUse(state *ChannelState, authenticated AuthenticatedUse) (*ProcessedUse, error) {
	if state == nil {
		return nil, fmt.Errorf("channel %s not found", authenticated.ChannelID)
	}
	if state.Sealed || state.CloseRequestedAt != nil {
		return nil, fmt.Errorf("channel is closed or close is pending")
	}
	if state.VoucherSigner != intents.SessionVoucherSignerOperator || state.Authentication == nil ||
		*state.Authentication != authenticated.Authentication {
		return nil, fmt.Errorf("session authentication does not match the proof bound at open")
	}
	for i := range state.ProcessedUses {
		entry := state.ProcessedUses[i]
		if entry.IdempotencyKey != authenticated.IdempotencyKey {
			continue
		}
		if entry.Amount == nil || entry.ChallengeID != authenticated.ChallengeID {
			return nil, fmt.Errorf("Idempotency-Key was already used for a different request")
		}
		return &entry, nil
	}
	return nil, nil
}

func recordedTotal(entry *ProcessedUse) uint64 {
	if entry == nil || entry.Amount == nil {
		return 0
	}
	return *entry.Amount
}

// recordCharge persists one charge and its request record, keeping the
// most recent MaxProcessedUses requests.
func recordCharge(current *ChannelState, authenticated AuthenticatedUse, voucher intents.SignedVoucher, cumulative, delta, requestTotal uint64) ChannelState {
	next := current.clone()
	next.Cumulative = cumulative
	next.SpentAmount += delta
	signature, expiresAt := voucher.Signature, int64(0)
	next.HighestVoucherSignature, next.HighestVoucherExpiresAt = &signature, &expiresAt
	next.LastActivityAtMs = time.Now().UnixMilli()
	total := requestTotal
	uses := make([]ProcessedUse, 0, len(next.ProcessedUses)+1)
	for _, use := range next.ProcessedUses {
		if use.IdempotencyKey != authenticated.IdempotencyKey {
			uses = append(uses, use)
		}
	}
	uses = append(uses, ProcessedUse{
		ChallengeID: authenticated.ChallengeID, IdempotencyKey: authenticated.IdempotencyKey,
		Cumulative: cumulative, VoucherSignature: signature, Amount: &total,
	})
	if len(uses) > MaxProcessedUses {
		uses = uses[len(uses)-MaxProcessedUses:]
	}
	next.ProcessedUses = uses
	return next
}

func replayedCharge(channelID, operator string, entry ProcessedUse) OperatorCharge {
	return OperatorCharge{
		Voucher: intents.SignedVoucher{
			Data:   intents.VoucherData{ChannelID: channelID, CumulativeAmount: fmt.Sprint(entry.Cumulative)},
			Signer: operator, Signature: entry.VoucherSignature, SignatureType: intents.VoucherSignatureEd25519,
		},
		PreviousCumulative: entry.Cumulative,
		Cumulative:         entry.Cumulative,
		RequestTotal:       recordedTotal(&entry),
		Replay:             true,
	}
}

func checkIdempotencyKey(key string) error {
	if key == "" {
		return fmt.Errorf("operator-signed use requires an Idempotency-Key header")
	}
	if len(key) > MaxIdempotencyKeyBytes {
		return fmt.Errorf("Idempotency-Key exceeds %d bytes", MaxIdempotencyKeyBytes)
	}
	return nil
}

// checkUseBinding requires the channel to be operator-signed and bound at
// open to exactly this proof, issued for the opening challenge by the
// payer, verifying over the channel.
func checkUseBinding(state *ChannelState, payload *intents.UsePayload) error {
	if state.OpeningChallengeID == "" && state.Authentication == nil {
		return fmt.Errorf("session channel predates proof binding; open a new session")
	}
	if state.VoucherSigner != intents.SessionVoucherSignerOperator || state.Authentication == nil {
		return fmt.Errorf("use is only valid for an operator-signed channel")
	}
	proof := payload.Authentication
	if proof != *state.Authentication || proof.ChallengeID != state.OpeningChallengeID ||
		proof.Payer != state.Payer || !proof.Verify(state.ChannelID) {
		return fmt.Errorf("session authentication does not match the proof bound at open")
	}
	return nil
}
