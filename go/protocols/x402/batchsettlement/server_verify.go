package batchsettlement

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// authorizationRef names the authorization a voucher reserves and binds it
// to the request that reserved it.
type authorizationRef struct {
	id          string
	fingerprint string
}

// Outcome is a verified payment, carried from verification to commit. It
// holds its channel's in-flight slot until Release.
type Outcome struct {
	ChannelID     string
	Payer         string
	ChargedAmount uint64
	Payload       Payload
	Requirements  Requirements
	MaxClaimable  uint64
	// Replay is an exact replay of the highest accepted voucher.
	Replay           bool
	DepositSignature *string
	OpensChannel     bool
	authorization    *authorizationRef
	reservation      *ReservationToken
	release          func()
}

// Release frees the channel's in-flight slot (idempotent).
func (o *Outcome) Release() {
	if o.release != nil {
		o.release()
		o.release = nil
	}
}

// requestFingerprint is a length-prefixed digest binding an authorization
// to the request that reserved it.
func requestFingerprint(voucherSignature string, r Requirements) string {
	extra := r.Extra
	deref := func(value *string) string {
		if value == nil {
			return ""
		}
		return *value
	}
	hasher := sha256.New()
	for _, value := range []string{
		voucherSignature, r.Scheme, r.Network, r.Amount, r.Asset, r.PayTo,
		strconv.FormatUint(r.MaxTimeoutSeconds, 10), deref(extra.PaymentFlow), extra.FeePayer,
		deref(extra.ReceiverAuthorizer), strconv.FormatUint(uint64(extra.WithdrawDelay), 10),
		extra.TokenProgram, deref(extra.Memo),
	} {
		hasher.Write(binary.LittleEndian.AppendUint64(nil, uint64(len(value))))
		hasher.Write([]byte(value))
	}
	return solana.PublicKeyFromBytes(hasher.Sum(nil)).String()
}

func authorizationFor(channelID string, voucher Voucher, maxClaimable uint64, requirements Requirements) *authorizationRef {
	return &authorizationRef{
		id:          fmt.Sprintf("access:%s:%d", channelID, maxClaimable),
		fingerprint: requestFingerprint(voucher.Signature, requirements),
	}
}

// checkAcceptedMatches requires paymentPayload.accepted to equal the
// route's requirements on every field the route sets.
func checkAcceptedMatches(accepted, requirements Requirements) error {
	a, r := accepted, requirements
	same := func(x, y *string) bool { return (x == nil && y == nil) || (x != nil && y != nil && *x == *y) }
	if a.Network != r.Network || a.Amount != r.Amount || a.Asset != r.Asset || a.PayTo != r.PayTo ||
		a.MaxTimeoutSeconds != r.MaxTimeoutSeconds || !same(a.Extra.PaymentFlow, r.Extra.PaymentFlow) ||
		a.Extra.FeePayer != r.Extra.FeePayer || !same(a.Extra.ReceiverAuthorizer, r.Extra.ReceiverAuthorizer) ||
		a.Extra.WithdrawDelay != r.Extra.WithdrawDelay || a.Extra.TokenProgram != r.Extra.TokenProgram ||
		!same(a.Extra.Memo, r.Extra.Memo) {
		return fail(CodePaymentRequirements, "paymentPayload.accepted does not match the route's paymentRequirements")
	}
	return nil
}

func checkChannelOpen(record *ChannelRecord) error {
	if record.Sealed {
		return fail(CodeCloseState, "channel is sealed")
	}
	if record.CloseRequestedAtSeconds != nil {
		return fail(CodeChannelClosing, "channel close is pending; open a new channel")
	}
	return nil
}

// checkWatermark is the fixed-price watermark rule; true for an exact
// replay of the highest accepted voucher.
func checkWatermark(record *ChannelRecord, voucher Voucher, maxClaimable, charge uint64) (bool, error) {
	if maxClaimable == record.Cumulative && record.HighestVoucherSignature != nil && *record.HighestVoucherSignature == voucher.Signature {
		return true, nil
	}
	if record.Cumulative > math.MaxUint64-charge {
		return false, fail(CodeChannelState, "cumulative amount overflow")
	}
	if expected := record.Cumulative + charge; maxClaimable != expected {
		return false, fail(CodeCumulativeAmountMismatch, fmt.Sprintf(
			"voucher authorizes %d, expected %d (charged %d + amount %d)", maxClaimable, expected, record.Cumulative, charge))
	}
	return false, nil
}

func checkDepositCap(maxClaimable, deposit uint64) error {
	if maxClaimable > deposit {
		return fail(CodeCumulativeExceedsDeposit, fmt.Sprintf("voucher authorizes %d over a deposit of %d", maxClaimable, deposit))
	}
	return nil
}

func storeCheck(err error) error {
	if err != nil {
		return fail(CodeChannelState, "store error: "+err.Error())
	}
	return nil
}

// VerifyPayment verifies a payment for a route priced at price, without
// mutating state. The returned outcome holds the channel's in-flight slot.
func (s *Server) VerifyPayment(ctx context.Context, header, price string) (*Outcome, error) {
	envelope, err := ParsePayment(header)
	if err != nil {
		return nil, err
	}
	if envelope.X402Version != X402Version {
		return nil, fail(CodeX402Version, fmt.Sprintf("batch-settlement requires x402Version 2, got %d", envelope.X402Version))
	}
	requirements, err := s.Requirements(price)
	if err != nil {
		return nil, err
	}
	payload := envelope.Payload
	for _, check := range []func() error{
		func() error { return CheckChannelConfig(payload.ChannelConfig, requirements) },
		func() error { return checkClientSignedPayload(payload) },
		func() error { return checkRefundShape(payload) },
		func() error { return checkAcceptedMatches(envelope.Accepted, requirements) },
	} {
		if err := check(); err != nil {
			return nil, err
		}
	}
	channel, err := DeriveChannelID(payload.ChannelConfig, requirements.Extra.FeePayer, s.programID)
	if err != nil {
		return nil, err
	}
	release, err := s.acquire(channel.String())
	if err != nil {
		return nil, err
	}
	outcome, err := s.verifyVariant(ctx, payload, requirements, channel)
	if err != nil {
		release()
		return nil, err
	}
	outcome.release = release
	return outcome, nil
}

func (s *Server) verifyVariant(ctx context.Context, payload Payload, requirements Requirements, channel solana.PublicKey) (*Outcome, error) {
	charge, err := requirements.AmountUnits()
	if err != nil {
		return nil, err
	}
	base := Outcome{ChannelID: channel.String(), Payer: payload.ChannelConfig.Payer, Payload: payload, Requirements: requirements}
	switch payload.Type {
	case PayloadRefund:
		maxClaimable, err := s.verifyRefund(ctx, payload, channel)
		base.MaxClaimable = maxClaimable
		return &base, err
	case PayloadVoucher:
		return s.verifyVoucher(ctx, base, charge)
	case PayloadDeposit:
		return s.verifyDeposit(ctx, base, charge)
	default:
		return nil, fail(CodePayloadType, fmt.Sprintf("%s payloads carry no client voucher", payload.Type))
	}
}

func (s *Server) verifyVoucher(ctx context.Context, outcome Outcome, charge uint64) (*Outcome, error) {
	voucher := *outcome.Payload.Voucher
	record, err := s.store.Get(ctx, outcome.ChannelID)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, fail(CodeChannelState, fmt.Sprintf("no channel %s; open one with a deposit payload", outcome.ChannelID))
	}
	if err := storeCheck(record.CheckBinding(s.Binding())); err != nil {
		return nil, err
	}
	if err := checkChannelOpen(record); err != nil {
		return nil, err
	}
	channel := solana.MustPublicKeyFromBase58(outcome.ChannelID)
	maxClaimable, err := CheckVoucher(voucher, outcome.Payload.ChannelConfig, channel)
	if err != nil {
		return nil, err
	}
	replay, err := checkWatermark(record, voucher, maxClaimable, charge)
	if err != nil {
		return nil, err
	}
	if err := checkDepositCap(maxClaimable, record.Deposit); err != nil {
		return nil, err
	}
	outcome.Payer, outcome.MaxClaimable, outcome.Replay = record.Payer, maxClaimable, replay
	if !replay {
		outcome.ChargedAmount = charge
	}
	outcome.authorization = authorizationFor(outcome.ChannelID, voucher, maxClaimable, outcome.Requirements)
	return &outcome, nil
}

func (s *Server) expectations(config ChannelConfig, channel solana.PublicKey) TransactionExpectations {
	return TransactionExpectations{
		ProgramID: s.programID, FeePayer: s.feePayer, Config: config, ChannelID: channel,
		TokenProgram: s.tokenProgram, Receiver: s.payTo, ReceiverAuthorizer: s.receiverAuthorizer,
		AcceptedVersions: s.acceptedVersions, Memo: s.cfg.Memo,
	}
}

// depositContext is what a deposit's verification learned before the
// transaction checks.
type depositContext struct {
	stored *ChannelRecord
	tx     *txv1.Transaction
	form   SetupForm
	amount uint64
	replay bool
}

func (s *Server) verifyDeposit(ctx context.Context, outcome Outcome, charge uint64) (*Outcome, error) {
	voucher := *outcome.Payload.Voucher
	config := outcome.Payload.ChannelConfig
	channel := solana.MustPublicKeyFromBase58(outcome.ChannelID)
	maxClaimable, err := CheckVoucher(voucher, config, channel)
	if err != nil {
		return nil, err
	}
	deposit, err := s.depositContext(ctx, outcome, channel, voucher, maxClaimable, charge)
	if err != nil {
		return nil, err
	}
	validated, err := s.validateDeposit(ctx, outcome, channel, deposit)
	if err != nil {
		return nil, err
	}
	signature, _ := payerSignature(validated.Transaction)
	if !depositAlreadyRecorded(deposit.stored, signature) {
		if err := s.checkDepositCanLand(ctx, validated.Transaction.Message.RecentBlockhash, validated.Payer, deposit.amount); err != nil {
			return nil, err
		}
	}
	ceiling, err := depositCeiling(deposit.stored, deposit.amount, signature)
	if err != nil {
		return nil, err
	}
	if err := checkDepositCap(maxClaimable, ceiling); err != nil {
		return nil, err
	}
	outcome.MaxClaimable, outcome.Replay = maxClaimable, deposit.replay
	if !deposit.replay {
		outcome.ChargedAmount = charge
	}
	outcome.DepositSignature, outcome.OpensChannel = &signature, deposit.form == SetupOpen
	outcome.authorization = authorizationFor(outcome.ChannelID, voucher, maxClaimable, outcome.Requirements)
	return &outcome, nil
}

func (s *Server) depositContext(ctx context.Context, outcome Outcome, channel solana.PublicKey, voucher Voucher, maxClaimable, charge uint64) (depositContext, error) {
	stored, err := s.store.Get(ctx, outcome.ChannelID)
	if err != nil {
		return depositContext{}, err
	}
	out := depositContext{stored: stored}
	if stored == nil {
		// A channel onchain with no record here lost it: the vouchers it
		// accepted lived only in that record, so it is never rebuilt.
		onchain, err := s.lookupChannel(ctx, channel)
		if err != nil {
			return out, err
		}
		if onchain != nil {
			return out, fail(CodeChannelState, fmt.Sprintf("channel %s is open onchain but has no record in this store; "+
				"its accepted vouchers are unknown, so open a new channel", outcome.ChannelID))
		}
	}
	if out.amount, err = outcome.Payload.Deposit.AmountUnits(); err != nil {
		return out, err
	}
	if out.tx, err = decodeSetup(outcome.Payload.Deposit.Transaction, "setup"); err != nil {
		return out, err
	}
	if out.form, err = setupFormOf(out.tx, s.programID); err != nil {
		return out, err
	}
	if stored == nil {
		if maxClaimable != charge {
			return out, fail(CodeCumulativeAmountMismatch, fmt.Sprintf("first voucher must authorize exactly %d, got %d", charge, maxClaimable))
		}
		return out, nil
	}
	if err := storeCheck(stored.CheckBinding(s.Binding())); err != nil {
		return out, err
	}
	if err := checkChannelOpen(stored); err != nil {
		return out, err
	}
	out.replay, err = checkWatermark(stored, voucher, maxClaimable, charge)
	return out, err
}

// validateDeposit runs the onchain readiness checks and the static
// transaction policy.
func (s *Server) validateDeposit(ctx context.Context, outcome Outcome, channel solana.PublicKey, deposit depositContext) (ValidatedTransaction, error) {
	if err := s.checkMintOwner(ctx); err != nil {
		return ValidatedTransaction{}, err
	}
	payer, err := ParsePubkey(outcome.Payload.ChannelConfig.Payer)
	if err != nil {
		return ValidatedTransaction{}, fail(CodeChannelState, err.Error())
	}
	if err := s.checkSettlementAccounts(ctx, payer); err != nil {
		return ValidatedTransaction{}, err
	}
	carried, _ := payerSignature(deposit.tx)
	retrying := deposit.stored != nil && deposit.stored.PendingSetup != nil && deposit.stored.PendingSetup.PayerSignature == carried
	if !retrying && deposit.stored != nil {
		onchain, err := s.lookupChannel(ctx, channel)
		if err != nil {
			return ValidatedTransaction{}, err
		}
		retrying = onchain != nil
	}
	var recentSlot *uint64
	if deposit.form == SetupOpen && !retrying {
		recentSlot = s.currentSlot(ctx)
	}
	return ValidateSetupTransaction(outcome.Payload.Deposit.Transaction, deposit.form,
		s.expectations(outcome.Payload.ChannelConfig, channel), deposit.amount, recentSlot)
}

// currentSlot is the cluster slot, or nil when the read fails: a missing
// hint only skips the open-slot window check, which the program enforces
// at broadcast anyway.
func (s *Server) currentSlot(ctx context.Context) *uint64 {
	ctx, cancel := rpcContext(ctx)
	defer cancel()
	hint, err := s.rpc.GetLatestBlockhash(ctx, rpc.CommitmentConfirmed)
	if err != nil || hint == nil {
		return nil
	}
	slot := hint.Context.Slot
	return &slot
}

func depositAlreadyRecorded(stored *ChannelRecord, signature string) bool {
	if stored == nil || signature == "" {
		return false
	}
	if stored.PendingSetup != nil && stored.PendingSetup.PayerSignature == signature {
		return true
	}
	for _, processed := range stored.ProcessedTopUpSigs {
		if processed == signature {
			return true
		}
	}
	return false
}

func depositCeiling(stored *ChannelRecord, amount uint64, signature string) (uint64, error) {
	if stored == nil {
		return amount, nil
	}
	for _, processed := range stored.ProcessedTopUpSigs {
		if processed == signature {
			return stored.Deposit, nil
		}
	}
	if stored.Deposit > math.MaxUint64-amount {
		return 0, fail(CodeChannelState, "deposit overflow")
	}
	return stored.Deposit + amount, nil
}

// verifyRefund verifies a client-mode refund and returns the watermark it
// closes at.
func (s *Server) verifyRefund(ctx context.Context, refund Payload, channel solana.PublicKey) (uint64, error) {
	if refund.Voucher == nil {
		return 0, fail(CodePayloadType, "server-mode refunds belong to server-signed channels")
	}
	maxClaimable, err := CheckVoucher(*refund.Voucher, refund.ChannelConfig, channel)
	if err != nil {
		return 0, err
	}
	record, err := s.store.Get(ctx, channel.String())
	if err != nil {
		return 0, err
	}
	if record == nil {
		return 0, fail(CodeChannelState, fmt.Sprintf("no channel %s; nothing to refund", channel))
	}
	if err := storeCheck(record.CheckBinding(s.Binding())); err != nil {
		return 0, err
	}
	if maxClaimable != record.Cumulative {
		return 0, fail(CodeCloseState, fmt.Sprintf("refund voucher closes at %d, but the accepted cumulative is %d", maxClaimable, record.Cumulative))
	}
	if err := s.checkRefundBinding(refund, record, channel); err != nil {
		return 0, err
	}
	payer, err := ParsePubkey(refund.ChannelConfig.Payer)
	if err != nil {
		return 0, fail(CodeChannelState, err.Error())
	}
	if err := s.checkSettlementAccounts(ctx, payer); err != nil {
		return 0, err
	}
	onchain, err := s.fetchChannel(ctx, channel)
	if err != nil {
		return 0, err
	}
	if onchain.Status != channelStatusOpen && onchain.Status != channelStatusClosing {
		return 0, fail(CodeCloseState, fmt.Sprintf("channel status %d cannot be closed", onchain.Status))
	}
	if onchain.Settlement.Settled > maxClaimable {
		return 0, fail(CodeCloseState, fmt.Sprintf("refund voucher %d is behind the onchain settled watermark %d", maxClaimable, onchain.Settlement.Settled))
	}
	return maxClaimable, nil
}

// checkRefundBinding requires either a payer-signed request_close or a
// recorded receiver binding naming this server's receiver authorizer.
func (s *Server) checkRefundBinding(refund Payload, record *ChannelRecord, channel solana.PublicKey) error {
	if refund.Transaction != nil {
		_, err := ValidateRequestCloseTransaction(*refund.Transaction, s.expectations(refund.ChannelConfig, channel))
		return err
	}
	if record.ReceiverBinding == nil {
		return fail(CodeReceiverBindingUnavailable, fmt.Sprintf(
			"no receiver binding is recorded for channel %s; retry with a payer-signed request_close", channel))
	}
	if *record.ReceiverBinding != s.receiverAuthorizer.String() {
		return fail(CodeReceiverAuthorizerMismatch, fmt.Sprintf(
			"channel %s is bound to receiver authorizer %s, not this server's", channel, *record.ReceiverBinding))
	}
	return nil
}
