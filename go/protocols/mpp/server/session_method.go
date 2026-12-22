package server

// HTTP-facing session method.
//
// A Session issues HMAC-bound 402 challenges carrying a SessionRequest
// (Challenge), verifies Authorization credentials whose payload is one of
// the session actions (VerifyCredential dispatching to open / voucher / use
// / topUp / close), exposes the reserve/commit metering side channel
// (Routes), and drives on-chain settlement at close when both a merchant
// signer and an RPC client are configured.
//
// The close settlement path, the re-drivable close, and the side-channel
// routes are extensions beyond the draft MPP spec.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// SessionOptions configures NewSession.
type SessionOptions struct {
	// Operator is the operator public key (base58); defaults to Signer's.
	Operator string
	// Recipient is the channel payee (base58). Required.
	Recipient string
	// Amount is the price of one voucher or use (base units). Required.
	Amount uint64
	// Currency is the token symbol or SPL mint. Default "USDC".
	Currency string
	// Decimals must match the asset when set.
	Decimals uint8
	// Network is the Solana network. Default "mainnet".
	Network string
	// SecretKey is the challenge HMAC secret; defaults to MPP_SECRET_KEY.
	SecretKey string
	// Realm is the challenge realm; defaults to DetectRealm.
	Realm string
	// ChannelProgram is the payment-channels program; nil is the default.
	ChannelProgram *solana.PublicKey
	// SuggestedDeposit and MinimumDeposit are advertised deposit bounds.
	SuggestedDeposit *uint64
	MinimumDeposit   *uint64
	// GracePeriodSeconds is the forced-close grace period every open must
	// commit; zero means DefaultGracePeriodSeconds.
	GracePeriodSeconds uint32
	// SponsorFees makes Signer the fee payer and rent payer of opens and
	// top-ups.
	SponsorFees bool
	// VoucherSigner is who signs vouchers; operator requires Signer.
	VoucherSigner intents.SessionVoucherSigner
	// IdleTimeoutOptionsSeconds and IdleTimeoutSeconds are the inactivity
	// thresholds offered and selected. A channel idle for its negotiated
	// threshold is closed, and settled when Signer is set.
	IdleTimeoutOptionsSeconds []uint32
	IdleTimeoutSeconds        uint32
	// MinVoucherDelta is the minimum voucher increment; 0 = no minimum.
	MinVoucherDelta uint64
	// Splits are distribution splits committed at open. Max 8.
	Splits []Split
	// Signer is the merchant signer: settles at close, and sponsors fees or
	// signs operator vouchers when configured to.
	Signer solanatx.Signer
	// Store is the channel store; defaults to in-memory.
	Store ChannelStore
	// RPC is required: session funding verification fails closed.
	RPC solanatx.RPCClient
}

// Session is the server-side session method handler. Create with NewSession.
type Session struct {
	core      *SessionServer
	lifecycle *SessionLifecycle
	secretKey string
	realm     string
	currency  string
	recipient string
	signer    solanatx.Signer
	rpc       solanatx.RPCClient
	// terms select the stored channels this session's watchdog closes.
	terms SettlementTerms
}

// NewSession creates the server-side session method.
func NewSession(options SessionOptions) (*Session, error) {
	if err := validateSessionOptions(&options); err != nil {
		return nil, err
	}
	asset, err := resolveServerAsset(context.Background(), options.RPC, options.Currency, options.Network)
	if err != nil {
		return nil, err
	}
	if options.Decimals != 0 && options.Decimals != asset.decimals {
		return nil, core.NewError(core.ErrCodeInvalidConfig,
			fmt.Sprintf("configured decimals %d do not match %s decimals %d", options.Decimals, options.Currency, asset.decimals))
	}
	store := options.Store
	if store == nil {
		store = NewMemoryChannelStore()
	}
	config := sessionConfig(options, asset)
	server := NewSessionServer(config, store)
	server.config.VerifyOpenTx = NewOpenTxVerifier(server, options.RPC)
	server.config.VerifyTopUpTx = NewTopUpTxVerifier(server, options.RPC)
	terms, err := server.settlementTerms()
	if err != nil {
		return nil, err
	}
	session := &Session{
		terms: terms, core: server, secretKey: options.SecretKey, realm: options.Realm,
		currency: asset.currency, recipient: options.Recipient, signer: options.Signer, rpc: options.RPC,
	}
	session.lifecycle = NewSessionLifecycle(session.closeOnIdle)
	if err := session.restoreIdleTimers(context.Background()); err != nil {
		session.Shutdown()
		return nil, err
	}
	return session, nil
}

// restoreIdleTimers arms the timers of the channels a previous process left
// open in the store. Channels this session cannot settle are left to the
// session that can.
func (s *Session) restoreIdleTimers(ctx context.Context) error {
	sealed := false
	channels, err := s.core.store.ListChannels(ctx, &ListChannelsFilter{Sealed: &sealed})
	if err != nil {
		return fmt.Errorf("restore session idle timers: %w", err)
	}
	skipped := 0
	for i := range channels {
		if channels[i].SettlementTerms != s.terms {
			skipped++
			continue
		}
		s.armIdleTimer(&channels[i])
	}
	if skipped > 0 {
		log.Printf("[solana-mpp] %d open channels in the store have other settlement terms; this session will not close them when idle", skipped)
	}
	return nil
}

// validateSessionOptions checks the required options and fills defaults.
func validateSessionOptions(options *SessionOptions) error {
	invalid := func(message string) error { return core.NewError(core.ErrCodeInvalidConfig, message) }
	switch {
	case options.Amount == 0:
		return invalid("amount must be positive")
	case options.Recipient == "":
		return invalid("recipient is required")
	case len(options.Splits) > maxSplits:
		return invalid(fmt.Sprintf("splits cannot exceed %d entries", maxSplits))
	case options.RPC == nil:
		return invalid("session requires an RPC client for funding verification")
	case options.VoucherSigner == intents.SessionVoucherSignerOperator && options.Signer == nil:
		return invalid("operator voucher signing requires signer")
	case options.SponsorFees && options.Signer == nil:
		return invalid("fee sponsorship requires signer")
	}
	if _, err := solana.PublicKeyFromBase58(options.Recipient); err != nil {
		return core.WrapError(core.ErrCodeInvalidConfig, "invalid recipient pubkey", err)
	}
	if options.SecretKey == "" {
		options.SecretKey = DetectSecretKey()
	}
	if options.SecretKey == "" {
		return invalid("missing secret key")
	}
	if options.Currency == "" {
		options.Currency = "USDC"
	}
	if options.Network == "" {
		options.Network = "mainnet"
	}
	if options.Realm == "" {
		options.Realm = DetectRealm(options.Recipient)
	}
	if options.Operator == "" && options.Signer != nil {
		options.Operator = options.Signer.PublicKey().String()
	}
	return nil
}

// sessionConfig is the SessionServer configuration the options describe;
// the RPC client also sources the challenge context and current slot.
func sessionConfig(options SessionOptions, asset serverAsset) SessionConfig {
	rpcClient := options.RPC
	config := SessionConfig{
		Operator: options.Operator, Recipient: options.Recipient, Amount: options.Amount,
		Currency: asset.currency, Decimals: asset.decimals, Network: options.Network,
		Splits: options.Splits, ChannelProgram: options.ChannelProgram, TokenProgram: asset.tokenProgram,
		SuggestedDeposit: options.SuggestedDeposit, MinimumDeposit: options.MinimumDeposit,
		GracePeriodSeconds: options.GracePeriodSeconds, MinVoucherDelta: options.MinVoucherDelta,
		VoucherSigner: options.VoucherSigner, IdleTimeoutOptionsSeconds: options.IdleTimeoutOptionsSeconds,
		IdleTimeoutSeconds: options.IdleTimeoutSeconds,
		OpenContext: func(ctx context.Context) (string, uint64, error) {
			return latestBlockhash(ctx, rpcClient)
		},
		CurrentSlot: func(ctx context.Context) (uint64, error) {
			_, slot, err := latestBlockhash(ctx, rpcClient)
			return slot, err
		},
	}
	if options.SponsorFees {
		config.FeePayer = options.Signer
	}
	if options.VoucherSigner == intents.SessionVoucherSignerOperator {
		config.OperatorSigner = options.Signer
	}
	return config
}

// latestBlockhash returns one getLatestBlockhash's blockhash and context
// slot.
func latestBlockhash(ctx context.Context, rpcClient solanatx.RPCClient) (string, uint64, error) {
	out, err := rpcClient.GetLatestBlockhash(ctx, rpc.CommitmentConfirmed)
	if err != nil {
		return "", 0, err
	}
	if out == nil || out.Value == nil || out.Context.Slot == 0 {
		return "", 0, fmt.Errorf("getLatestBlockhash returned no blockhash or context slot")
	}
	return out.Value.Blockhash.String(), out.Context.Slot, nil
}

// Core returns the underlying SessionServer.
func (s *Session) Core() *SessionServer { return s.core }

// Shutdown cancels the idle-close watchdog timers.
func (s *Session) Shutdown() { s.lifecycle.Shutdown() }

// touch re-arms channelID's idle timer from its stored state. The action
// that called it is already applied, so a failed read is logged and retried
// by the watchdog.
func (s *Session) touch(ctx context.Context, channelID string) {
	state, err := s.core.store.GetChannel(context.WithoutCancel(ctx), channelID)
	if err != nil {
		log.Printf("[solana-mpp] re-arm idle timer for %s: %v", channelID, err)
		s.lifecycle.Touch(channelID, idleRetryDelay)
		return
	}
	if state != nil {
		s.armIdleTimer(state)
	}
}

func (s *Session) armIdleTimer(state *ChannelState) {
	if deadline, ok := s.idleDeadline(state); ok {
		s.lifecycle.Touch(state.ChannelID, time.Until(deadline))
	}
}

// idleDeadline is when this session's watchdog acts on a channel. False also
// for a channel it cannot settle: closing that one would only stop its
// payments.
func (s *Session) idleDeadline(state *ChannelState) (time.Time, bool) {
	if state.SettlementTerms != s.terms {
		return time.Time{}, false
	}
	return idleDeadline(state, s.core.settlementWindow())
}

// closeOnIdle is the idle-close watchdog handler: re-check the stored idle
// deadline, record close-pending in the same store update, and settle
// on-chain when a merchant signer is configured. Errors have no synchronous
// caller and are logged.
func (s *Session) closeOnIdle(channelID string) {
	ctx := context.Background()
	var active *ChannelState
	_, err := s.core.store.UpdateChannel(ctx, channelID, func(current *ChannelState) (ChannelState, error) {
		active = nil
		if current == nil {
			return ChannelState{}, errNothingToClose
		}
		deadline, ok := s.idleDeadline(current)
		if !ok {
			return ChannelState{}, errNothingToClose
		}
		now := time.Now()
		if now.Before(deadline) {
			active = current
			return ChannelState{}, errNothingToClose
		}
		next := current.clone()
		if next.CloseRequestedAt == nil {
			requestedAt := uint64(now.Unix())
			next.CloseRequestedAt = &requestedAt
		}
		return next, nil
	})
	if errors.Is(err, errNothingToClose) {
		if active != nil {
			s.armIdleTimer(active)
		}
		return
	}
	if err != nil {
		log.Printf("[solana-mpp] idle close failed for %s: %v", channelID, err)
		s.lifecycle.Touch(channelID, idleRetryDelay)
		return
	}
	if s.signer == nil || s.rpc == nil {
		return
	}
	if _, err := s.closeAndSettleChannel(ctx, channelID); err != nil {
		log.Printf("[solana-mpp] idle-close settle failed for %s: %v", channelID, err)
	}
}

var errNothingToClose = errors.New("channel needs no idle close")

// SessionChallengeOptions customize a single 402 session challenge.
type SessionChallengeOptions struct {
	// Amount overrides the configured price (base units, decimal string).
	Amount string
	// Description is a human-readable challenge description.
	Description string
	// ExternalID is a merchant reference id echoed on the receipt.
	ExternalID string
	// Expires is the challenge expiry (RFC 3339). Default five minutes.
	Expires string
}

// Challenge builds the HMAC-bound 402 challenge embedding a SessionRequest.
func (s *Session) Challenge(ctx context.Context, options SessionChallengeOptions) (core.PaymentChallenge, error) {
	request, err := s.core.BuildChallengeRequest(ctx)
	if err != nil {
		return core.PaymentChallenge{}, err
	}
	if options.Amount != "" {
		if _, err := intents.ParseBaseUnits(options.Amount, "amount"); err != nil {
			return core.PaymentChallenge{}, core.WrapError(core.ErrCodeInvalidPayload, "invalid requested amount", err)
		}
		request.Amount = options.Amount
	}
	if options.Description != "" {
		description := options.Description
		request.Description = &description
	}
	if options.ExternalID != "" {
		externalID := options.ExternalID
		request.ExternalID = &externalID
	}
	requestValue, err := core.NewBase64URLJSONValue(request)
	if err != nil {
		return core.PaymentChallenge{}, err
	}
	expires := options.Expires
	if expires == "" {
		expires = core.Minutes(5)
	}
	return core.NewChallengeWithSecretFull(s.secretKey, s.realm, core.NewMethodName("solana"),
		core.NewIntentName("session"), requestValue, expires, "", options.Description, nil), nil
}

// SessionVerification is a verified credential's receipt and whether its
// request applied the action or replayed one already applied. A replayed
// request MUST NOT be served again: answer it with the receipt alone.
type SessionVerification struct {
	Receipt core.Receipt
	Outcome SessionOutcome
}

// VerifyCredential verifies a session Authorization credential: Tier-1
// HMAC, the Tier-2 pinned-field backstop, the challenged amount against
// route (the options this route issues its challenges with), then dispatch
// on the action. Challenge expiry gates open only: an opened channel's
// vouchers and proof stay valid until close. idempotencyKey is the
// request's Idempotency-Key (operator-signed use only).
func (s *Session) VerifyCredential(ctx context.Context, credential core.PaymentCredential, route SessionChallengeOptions,
	idempotencyKey string) (SessionVerification, error) {
	challenge := core.PaymentChallenge{
		ID: credential.Challenge.ID, Realm: credential.Challenge.Realm, Method: credential.Challenge.Method,
		Intent: credential.Challenge.Intent, Request: credential.Challenge.Request,
		Expires: credential.Challenge.Expires, Digest: credential.Challenge.Digest, Opaque: credential.Challenge.Opaque,
	}
	if !challenge.Verify(s.secretKey) {
		return SessionVerification{}, core.NewError(core.ErrCodeChallengeMismatch, "challenge ID mismatch")
	}
	var request intents.SessionRequest
	if err := challenge.Request.Decode(&request); err != nil {
		return SessionVerification{}, core.WrapError(core.ErrCodeInvalidPayload, "decode session request", err)
	}
	if err := s.verifyPinnedSessionFields(credential, request); err != nil {
		return SessionVerification{}, err
	}
	var action intents.SessionAction
	if err := credential.PayloadAs(&action); err != nil {
		return SessionVerification{}, core.WrapError(core.ErrCodeInvalidPayload, "decode session action", err)
	}
	price, err := intents.ParseBaseUnits(request.Amount, "amount")
	if err != nil {
		return SessionVerification{}, core.WrapError(core.ErrCodeInvalidPayload, "invalid challenge amount", err)
	}
	if err := s.checkRoutePrice(price, route); err != nil {
		return SessionVerification{}, err
	}
	applied, err := s.dispatch(ctx, challenge, request, action, price, idempotencyKey)
	if err != nil {
		return SessionVerification{}, core.WrapError(core.ErrCodeInvalidPayload, "session action refused", err)
	}
	externalID := ""
	if request.ExternalID != nil {
		externalID = *request.ExternalID
	}
	return SessionVerification{
		Receipt: successReceipt(applied.reference, credential.Challenge.ID, externalID),
		Outcome: applied.outcome,
	}, nil
}

// appliedAction is one dispatched action's receipt reference and outcome.
type appliedAction struct {
	reference string
	outcome   SessionOutcome
}

func applied(reference string) appliedAction {
	return appliedAction{reference: reference, outcome: SessionOutcomeApplied}
}

// dispatch runs one session action and returns the receipt reference and
// whether this request applied it or replayed an earlier one.
func (s *Session) dispatch(ctx context.Context, challenge core.PaymentChallenge, request intents.SessionRequest,
	action intents.SessionAction, price uint64, idempotencyKey string) (appliedAction, error) {
	switch {
	case action.Open != nil:
		if challenge.IsExpired(time.Now()) {
			return appliedAction{}, core.NewError(core.ErrCodeChallengeExpired, fmt.Sprintf("challenge expired at %s", challenge.Expires))
		}
		open, err := openContext(challenge, request)
		if err != nil {
			return appliedAction{}, err
		}
		accepted, err := s.core.ProcessOpenWithOutcome(ctx, action.Open, open)
		if err != nil {
			return appliedAction{}, err
		}
		s.armIdleTimer(&accepted.State)
		return appliedAction{reference: accepted.State.ChannelID, outcome: accepted.Outcome}, nil
	case action.Voucher != nil:
		// An exact voucher replay is refused, not replayed: each voucher
		// authorizes one request.
		cumulative, err := s.core.VerifyVoucher(ctx, action.Voucher, price)
		if err != nil {
			return appliedAction{}, err
		}
		s.touch(ctx, action.Voucher.ChannelID)
		return applied(action.Voucher.ChannelID + ":" + strconv.FormatUint(cumulative, 10)), nil
	case action.Use != nil:
		charge, err := s.core.ProcessUse(ctx, action.Use, challenge.ID, idempotencyKey, price)
		if err != nil {
			return appliedAction{}, err
		}
		s.touch(ctx, action.Use.ChannelID)
		outcome := SessionOutcomeApplied
		if charge.Replay {
			outcome = SessionOutcomeReplayed
		}
		reference := action.Use.ChannelID + ":" + charge.Voucher.Data.CumulativeAmount + ":" + charge.Voucher.Signature
		return appliedAction{reference: reference, outcome: outcome}, nil
	case action.TopUp != nil:
		accepted, err := s.core.ProcessTopUpWithOutcome(ctx, action.TopUp)
		if err != nil {
			return appliedAction{}, err
		}
		s.touch(ctx, action.TopUp.ChannelID)
		return appliedAction{reference: action.TopUp.ChannelID, outcome: accepted.Outcome}, nil
	case action.Close != nil:
		reference, err := s.handleClose(ctx, action.Close)
		if err != nil {
			return appliedAction{}, err
		}
		return applied(reference), nil
	default:
		return appliedAction{}, fmt.Errorf("unknown session action")
	}
}

// openContext projects the HMAC-verified opening challenge onto the
// context open verification enforces; a challenge without its
// recentBlockhash/recentSlot cannot bind an open.
func openContext(challenge core.PaymentChallenge, request intents.SessionRequest) (SessionOpenContext, error) {
	details := request.MethodDetails
	if details.RecentBlockhash == nil || details.RecentSlot == nil {
		return SessionOpenContext{}, fmt.Errorf("session challenge is missing recentBlockhash/recentSlot")
	}
	return SessionOpenContext{
		ChallengeID: challenge.ID, Expires: challenge.Expires,
		RecentBlockhash: *details.RecentBlockhash, RecentSlot: uint64(*details.RecentSlot),
	}, nil
}

// checkRoutePrice requires the challenged price to be this route's price.
// Routes sharing a session share its secret, realm, recipient and
// currency, so without it a challenge issued by a cheap route pays for a
// dear one.
func (s *Session) checkRoutePrice(price uint64, route SessionChallengeOptions) error {
	expected := s.core.config.Amount
	if route.Amount != "" {
		parsed, err := intents.ParseBaseUnits(route.Amount, "amount")
		if err != nil {
			return core.WrapError(core.ErrCodeInvalidConfig, "invalid route amount", err)
		}
		expected = parsed
	}
	if price != expected {
		return core.NewError(core.ErrCodeChallengeRouteMismatch,
			fmt.Sprintf("credential amount %d does not match this route (expected %d)", price, expected))
	}
	return nil
}

// verifyPinnedSessionFields is the Tier-2 backstop: fields fixed at
// construction must match, so a credential for another method, intent,
// realm, recipient or currency cannot reach the action handlers.
func (s *Session) verifyPinnedSessionFields(credential core.PaymentCredential, request intents.SessionRequest) error {
	const methodName = "solana"
	mismatch := func(message string) error { return core.NewError(core.ErrCodeChallengeRouteMismatch, message) }
	switch {
	case string(credential.Challenge.Method) != methodName:
		return mismatch(fmt.Sprintf("credential method %q does not match this server (expected %q)", credential.Challenge.Method, methodName))
	case !credential.Challenge.Intent.IsSession():
		return mismatch(fmt.Sprintf("credential intent %q is not a session", credential.Challenge.Intent))
	case credential.Challenge.Realm != s.realm:
		return mismatch(fmt.Sprintf("credential realm %q does not match this server (expected %q)", credential.Challenge.Realm, s.realm))
	case request.Currency != s.core.config.Currency && request.Currency != s.currency:
		return mismatch(fmt.Sprintf("credential currency %q does not match this server (expected %q)", request.Currency, s.currency))
	case request.Recipient != s.recipient:
		return core.NewError(core.ErrCodeRecipientMismatch, "credential recipient does not match this server")
	}
	return nil
}

// handleClose records close-pending and settles when a signer and an RPC
// client are configured. The reference is the settlement signature, or the
// channel id when the close is a state flip only.
func (s *Session) handleClose(ctx context.Context, payload *intents.ClosePayload) (string, error) {
	if _, err := s.core.ProcessClose(ctx, payload); err != nil {
		return "", err
	}
	reference := payload.ChannelID
	if s.signer != nil && s.rpc != nil {
		settled, err := s.closeAndSettleChannel(ctx, payload.ChannelID)
		if err != nil {
			return "", err
		}
		if settled != "" {
			reference = settled
		}
	}
	s.lifecycle.RemoveChannel(payload.ChannelID)
	return reference, nil
}

// closeAndSettleChannel submits settle_and_seal + distribute for a
// close-pending channel as one merchant-signed transaction, waits for
// confirmation and marks the channel sealed. Returns "" when the channel
// does not exist and the recorded signature when it is already sealed.
func (s *Session) closeAndSettleChannel(ctx context.Context, channelID string) (string, error) {
	state, err := s.core.store.GetChannel(ctx, channelID)
	if err != nil || state == nil {
		return "", err
	}
	if state.Sealed {
		if state.SettledSignature != nil {
			return *state.SettledSignature, nil
		}
		return "", nil
	}
	merchant := s.signer.PublicKey()
	instructions, err := s.core.settlementInstructionsForState(*state, channelID, merchant)
	if err != nil {
		return "", err
	}
	blockhash, _, err := latestBlockhash(ctx, s.rpc)
	if err != nil {
		return "", core.WrapError(core.ErrCodeRPC, "fetch settlement blockhash", err)
	}
	tx, err := solana.NewTransaction(instructions, solana.MustHashFromBase58(blockhash), solana.TransactionPayer(merchant))
	if err != nil {
		return "", fmt.Errorf("build settlement transaction: %w", err)
	}
	if err := solanatx.SignTransaction(tx, s.signer); err != nil {
		return "", fmt.Errorf("sign settlement transaction: %w", err)
	}
	wire, err := tx.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("encode settlement transaction: %w", err)
	}
	settlement, err := txv1.Decode(wire)
	if err != nil {
		return "", fmt.Errorf("encode settlement transaction: %w", err)
	}
	if err := broadcastAndConfirm(ctx, s.rpc, settlement, "settle"); err != nil {
		return "", core.WrapError(core.ErrCodeRPC, "settle channel", err)
	}
	settled := tx.Signatures[0].String()
	if _, err := s.core.store.UpdateChannel(ctx, channelID, func(current *ChannelState) (ChannelState, error) {
		if current == nil {
			return ChannelState{}, fmt.Errorf("channel %s disappeared during settle", channelID)
		}
		if current.Sealed {
			return *current, nil
		}
		next := current.clone()
		next.Sealed = true
		next.SettledSignature = &settled
		return next, nil
	}); err != nil {
		return "", err
	}
	return settled, nil
}
