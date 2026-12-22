package server

// Server-side session intent (draft-solana-session-00): challenge issuance,
// open/voucher/use/topUp/close processing and channel lifecycle state.
//
//  1. BuildChallengeRequest produces the SessionRequest embedded in a 402.
//  2. The client opens a payment channel; ProcessOpen validates the
//     credential against the challenge, verifies and broadcasts the open
//     transaction (VerifyOpenTx) and records the channel.
//  3. Per request, a client-signed channel presents a voucher
//     (VerifyVoucher) and an operator-signed channel a use proof
//     (ProcessUse, or AuthenticateUse then ChargeOperatorRequest).
//  4. ProcessTopUp raises the deposit; ProcessClose records close-pending
//     with the final voucher (or the operator proof) for settlement.
//
// On-chain verification fails closed: ProcessOpen and ProcessTopUp refuse to
// run without their verifiers (NewOpenTxVerifier, NewTopUpTxVerifier).

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"sync"
	"time"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// DefaultGracePeriodSeconds is the default forced-close grace period.
const DefaultGracePeriodSeconds uint32 = 900

// DefaultIdleTimeoutSeconds is the default inactivity threshold.
const DefaultIdleTimeoutSeconds uint32 = 300

// Split is a payment split committed at channel open; distributed at close.
type Split struct {
	Recipient solana.PublicKey
	BPS       uint16
}

// SessionOpenContext carries the verified outer-challenge facts an open is
// bound to: the challenged recentBlockhash and recentSlot flow from the 402
// into open verification so the open is provably built for that challenge.
type SessionOpenContext struct {
	ChallengeID string
	// Expires is the challenge's expires auth-param (RFC 3339), "" for none.
	Expires string
	// RecentBlockhash is the challenged blockhash the open transaction MUST
	// use.
	RecentBlockhash string
	// RecentSlot is the challenged slot; openSlot must be no later and
	// within paymentchannels.OpenSlotWindow of it.
	RecentSlot uint64
}

// SessionOpenTxVerifier verifies, broadcasts and confirms an open
// transaction before ProcessOpen persists the channel.
type SessionOpenTxVerifier func(ctx context.Context, payload *intents.OpenPayload, open SessionOpenContext) error

// SessionTopUpTxVerifier verifies, broadcasts and confirms a top-up
// transaction before ProcessTopUp credits the deposit.
type SessionTopUpTxVerifier func(ctx context.Context, payload *intents.TopUpPayload) error

// CurrentSlotFunc returns the cluster's current slot.
type CurrentSlotFunc func(ctx context.Context) (uint64, error)

// SessionConfig is the server configuration for the session intent.
type SessionConfig struct {
	// Operator is the operator public key (base58), advertised in the
	// challenge; with VoucherSigner operator it is the voucher signer.
	Operator string
	// Recipient is the channel payee (base58).
	Recipient string
	// Amount is the price of one voucher or use, in base units.
	Amount uint64
	// Currency is the SPL mint (or a known stablecoin symbol).
	Currency string
	// Decimals is the token decimals advertised in the challenge.
	Decimals uint8
	// Network is the Solana network: "mainnet", "devnet", "localnet".
	Network string
	// Splits are the distribution splits every open must commit.
	Splits []Split
	// ChannelProgram is the payment-channels program; nil is the default.
	ChannelProgram *solana.PublicKey
	// ChannelVersion selects the channel ABI: nil is V1, 2 the hooked V2
	// profile, which requires ChannelHooks.
	ChannelVersion *uint8
	// ChannelHooks is the V2 hook policy every open must commit.
	ChannelHooks *paymentchannels.ChannelHooks
	// TokenProgram is the mint's token program (base58); "" resolves it
	// from Currency.
	TokenProgram string
	// SuggestedDeposit and MinimumDeposit are advertised deposit bounds;
	// an open below MinimumDeposit is refused.
	SuggestedDeposit *uint64
	MinimumDeposit   *uint64
	// GracePeriodSeconds is the forced-close grace period every open must
	// commit; zero means DefaultGracePeriodSeconds.
	GracePeriodSeconds uint32
	// FeePayer, when set, sponsors fees: it is the advertised feePayerKey,
	// the open rent payer and the co-signer of opens and top-ups. Nil is a
	// client-paid server.
	FeePayer solanatx.Signer
	// TransactionVersions are the message versions accepted for open and
	// top-up transactions; nil accepts version 0 only.
	TransactionVersions []paycore.TxVersion
	// MinVoucherDelta is the minimum voucher increment; 0 = no minimum.
	MinVoucherDelta uint64
	// SettlementWindowSeconds is the window a voucher expiry must outlast;
	// nil uses the grace period.
	SettlementWindowSeconds *int64
	// VoucherSigner is who signs vouchers; "" means client.
	VoucherSigner intents.SessionVoucherSigner
	// OperatorSigner signs operator vouchers for use requests.
	OperatorSigner solanatx.Signer
	// IdleTimeoutOptionsSeconds are the inactivity thresholds offered.
	IdleTimeoutOptionsSeconds []uint32
	// IdleTimeoutSeconds is the server-selected threshold; zero means
	// DefaultIdleTimeoutSeconds.
	IdleTimeoutSeconds uint32
	// VerifyOpenTx and VerifyTopUpTx are the on-chain verifiers; required by
	// ProcessOpen and ProcessTopUp.
	VerifyOpenTx  SessionOpenTxVerifier
	VerifyTopUpTx SessionTopUpTxVerifier
	// CurrentSlot rejects opens that aged out since the challenge was issued.
	CurrentSlot CurrentSlotFunc
	// OpenContext supplies the challenge's recentBlockhash and recentSlot.
	OpenContext func(ctx context.Context) (blockhash string, slot uint64, err error)
}

// DeliveryRequest reserves a metered delivery for client-side ack/commit.
// Zero values mean "absent" for the optional fields.
type DeliveryRequest struct {
	SessionID  string
	Amount     uint64
	DeliveryID string
	CommitURL  string
	Proof      string
	ExpiresAt  int64
}

// SessionServer is the server-side session manager over a channel store.
type SessionServer struct {
	config SessionConfig
	store  ChannelStore
	// locks serializes the verify-and-persist sequence of opens and top-ups
	// per channel: verification does network I/O and cannot run inside the
	// store's mutator, so concurrent funding requests must not both
	// broadcast and credit.
	locksMu sync.Mutex
	locks   map[string]*sync.Mutex
}

// NewSessionServer creates a SessionServer over the given store.
func NewSessionServer(config SessionConfig, store ChannelStore) *SessionServer {
	return &SessionServer{config: config, store: store, locks: map[string]*sync.Mutex{}}
}

// Config returns the server configuration.
func (s *SessionServer) Config() SessionConfig { return s.config }

// Store returns the channel store backing this server.
func (s *SessionServer) Store() ChannelStore { return s.store }

func (s *SessionServer) channelLock(channelID string) *sync.Mutex {
	s.locksMu.Lock()
	defer s.locksMu.Unlock()
	lock, ok := s.locks[channelID]
	if !ok {
		lock = &sync.Mutex{}
		s.locks[channelID] = lock
	}
	return lock
}

func (s *SessionServer) voucherSigner() intents.SessionVoucherSigner {
	if s.config.VoucherSigner == "" {
		return intents.SessionVoucherSignerClient
	}
	return s.config.VoucherSigner
}

func (s *SessionServer) gracePeriodSeconds() uint32 {
	if s.config.GracePeriodSeconds == 0 {
		return DefaultGracePeriodSeconds
	}
	return s.config.GracePeriodSeconds
}

func (s *SessionServer) idleTimeoutSeconds() uint32 {
	if s.config.IdleTimeoutSeconds == 0 {
		return DefaultIdleTimeoutSeconds
	}
	return s.config.IdleTimeoutSeconds
}

// settlementWindow is the window a voucher expiry must outlast: the
// configured window, else the channel grace period.
func (s *SessionServer) settlementWindow() int64 {
	if s.config.SettlementWindowSeconds != nil {
		return *s.config.SettlementWindowSeconds
	}
	return int64(s.gracePeriodSeconds())
}

func (s *SessionServer) channelProgram() solana.PublicKey {
	if s.config.ChannelProgram != nil {
		return *s.config.ChannelProgram
	}
	return paymentchannels.ProgramPubkey()
}

// deployment resolves the configured program and ABI version; hooks are
// required by, and only valid with, version 2.
func (s *SessionServer) deployment() (paymentchannels.Deployment, error) {
	deployment, err := paymentchannels.ResolveDeployment(s.channelProgram(), s.config.ChannelVersion)
	if err != nil {
		return paymentchannels.Deployment{}, err
	}
	hooked := deployment.Version() == paymentchannels.ChannelVersion2
	if hooked != (s.config.ChannelHooks != nil) {
		return paymentchannels.Deployment{}, fmt.Errorf("invalid session config: channelHooks requires channelVersion 2")
	}
	if hooked {
		if err := s.config.ChannelHooks.ValidateForProgram(deployment.ProgramID()); err != nil {
			return paymentchannels.Deployment{}, err
		}
	}
	return deployment, nil
}

// acceptedVersions is the accepted transaction versions: [0] when none
// are configured, nothing when the configured list is empty.
func (s *SessionServer) acceptedVersions() []txv1.Version {
	if s.config.TransactionVersions == nil {
		return txv1.Accepted(nil)
	}
	return txv1.Accepted(&s.config.TransactionVersions)
}

// mint resolves the configured currency to its SPL mint.
func (s *SessionServer) mint() (solana.PublicKey, error) {
	return resolveSessionMint(s.config.Currency, s.config.Network)
}

func resolveSessionMint(currency, network string) (solana.PublicKey, error) {
	address := paycore.ResolveMint(currency, network)
	if address == "" {
		return solana.PublicKey{}, fmt.Errorf("invalid session config: session currency must be an SPL token mint; use wrapped SOL instead of SOL")
	}
	return parseSessionPubkey(address, "currency")
}

func (s *SessionServer) tokenProgram() (solana.PublicKey, error) {
	program := s.config.TokenProgram
	if program == "" {
		program = paycore.DefaultTokenProgramForCurrency(s.config.Currency, s.config.Network)
	}
	return parseSessionPubkey(program, "token program")
}

// BuildChallengeRequest builds the SessionRequest for a new-channel 402.
// It fails rather than issue a challenge without recentBlockhash/recentSlot:
// the client derives the channel from them.
func (s *SessionServer) BuildChallengeRequest(ctx context.Context) (intents.SessionRequest, error) {
	if s.config.OpenContext == nil {
		return intents.SessionRequest{}, fmt.Errorf("session challenge requires recentBlockhash/recentSlot; configure OpenContext")
	}
	blockhash, slot, err := s.config.OpenContext(ctx)
	if err != nil {
		return intents.SessionRequest{}, fmt.Errorf("fetch recentBlockhash/recentSlot for session challenge: %w", err)
	}
	mint, err := s.mint()
	if err != nil {
		return intents.SessionRequest{}, err
	}
	details, err := s.methodDetails(blockhash, slot)
	if err != nil {
		return intents.SessionRequest{}, err
	}
	request := intents.SessionRequest{
		Amount:        strconv.FormatUint(s.config.Amount, 10),
		Currency:      mint.String(),
		Recipient:     s.config.Recipient,
		MethodDetails: details,
	}
	if s.config.MinimumDeposit != nil {
		value := strconv.FormatUint(*s.config.MinimumDeposit, 10)
		request.MinimumDeposit = &value
	}
	if s.config.SuggestedDeposit != nil {
		value := strconv.FormatUint(*s.config.SuggestedDeposit, 10)
		request.SuggestedDeposit = &value
	}
	return request, nil
}

func (s *SessionServer) methodDetails(blockhash string, slot uint64) (intents.SessionMethodDetails, error) {
	deployment, err := s.deployment()
	if err != nil {
		return intents.SessionMethodDetails{}, err
	}
	tokenProgram, err := s.tokenProgram()
	if err != nil {
		return intents.SessionMethodDetails{}, err
	}
	recentSlot := intents.DecimalU64(slot)
	decimals := s.config.Decimals
	grace := s.gracePeriodSeconds()
	signer := s.voucherSigner()
	program := tokenProgram.String()
	details := intents.SessionMethodDetails{
		Network:                   s.config.Network,
		ChannelProgram:            deployment.ProgramID().String(),
		ChannelHooks:              s.config.ChannelHooks,
		RecentBlockhash:           &blockhash,
		RecentSlot:                &recentSlot,
		Decimals:                  &decimals,
		TokenProgram:              &program,
		VoucherSigner:             &signer,
		GracePeriodSeconds:        &grace,
		IdleTimeoutOptionsSeconds: s.config.IdleTimeoutOptionsSeconds,
	}
	if deployment.Version() == paymentchannels.ChannelVersion2 {
		version := deployment.Version()
		details.ChannelVersion = &version
	}
	if s.config.Operator != "" {
		operator := s.config.Operator
		details.Operator = &operator
	}
	if s.config.FeePayer != nil {
		sponsored := true
		key := s.config.FeePayer.PublicKey().String()
		details.FeePayer, details.FeePayerKey = &sponsored, &key
	}
	if s.config.MinVoucherDelta > 0 {
		delta := strconv.FormatUint(s.config.MinVoucherDelta, 10)
		details.MinVoucherDelta = &delta
	}
	if s.config.TransactionVersions != nil {
		versions := append([]paycore.TxVersion(nil), s.config.TransactionVersions...)
		details.TransactionVersions = &versions
	}
	for _, split := range s.config.Splits {
		details.DistributionSplits = append(details.DistributionSplits,
			intents.SessionSplit{Recipient: split.Recipient.String(), ShareBps: split.BPS})
	}
	return details, nil
}

// SessionOutcome says whether a verified action changed channel state now
// or had already been applied by an earlier identical request. A replayed
// request must not be served again (draft-solana-session-00 §Concurrency
// and Idempotency).
type SessionOutcome uint8

const (
	// SessionOutcomeApplied: this request applied the action.
	SessionOutcomeApplied SessionOutcome = iota + 1
	// SessionOutcomeReplayed: an earlier identical request applied it; this
	// one changed nothing and is answered with the receipt alone.
	SessionOutcomeReplayed
)

// SessionAcceptance is the channel state after an open or top-up and
// whether this request applied it.
type SessionAcceptance struct {
	State   ChannelState
	Outcome SessionOutcome
}

// ProcessOpen validates an open credential against its challenge, verifies
// and broadcasts the open transaction, and records the channel. A replay of
// the same open returns the stored state without resetting its watermark.
func (s *SessionServer) ProcessOpen(ctx context.Context, payload *intents.OpenPayload, open SessionOpenContext) (ChannelState, error) {
	accepted, err := s.ProcessOpenWithOutcome(ctx, payload, open)
	return accepted.State, err
}

// ProcessOpenWithOutcome is ProcessOpen reporting whether the open was a
// replay of one already recorded.
func (s *SessionServer) ProcessOpenWithOutcome(ctx context.Context, payload *intents.OpenPayload, open SessionOpenContext) (SessionAcceptance, error) {
	lock := s.channelLock(payload.ChannelID)
	lock.Lock()
	defer lock.Unlock()

	validated, err := s.ValidateOpenRequest(payload, open)
	if err != nil {
		return SessionAcceptance{}, err
	}
	fresh, err := s.openedChannel(payload, open, validated)
	if err != nil {
		return SessionAcceptance{}, err
	}
	existing, err := s.store.GetChannel(ctx, payload.ChannelID)
	if err != nil {
		return SessionAcceptance{}, err
	}
	if existing != nil {
		if err := checkOpenReplay(existing, &fresh); err != nil {
			return SessionAcceptance{}, err
		}
		return SessionAcceptance{State: *existing, Outcome: SessionOutcomeReplayed}, nil
	}
	if err := s.checkOpenSlotIsCurrent(ctx, uint64(payload.OpenSlot)); err != nil {
		return SessionAcceptance{}, err
	}
	if s.config.VerifyOpenTx == nil {
		return SessionAcceptance{}, fmt.Errorf("open transaction verification requires a configured RPC verifier")
	}
	if err := s.config.VerifyOpenTx(ctx, payload, open); err != nil {
		return SessionAcceptance{}, fmt.Errorf("open tx verification failed: %w", err)
	}
	fresh.LastActivityAtMs = time.Now().UnixMilli()
	outcome := SessionOutcomeApplied
	state, err := s.store.UpdateChannel(ctx, payload.ChannelID, func(current *ChannelState) (ChannelState, error) {
		// Atomic check-and-insert: a replayed open must never overwrite
		// existing state (it would reset the voucher watermark).
		if current != nil {
			outcome = SessionOutcomeReplayed
			return *current, checkOpenReplay(current, &fresh)
		}
		outcome = SessionOutcomeApplied
		return fresh, nil
	})
	if err != nil {
		return SessionAcceptance{}, err
	}
	return SessionAcceptance{State: state, Outcome: outcome}, nil
}

// openedChannel is the record a verified open creates.
func (s *SessionServer) openedChannel(payload *intents.OpenPayload, open SessionOpenContext, validated ValidatedOpen) (ChannelState, error) {
	terms, err := s.settlementTerms()
	if err != nil {
		return ChannelState{}, err
	}
	rentPayer := payload.Payer
	if s.config.FeePayer != nil {
		rentPayer = s.config.FeePayer.PublicKey().String()
	}
	idle := validated.IdleTimeoutSeconds
	return ChannelState{
		ChannelID:          payload.ChannelID,
		AuthorizedSigner:   payload.AuthorizedSigner,
		Deposit:            validated.Deposit,
		OpenSlot:           uint64(payload.OpenSlot),
		Payer:              payload.Payer,
		RentPayer:          rentPayer,
		OpeningChallengeID: open.ChallengeID,
		Authentication:     payload.Authentication,
		VoucherSigner:      s.voucherSigner(),
		IdleTimeoutSeconds: &idle,
		SettlementTerms:    terms,
	}, nil
}

// checkOpenReplay accepts a replayed open only when it is the same open.
func checkOpenReplay(existing, fresh *ChannelState) error {
	if existing.Sealed {
		return fmt.Errorf("channel %s is already sealed", existing.ChannelID)
	}
	if existing.AuthorizedSigner != fresh.AuthorizedSigner || existing.Payer != fresh.Payer ||
		existing.Deposit != fresh.Deposit || existing.OpenSlot != fresh.OpenSlot ||
		existing.OpeningChallengeID != fresh.OpeningChallengeID ||
		!sameAuthentication(existing.Authentication, fresh.Authentication) {
		return fmt.Errorf("open replay does not match existing channel %s", existing.ChannelID)
	}
	return nil
}

func sameAuthentication(a, b *intents.SessionAuthentication) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// checkOpenSlotIsCurrent refuses an open that aged out of the program's
// window since the challenge was issued.
func (s *SessionServer) checkOpenSlotIsCurrent(ctx context.Context, openSlot uint64) error {
	if s.config.CurrentSlot == nil {
		return fmt.Errorf("open freshness validation requires a current-slot source")
	}
	current, err := s.config.CurrentSlot(ctx)
	if err != nil {
		return fmt.Errorf("fetch current cluster slot for session open: %w", err)
	}
	return checkOpenSlotWindow(openSlot, current, "current cluster slot")
}

func checkOpenSlotWindow(openSlot, reference uint64, label string) error {
	if openSlot > reference {
		return fmt.Errorf("open openSlot %d is ahead of the %s %d", openSlot, label, reference)
	}
	if reference-openSlot > paymentchannels.OpenSlotWindow {
		return fmt.Errorf("open openSlot %d is outside the %d-slot freshness window of the %s %d",
			openSlot, paymentchannels.OpenSlotWindow, label, reference)
	}
	return nil
}

// VerifyVoucher verifies a voucher charging amount (0 means the configured
// price), advances the watermark and returns the new cumulative.
func (s *SessionServer) VerifyVoucher(ctx context.Context, payload *intents.VoucherPayload, amount uint64) (uint64, error) {
	voucher := payload.Voucher
	// The routing key must never diverge from the signed content.
	if payload.ChannelID != voucher.Data.ChannelID {
		return 0, fmt.Errorf("voucher action channelId %q does not match the signed voucher's channelId %q",
			payload.ChannelID, voucher.Data.ChannelID)
	}
	price := s.price(amount)
	if price == 0 {
		return 0, fmt.Errorf("voucher amount must be a positive u64")
	}
	channelID := voucher.Data.ChannelID
	state, err := s.store.GetChannel(ctx, channelID)
	if err != nil {
		return 0, err
	}
	if state == nil {
		return 0, fmt.Errorf("channel %s not found", channelID)
	}
	if state.VoucherSigner == intents.SessionVoucherSignerOperator {
		return 0, fmt.Errorf("voucher is only valid for a client-signed channel; authentication is required")
	}
	// Preflight outside the store lock: the signature check is the expensive
	// part; state-dependent checks are re-applied atomically below.
	result := VerifyVoucherForChannel(VerifyVoucherArgs{
		State: *state, Signed: voucher, Deposit: state.Deposit,
		MinVoucherDelta: s.config.MinVoucherDelta, SettlementWindowSeconds: s.settlementWindow(),
	})
	if result.Status == VoucherVerifyRejected {
		return 0, fmt.Errorf("%s: %s", result.Reason, result.Detail)
	}
	next, err := s.store.UpdateChannel(ctx, channelID, func(current *ChannelState) (ChannelState, error) {
		return acceptVoucher(current, channelID, result, price)
	})
	if err != nil {
		return 0, err
	}
	return next.Cumulative, nil
}

// acceptVoucher re-checks the state-dependent rules and records a voucher.
func acceptVoucher(current *ChannelState, channelID string, result VoucherVerifyResult, price uint64) (ChannelState, error) {
	if current == nil {
		return ChannelState{}, fmt.Errorf("channel %s not found", channelID)
	}
	if current.Sealed {
		return ChannelState{}, fmt.Errorf("channel %s is already sealed", channelID)
	}
	if current.CloseRequestedAt != nil {
		return ChannelState{}, fmt.Errorf("channel %s close is pending; no further vouchers accepted", channelID)
	}
	if result.Status == VoucherVerifyReplayed {
		// Each voucher authorizes one request; a replay changes no state.
		return ChannelState{}, fmt.Errorf("voucher was already accepted; sign a new voucher for this request")
	}
	if result.NewCumulative <= current.Cumulative {
		return ChannelState{}, fmt.Errorf("voucher cumulative %d must exceed watermark %d", result.NewCumulative, current.Cumulative)
	}
	if result.NewCumulative-current.SpentAmount < price {
		return ChannelState{}, fmt.Errorf("insufficient authorized voucher availability")
	}
	next := current.clone()
	next.Cumulative = result.NewCumulative
	signature, expiresAt := result.NewSignature, result.NewExpiresAt
	next.HighestVoucherSignature, next.HighestVoucherExpiresAt = &signature, &expiresAt
	next.SpentAmount += price
	next.LastActivityAtMs = time.Now().UnixMilli()
	return next, nil
}

func (s *SessionServer) price(amount uint64) uint64 {
	if amount == 0 {
		return s.config.Amount
	}
	return amount
}

// TopUpChannel returns the stored channel a topUp credential may fund: a
// positive additionalAmount for a channel that exists and is still open.
func (s *SessionServer) TopUpChannel(ctx context.Context, payload *intents.TopUpPayload) (ChannelState, uint64, error) {
	amount, err := intents.ParseBaseUnits(payload.AdditionalAmount, "additionalAmount")
	if err != nil {
		return ChannelState{}, 0, err
	}
	if amount == 0 {
		return ChannelState{}, 0, fmt.Errorf("additionalAmount must be positive")
	}
	state, err := s.store.GetChannel(ctx, payload.ChannelID)
	if err != nil {
		return ChannelState{}, 0, err
	}
	if state == nil {
		return ChannelState{}, 0, fmt.Errorf("channel %s not found", payload.ChannelID)
	}
	if state.Sealed || state.CloseRequestedAt != nil {
		return ChannelState{}, 0, fmt.Errorf("channel is closed or close is pending")
	}
	return *state, amount, nil
}

// ProcessTopUp verifies and broadcasts a top-up and credits the deposit
// once per landed transaction.
func (s *SessionServer) ProcessTopUp(ctx context.Context, payload *intents.TopUpPayload) (ChannelState, error) {
	accepted, err := s.ProcessTopUpWithOutcome(ctx, payload)
	return accepted.State, err
}

// ProcessTopUpWithOutcome is ProcessTopUp reporting whether the top-up's
// transaction had already been credited.
func (s *SessionServer) ProcessTopUpWithOutcome(ctx context.Context, payload *intents.TopUpPayload) (SessionAcceptance, error) {
	lock := s.channelLock(payload.ChannelID)
	lock.Lock()
	defer lock.Unlock()

	state, amount, err := s.TopUpChannel(ctx, payload)
	if err != nil {
		return SessionAcceptance{}, err
	}
	// The replay key is the id of the transaction that is broadcast. A
	// sponsored top-up arrives with the sponsor's slot 0 empty, so its id
	// exists only after the server verifies and co-signs it; keying on the
	// client's bytes would make every later sponsored top-up a "replay".
	prepared, err := s.PrepareTopUpTransaction(payload, state, amount)
	if err != nil {
		return SessionAcceptance{}, err
	}
	if prepared.Tx.Signatures[0].IsZero() {
		return SessionAcceptance{}, fmt.Errorf("top-up transaction id is missing after co-signing")
	}
	signature := prepared.Tx.Signatures[0].String()
	if containsString(state.ProcessedTopUpSignatures, signature) {
		return SessionAcceptance{State: state, Outcome: SessionOutcomeReplayed}, nil
	}
	if s.config.VerifyTopUpTx == nil {
		return SessionAcceptance{}, fmt.Errorf("top-up transaction verification requires a configured RPC verifier")
	}
	if err := s.config.VerifyTopUpTx(ctx, payload); err != nil {
		return SessionAcceptance{}, fmt.Errorf("top-up tx verification failed: %w", err)
	}
	outcome := SessionOutcomeApplied
	credited, err := s.store.UpdateChannel(ctx, payload.ChannelID, func(current *ChannelState) (ChannelState, error) {
		outcome = SessionOutcomeApplied
		if current != nil && containsString(current.ProcessedTopUpSignatures, signature) {
			outcome = SessionOutcomeReplayed
		}
		return creditTopUp(current, payload.ChannelID, amount, signature)
	})
	if err != nil {
		return SessionAcceptance{}, err
	}
	return SessionAcceptance{State: credited, Outcome: outcome}, nil
}

func creditTopUp(current *ChannelState, channelID string, amount uint64, signature string) (ChannelState, error) {
	if current == nil {
		return ChannelState{}, fmt.Errorf("channel %s not found", channelID)
	}
	if signature == "" {
		return ChannelState{}, fmt.Errorf("top-up credit requires the transaction id")
	}
	// Dedupe inside the atomic mutator: two in-flight submissions of the
	// same top-up confirm the same landed transaction.
	if containsString(current.ProcessedTopUpSignatures, signature) {
		return current.clone(), nil
	}
	if current.Sealed {
		return ChannelState{}, fmt.Errorf("channel %s is already sealed", channelID)
	}
	if current.CloseRequestedAt != nil {
		return ChannelState{}, fmt.Errorf("channel %s close is pending; no further top-ups accepted", channelID)
	}
	if amount > math.MaxUint64-current.Deposit {
		return ChannelState{}, fmt.Errorf("top-up deposit overflows u64")
	}
	next := current.clone()
	next.Deposit += amount
	next.LastActivityAtMs = time.Now().UnixMilli()
	next.ProcessedTopUpSignatures = append(next.ProcessedTopUpSignatures, signature)
	return next, nil
}

func containsString(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// MarkSealed marks a channel sealed once the on-chain seal confirms.
func (s *SessionServer) MarkSealed(ctx context.Context, channelID string) error {
	_, err := s.store.MarkSealed(ctx, channelID)
	return err
}

func parseSessionPubkey(value, field string) (solana.PublicKey, error) {
	key, err := solana.PublicKeyFromBase58(value)
	if err != nil {
		return solana.PublicKey{}, fmt.Errorf("invalid payment-channel %s: %w", field, err)
	}
	return key, nil
}
