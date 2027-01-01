package x402

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"
	"github.com/shopspring/decimal"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

type uptoNetwork interface {
	DefaultRPCURL() string
	MintsLabel() string
	CAIP2() string
}

type uptoSigner interface {
	Pubkey() string
	Sign(ctx context.Context, msg []byte) ([]byte, error)
}

const (
	UptoScheme                       = "upto"
	UptoAssetTransferMethod          = "payment-channel"
	UptoErrorSettlementExceedsAmount = "invalid_upto_svm_payload_settlement_exceeds_amount"
	DefaultUptoWithdrawDelaySeconds  = 900
)

// UptoExtra is the extra object on an x402 upto payment requirement.
type UptoExtra struct {
	Decimals             *uint8 `json:"decimals,omitempty"`
	TokenProgram         string `json:"tokenProgram,omitempty"`
	FeePayer             string `json:"feePayer"`
	ReceiverAuthorizer   string `json:"receiverAuthorizer"`
	WithdrawDelay        uint32 `json:"withdrawDelay"`
	RecentBlockhash      string `json:"recentBlockhash,omitempty"`
	LastValidBlockHeight string `json:"lastValidBlockHeight,omitempty"`
	// RecentSlot is the current slot pre-fetched by the server alongside
	// recentBlockhash (decimal u64 string). The client uses it as the channel
	// open_slot (a PDA seed and open arg); clients never fetch it themselves.
	// It marshals as a decimal string and accepts a JSON integer inbound.
	RecentSlot *Slot  `json:"recentSlot,omitempty"`
	ValidAfter *int64 `json:"validAfter,omitempty"`
	// TransactionVersions lists the open message versions the facilitator
	// accepts (absent means [0]); kept raw and parsed strictly by Versions.
	TransactionVersions json.RawMessage `json:"transactionVersions,omitempty"`
	// Memo is the seller-declared memo; the client signs it into the open as
	// one SPL Memo instruction right after `open`.
	Memo string `json:"memo,omitempty"`
}

// MaxUptoOpenMemoBytes caps extra.memo, matching what upto servers accept.
const MaxUptoOpenMemoBytes = 256

// Versions parses extra.transactionVersions: (nil, false) when absent.
func (e UptoExtra) Versions() ([]txv1.Version, bool, error) {
	return txv1.ParseVersions(e.TransactionVersions, "extra.transactionVersions")
}

// OpenSuffixInstructions returns the instructions the challenge requires
// right after the channel `open`: one SPL Memo carrying extra.memo when the
// seller declared one, none otherwise.
func (e UptoExtra) OpenSuffixInstructions() ([]solana.Instruction, error) {
	if e.Memo == "" {
		return nil, nil
	}
	if len(e.Memo) > MaxUptoOpenMemoBytes {
		return nil, fmt.Errorf("extra.memo is %d bytes, over the %d-byte maximum", len(e.Memo), MaxUptoOpenMemoBytes)
	}
	memoIx, err := solanatx.BuildMemoInstruction(e.Memo)
	if err != nil {
		return nil, fmt.Errorf("build memo instruction: %w", err)
	}
	return []solana.Instruction{memoIx}, nil
}

// UptoRequirements is the accepted object for the x402 upto scheme.
type UptoRequirements struct {
	Scheme            string    `json:"scheme"`
	Network           string    `json:"network"`
	Amount            string    `json:"amount"`
	Asset             string    `json:"asset"`
	PayTo             string    `json:"payTo"`
	MaxTimeoutSeconds uint64    `json:"maxTimeoutSeconds"`
	Extra             UptoExtra `json:"extra"`
}

// MaxAmount parses the authorized maximum in token base units.
func (r UptoRequirements) MaxAmount() (uint64, error) {
	max, err := strconv.ParseUint(r.Amount, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid upto amount %q: %w", r.Amount, err)
	}
	return max, nil
}

// AcceptedValue returns the canonical accepted-object JSON value.
func (r UptoRequirements) AcceptedValue() (json.RawMessage, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("upto requirement serialization failed: %w", err)
	}
	return raw, nil
}

// UptoRequiredEnvelope is the payment-required challenge for x402 upto.
type UptoRequiredEnvelope struct {
	X402Version int                `json:"x402Version"`
	Resource    *ResourceRef       `json:"resource,omitempty"`
	Accepts     []UptoRequirements `json:"accepts"`
	Error       string             `json:"error,omitempty"`
}

// UptoPayload is the client authorization carried in PAYMENT-SIGNATURE.payload.
type UptoPayload struct {
	From             string `json:"from"`
	MaxAmount        string `json:"maxAmount"`
	ExpiresAt        int64  `json:"expiresAt"`
	ValidAfter       int64  `json:"validAfter"`
	Nonce            string `json:"nonce"`
	ChannelID        string `json:"channelId"`
	Deposit          string `json:"deposit"`
	AuthorizedSigner string `json:"authorizedSigner"`
	OpenSlot         string `json:"openSlot"`
	OpenTransaction  string `json:"openTransaction,omitempty"`
	Signature        string `json:"signature,omitempty"`
}

// ParsedMaxAmount parses maxAmount in token base units.
func (p UptoPayload) ParsedMaxAmount() (uint64, error) {
	max, err := strconv.ParseUint(p.MaxAmount, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid upto maxAmount %q: %w", p.MaxAmount, err)
	}
	return max, nil
}

// ParsedDeposit parses deposit in token base units.
func (p UptoPayload) ParsedDeposit() (uint64, error) {
	deposit, err := strconv.ParseUint(p.Deposit, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid upto deposit %q: %w", p.Deposit, err)
	}
	return deposit, nil
}

// UptoSignatureEnvelope is the PAYMENT-SIGNATURE envelope for x402 upto.
type UptoSignatureEnvelope struct {
	X402Version int             `json:"x402Version"`
	Scheme      string          `json:"scheme,omitempty"`
	Network     string          `json:"network,omitempty"`
	Accepted    json.RawMessage `json:"accepted,omitempty"`
	Payload     UptoPayload     `json:"payload"`
}

// UptoSettlementResponse is the PAYMENT-RESPONSE settlement result.
type UptoSettlementResponse struct {
	Success     bool   `json:"success"`
	ErrorReason string `json:"errorReason,omitempty"`
	Payer       string `json:"payer,omitempty"`
	Transaction string `json:"transaction"`
	Network     string `json:"network"`
	Amount      string `json:"amount"`
}

// UptoErrorSettlementPending is the errorReason of a receipt whose settlement
// was sent but is not confirmed yet. Same string as the Rust server.
const UptoErrorSettlementPending = "settlement_pending"

// UptoSettlementPendingError is returned by [X402Upto.SettleActual] when the
// settlement may have been sent and its outcome is unknown. It may have charged
// the payer, so the caller owes the response it was for. Settlement is the
// receipt to release it with; it names the transaction to reconcile.
type UptoSettlementPendingError struct {
	Settlement UptoSettlementResponse
}

func (e *UptoSettlementPendingError) Error() string {
	return "settlement of transaction " + e.Settlement.Transaction + " is not confirmed yet"
}

// AssertSettlementWithinCeiling enforces actual <= max at settlement.
func AssertSettlementWithinCeiling(actual, max uint64) error {
	if actual > max {
		return errors.New(UptoErrorSettlementExceedsAmount)
	}
	return nil
}

// UptoVerifiedOpen is a confirmed channel open carried into settlement.
type UptoVerifiedOpen struct {
	ChannelID    solana.PublicKey
	Payer        solana.PublicKey
	Payee        solana.PublicKey
	RentPayer    solana.PublicKey
	Mint         solana.PublicKey
	TokenProgram solana.PublicKey
	ProgramID    solana.PublicKey
	Distribution []paymentchannels.Distribution
	Deposit      uint64
	MaxAmount    uint64
	ExpiresAt    int64
	Network      string
	guard        *uptoInFlightGuard
}

// Release frees the in-flight reservation for a verified open. It is
// idempotent because direct engine callers and PayKit middleware may both
// release the same handle after settlement.
func (o *UptoVerifiedOpen) Release() {
	if o == nil {
		return
	}
	o.guard.release()
}

// UptoConfig configures the x402 upto server engine.
type UptoConfig struct {
	Recipient         string
	Currency          string
	Decimals          uint8
	Network           uptoNetwork
	RPCURL            string
	Resource          string
	Description       string
	MaxTimeoutSeconds uint64
	TokenProgram      string
	ChannelProgram    string
	// FeePayerSigner is the transaction fee payer, channel rent payer, and
	// zero-share channel payee. It signs settle_and_seal (lifecycle
	// authority) and can always seal an abandoned channel with
	// has_voucher = 0 to recover its rent.
	FeePayerSigner uptoSigner
	// ReceiverAuthorizerSigner is the channel authorized_signer: it signs
	// only the Ed25519 vouchers (payment authority). Defaults to
	// FeePayerSigner for self-facilitation.
	ReceiverAuthorizerSigner uptoSigner
	WithdrawDelay            uint32
	// MaxChannelLifetimeSeconds is the facilitator's maxChannelLifetimeSecs;
	// zero is DefaultMaxChannelLifetimeSeconds.
	MaxChannelLifetimeSeconds uint64
	// TransactionVersions is the accepted and advertised open message
	// version set; nil accepts version 0 only.
	TransactionVersions     []txv1.Version
	RecentBlockhashProvider func() (string, error)
	// RecentSlotProvider overrides the current-slot fetch for the challenge's
	// extra.recentSlot (deterministic tests). Nil fetches via the RPC client's
	// getSlot.
	RecentSlotProvider func() (uint64, error)
}

// X402Upto is the server-side x402 upto payment-channel engine.
type X402Upto struct {
	cfg                UptoConfig
	rpc                solanatx.RPCClient
	feePayer           solana.PublicKey
	receiverAuthorizer solana.PublicKey
	inFlight           map[string]struct{}
	waiting            map[solana.PublicKey]time.Time // see waitingSince
	mu                 sync.Mutex
}

type uptoInFlightGuard struct {
	engine *X402Upto
	key    string
}

func (g *uptoInFlightGuard) release() {
	if g == nil || g.engine == nil {
		return
	}
	g.engine.mu.Lock()
	delete(g.engine.inFlight, g.key)
	g.engine.mu.Unlock()
	g.engine = nil
}

// NewX402Upto creates an x402 upto server engine.
func NewX402Upto(cfg UptoConfig) (*X402Upto, error) {
	if cfg.Recipient == "" {
		return nil, errors.New("recipient is required")
	}
	if cfg.Currency == "" {
		cfg.Currency = "USDC"
	}
	if cfg.Decimals == 0 {
		cfg.Decimals = StablecoinDecimals
	}
	if cfg.MaxTimeoutSeconds == 0 {
		cfg.MaxTimeoutSeconds = DefaultMaxTimeoutSeconds
	}
	if cfg.WithdrawDelay == 0 {
		cfg.WithdrawDelay = DefaultUptoWithdrawDelaySeconds
	}
	if cfg.MaxChannelLifetimeSeconds == 0 {
		cfg.MaxChannelLifetimeSeconds = DefaultMaxChannelLifetimeSeconds
	}
	if cfg.FeePayerSigner == nil {
		return nil, errors.New("fee payer signer is required")
	}
	if cfg.ReceiverAuthorizerSigner == nil {
		cfg.ReceiverAuthorizerSigner = cfg.FeePayerSigner
	}
	feePayer, err := solana.PublicKeyFromBase58(cfg.FeePayerSigner.Pubkey())
	if err != nil {
		return nil, fmt.Errorf("fee payer pubkey: %w", err)
	}
	receiverAuthorizer, err := solana.PublicKeyFromBase58(cfg.ReceiverAuthorizerSigner.Pubkey())
	if err != nil {
		return nil, fmt.Errorf("receiver authorizer pubkey: %w", err)
	}
	if _, err := solana.PublicKeyFromBase58(cfg.Recipient); err != nil {
		return nil, fmt.Errorf("invalid recipient pubkey: %w", err)
	}
	rpcURL := cfg.RPCURL
	if rpcURL == "" {
		rpcURL = cfg.Network.DefaultRPCURL()
	}
	return &X402Upto{
		cfg:                cfg,
		rpc:                rpc.New(rpcURL),
		feePayer:           feePayer,
		receiverAuthorizer: receiverAuthorizer,
		inFlight:           map[string]struct{}{},
		waiting:            map[solana.PublicKey]time.Time{},
	}, nil
}

// SetRPCForTests replaces the RPC client for deterministic tests.
func (u *X402Upto) SetRPCForTests(rpcClient solanatx.RPCClient) {
	u.rpc = rpcClient
}

// FeePayer returns the transaction fee payer, channel rent payer, and
// zero-share channel payee public key. Holding the payee seat gives it
// lifecycle authority: it can always settle_and_seal with has_voucher = 0 to
// recover its rent, but cannot settle a nonzero amount or redirect funds —
// those need the receiver authorizer's voucher and the sealed distribution.
func (u *X402Upto) FeePayer() string { return u.feePayer.String() }

// ReceiverAuthorizer returns the voucher signer public key (the channel
// authorized_signer). It signs only the Ed25519 voucher, never transactions.
func (u *X402Upto) ReceiverAuthorizer() string { return u.receiverAuthorizer.String() }

// UptoRequirements builds the route-pinned upto requirement for maxAmount.
func (u *X402Upto) UptoRequirements(maxAmount string) (UptoRequirements, error) {
	coin := u.cfg.Currency
	label := u.cfg.Network.MintsLabel()
	mint := paycore.ResolveMint(coin, label)
	if mint == "" {
		return UptoRequirements{}, errors.New("upto requires an SPL token (not native SOL)")
	}
	baseUnits, err := parseDecimalUnits(maxAmount, u.cfg.Decimals)
	if err != nil {
		return UptoRequirements{}, err
	}
	tokenProgram := u.cfg.TokenProgram
	if tokenProgram == "" {
		tokenProgram = paycore.DefaultTokenProgramForCurrency(coin, label)
	}
	amount, err := strconv.ParseUint(baseUnits, 10, 64)
	if err != nil {
		return UptoRequirements{}, fmt.Errorf("invalid upto amount %q: %w", maxAmount, err)
	}
	route := UptoRoute{
		Network: u.cfg.Network.CAIP2(), AmountBaseUnits: amount, Asset: mint, TokenProgram: tokenProgram,
		PayTo: u.cfg.Recipient, FeePayer: u.FeePayer(), ReceiverAuthorizer: u.ReceiverAuthorizer(),
		WithdrawDelaySeconds: u.cfg.WithdrawDelay, MaxTimeoutSeconds: u.cfg.MaxTimeoutSeconds,
		TransactionVersions: u.cfg.TransactionVersions,
	}
	req, err := route.Requirements()
	if err != nil {
		return UptoRequirements{}, err
	}
	decimals := u.cfg.Decimals
	req.Extra.Decimals = &decimals
	return req, nil
}

// Upto builds the full payment-required envelope for an upto challenge. The
// server pre-fetches both the recent blockhash and the current slot (the
// channel openSlot) into extra so the client never needs an RPC handle.
func (u *X402Upto) Upto(maxAmount string) (UptoRequiredEnvelope, error) {
	req, err := u.UptoRequirements(maxAmount)
	if err != nil {
		return UptoRequiredEnvelope{}, err
	}
	blockhash, recentSlot, err := u.recentLifetime()
	if err != nil {
		return UptoRequiredEnvelope{}, fmt.Errorf("failed to fetch recent blockhash: %w", err)
	}
	req.Extra.RecentBlockhash = blockhash
	slot := Slot(recentSlot)
	req.Extra.RecentSlot = &slot
	var resource *ResourceRef
	if u.cfg.Resource != "" {
		resource = &ResourceRef{Type: "http", URL: u.cfg.Resource}
	}
	return UptoRequiredEnvelope{X402Version: X402Version, Resource: resource, Accepts: []UptoRequirements{req}}, nil
}

// PaymentRequiredHeader returns the PAYMENT-REQUIRED header value.
func (u *X402Upto) PaymentRequiredHeader(maxAmount string) (string, string, error) {
	envelope, err := u.Upto(maxAmount)
	if err != nil {
		return "", "", err
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return "", "", err
	}
	return PaymentRequiredHeader, base64.StdEncoding.EncodeToString(raw), nil
}

// SettlementHeader returns the PAYMENT-RESPONSE header value.
func (u *X402Upto) SettlementHeader(settlement UptoSettlementResponse) (string, string, error) {
	raw, err := json.Marshal(settlement)
	if err != nil {
		return "", "", err
	}
	return PaymentResponseHeader, base64.StdEncoding.EncodeToString(raw), nil
}

// ParseUptoPaymentSignature decodes a PAYMENT-SIGNATURE header.
func ParseUptoPaymentSignature(header string) (UptoSignatureEnvelope, error) {
	decoded, err := base64.StdEncoding.DecodeString(header)
	if err != nil {
		return UptoSignatureEnvelope{}, fmt.Errorf("invalid 402 response: %w", err)
	}
	var envelope UptoSignatureEnvelope
	if err := json.Unmarshal(decoded, &envelope); err != nil {
		return UptoSignatureEnvelope{}, fmt.Errorf("invalid 402 response: %w", err)
	}
	if envelope.Scheme == "" && len(envelope.Accepted) > 0 {
		var accepted UptoRequirements
		if err := json.Unmarshal(envelope.Accepted, &accepted); err != nil {
			return UptoSignatureEnvelope{}, fmt.Errorf("invalid accepted requirements: %w", err)
		}
		envelope.Scheme = accepted.Scheme
		envelope.Network = accepted.Network
	}
	if envelope.Scheme != UptoScheme {
		return UptoSignatureEnvelope{}, fmt.Errorf("invalid payload type: %s", envelope.Scheme)
	}
	return envelope, nil
}

// VerifyOpen validates, broadcasts, confirms, and binds a payment-channel
// open. Every pre-broadcast check is PrepareUptoOpen (Phase 3 steps 0 to 7
// and the open acceptance policy); then the co-signature, the broadcast and
// the on-chain rebind.
func (u *X402Upto) VerifyOpen(ctx context.Context, header, maxAmount string) (*UptoVerifiedOpen, error) {
	req, err := u.UptoRequirements(maxAmount)
	if err != nil {
		return nil, err
	}
	programID, err := solana.PublicKeyFromBase58(firstNonEmpty(u.cfg.ChannelProgram, paymentchannels.ProgramID))
	if err != nil {
		return nil, fmt.Errorf("invalid channel program: %w", err)
	}
	// The challenged recentSlot at verify time comes from the providers when
	// wired, else from the RPC inside PrepareUptoOpen.
	var recentSlot *uint64
	if _, slot, slotErr := u.recentLifetime(); slotErr == nil {
		recentSlot = &slot
	}
	prepared, err := PrepareUptoOpen(ctx, u.rpc, header, []UptoRequirements{req}, UptoOpenPolicy{
		FeePayer:                  u.feePayer,
		ReceiverAuthorizer:        u.receiverAuthorizer,
		AcceptedVersions:          u.acceptedVersions(),
		MaxChannelLifetimeSeconds: u.cfg.MaxChannelLifetimeSeconds,
		ProgramID:                 programID,
		NowSeconds:                time.Now().Unix(),
		RecentSlot:                recentSlot,
	})
	if err != nil {
		return nil, err
	}
	guard, err := u.reserveChannel(prepared.ChannelID)
	if err != nil {
		return nil, err
	}
	release := true
	defer func() {
		if release {
			guard.release()
		}
	}()
	if err := ensurePayoutsReady(ctx, u.rpc, prepared, u.feePayer); err != nil {
		return nil, err
	}
	wire, err := CosignUptoOpen(ctx, prepared, u.cfg.FeePayerSigner)
	if err != nil {
		return nil, err
	}
	sig, err := u.broadcast(ctx, wire)
	if err != nil {
		return nil, fmt.Errorf("open broadcast failed: %w", err)
	}
	if err := solanatx.WaitForConfirmation(ctx, u.rpc, sig); err != nil {
		return nil, fmt.Errorf("open confirmation failed: %w", err)
	}
	channel, err := u.fetchChannel(ctx, prepared.ChannelID)
	if err != nil {
		return nil, err
	}
	if err := u.validateChannelState(channel, prepared); err != nil {
		return nil, err
	}
	release = false
	return &UptoVerifiedOpen{
		ChannelID: prepared.ChannelID, Payer: prepared.Payer, Payee: prepared.Payee, RentPayer: channel.RentPayer,
		Mint: prepared.Mint, TokenProgram: prepared.TokenProgram, ProgramID: programID, Distribution: prepared.Distribution,
		Deposit: channel.Deposit, MaxAmount: prepared.MaxAmount, ExpiresAt: prepared.Payload.ExpiresAt,
		Network: req.Network, guard: guard,
	}, nil
}

// broadcast submits the co-signed open in its own message version.
func (u *X402Upto) broadcast(ctx context.Context, wire []byte) (solana.Signature, error) {
	tx, err := txv1.Decode(wire)
	if err != nil {
		return solana.Signature{}, err
	}
	return txv1.Send(ctx, u.rpc, tx)
}

func (u *X402Upto) acceptedVersions() []txv1.Version {
	return txv1.AcceptedVersions(u.cfg.TransactionVersions, u.cfg.TransactionVersions != nil)
}

// validateChannelState rebinds the confirmed channel account to the open.
func (u *X402Upto) validateChannelState(channel *pcgen.Channel, prepared *PreparedUptoOpen) error {
	if channel.Status != uint8(pcgen.ChannelStatus_Open) {
		return errors.New("channel is not open after broadcast")
	}
	if !channel.Mint.Equals(prepared.Mint) {
		return fmt.Errorf("token mint mismatch: expected %s, got %s", prepared.Mint, channel.Mint)
	}
	if !channel.Payee.Equals(prepared.Payee) {
		return fmt.Errorf("channel payee mismatch: expected fee payer %s, got %s", prepared.Payee, channel.Payee)
	}
	expectedDistributionHash := DistributionHash(prepared.Distribution)
	if !bytes.Equal(channel.DistributionHash[:], expectedDistributionHash[:]) {
		return errors.New("channel distribution does not match the expected recipient split")
	}
	if !channel.AuthorizedSigner.Equals(u.receiverAuthorizer) {
		return errors.New("channel authorized_signer is not the receiver authorizer")
	}
	if !channel.RentPayer.Equals(u.feePayer) {
		return errors.New("channel rent_payer is not the fee payer")
	}
	if channel.GracePeriod != prepared.Requirements.Extra.WithdrawDelay {
		return fmt.Errorf("channel withdraw delay %d does not match advertised %d", channel.GracePeriod, prepared.Requirements.Extra.WithdrawDelay)
	}
	if channel.Deposit != prepared.MaxAmount {
		return fmt.Errorf("on-chain deposit %d must equal authorized maximum %d", channel.Deposit, prepared.MaxAmount)
	}
	if !channel.Payer.Equals(prepared.Payer) {
		return fmt.Errorf("channel payer %s does not match payload.from %s", channel.Payer, prepared.Payer)
	}
	return nil
}

// SettleActual settles a metered actual amount against a verified open. When
// the payer's token account cannot take the refund, or cannot be read, it only
// seals the channel and DistributeSealed pays it out later. A settlement that
// may have been sent but could not be confirmed is a
// [*UptoSettlementPendingError]; any other error means no node took it, or it
// failed on-chain.
func (u *X402Upto) SettleActual(ctx context.Context, open *UptoVerifiedOpen, actual uint64) (UptoSettlementResponse, error) {
	if open == nil {
		return UptoSettlementResponse{}, errors.New("verified open is required")
	}
	defer open.Release()
	if err := AssertSettlementWithinCeiling(actual, open.MaxAmount); err != nil {
		return UptoSettlementResponse{}, err
	}
	var instructions []solana.Instruction
	if actual == 0 {
		var err error
		instructions, err = paymentchannels.BuildSettleAndSealInstructions(paymentchannels.SettleAndSealParams{
			Payee: u.feePayer, Channel: open.ChannelID, AuthorizedSigner: u.receiverAuthorizer,
			Signature: nil, CumulativeAmount: 0, ExpiresAt: open.ExpiresAt, ProgramID: open.ProgramID,
		})
		if err != nil {
			return UptoSettlementResponse{}, err
		}
	} else {
		message, err := paymentchannels.VoucherMessageBytes(open.ChannelID, actual, open.ExpiresAt)
		if err != nil {
			return UptoSettlementResponse{}, err
		}
		sigBytes, err := u.cfg.ReceiverAuthorizerSigner.Sign(ctx, message)
		if err != nil {
			return UptoSettlementResponse{}, fmt.Errorf("voucher signing failed: %w", err)
		}
		if len(sigBytes) != 64 {
			return UptoSettlementResponse{}, fmt.Errorf("voucher signature length %d, want 64", len(sigBytes))
		}
		var voucherSignature [64]byte
		copy(voucherSignature[:], sigBytes)
		instructions, err = paymentchannels.BuildSettleAndSealInstructions(paymentchannels.SettleAndSealParams{
			Payee: u.feePayer, Channel: open.ChannelID, AuthorizedSigner: u.receiverAuthorizer,
			Signature: &voucherSignature, CumulativeAmount: actual, ExpiresAt: open.ExpiresAt, ProgramID: open.ProgramID,
		})
		if err != nil {
			return UptoSettlementResponse{}, err
		}
	}
	// The usage is already served and the channel must be sealed either way, so
	// a failed read defers the payout instead of failing the settlement.
	blocked, err := u.refundBlocked(ctx, open, actual)
	if err != nil {
		blocked = err.Error()
	}
	if blocked == "" {
		payout, err := u.distributeInstructions(open)
		if err != nil {
			return UptoSettlementResponse{}, err
		}
		instructions = append(instructions, payout...)
	} else {
		slog.Warn("x402 upto: payer refund account cannot be paid; sealing without distributing, run DistributeSealed to pay out",
			"channel", open.ChannelID, "payer", open.Payer, "refund", open.Deposit-actual, "reason", blocked)
	}
	tx, err := u.signSettlement(ctx, instructions)
	if err != nil {
		return UptoSettlementResponse{}, err
	}
	settlement := UptoSettlementResponse{Success: true, Payer: open.Payer.String(), Transaction: tx.Signatures[0].String(), Network: open.Network, Amount: strconv.FormatUint(actual, 10)}
	landed, err := u.submitSettlement(ctx, tx)
	if err != nil {
		return UptoSettlementResponse{}, err
	}
	if !landed {
		slog.Error("x402 upto: settlement outcome unknown; reconcile this transaction",
			"transaction", settlement.Transaction, "channel", open.ChannelID, "amount", actual)
		settlement.Success = false
		settlement.ErrorReason = UptoErrorSettlementPending
		return UptoSettlementResponse{}, &UptoSettlementPendingError{Settlement: settlement}
	}
	return settlement, nil
}

// distributeInstructions is the payout of a sealed channel: the payee's and
// the treasury's token accounts, then distribute.
func (u *X402Upto) distributeInstructions(open *UptoVerifiedOpen) ([]solana.Instruction, error) {
	payee := open.Payee
	if payee.IsZero() {
		payee = u.feePayer
	}
	distribute, err := paymentchannels.BuildDistributeInstruction(paymentchannels.DistributeParams{
		Channel: open.ChannelID, Payer: open.Payer, RentPayer: open.RentPayer, Payee: payee, Treasury: paymentchannels.TreasuryOwner(),
		Mint: open.Mint, Recipients: open.Distribution, TokenProgram: open.TokenProgram, ProgramID: open.ProgramID,
	})
	if err != nil {
		return nil, err
	}
	createPayeeATA, err := solanatx.BuildCreateAssociatedTokenAccount(u.feePayer, payee, open.Mint, open.TokenProgram)
	if err != nil {
		return nil, fmt.Errorf("build payee ATA create: %w", err)
	}
	createTreasuryATA, err := solanatx.BuildCreateAssociatedTokenAccount(u.feePayer, paymentchannels.TreasuryOwner(), open.Mint, open.TokenProgram)
	if err != nil {
		return nil, fmt.Errorf("build treasury ATA create: %w", err)
	}
	// Recipient accounts are never created here: VerifyOpen refused the open
	// unless each already existed and was usable (ensurePayoutsReady), and
	// funding them would let an owner close and recreate the account to
	// collect the fee payer's rent on every settlement.
	return []solana.Instruction{createPayeeATA, createTreasuryATA, distribute}, nil
}

func (u *X402Upto) signSettlement(ctx context.Context, instructions []solana.Instruction) (*solana.Transaction, error) {
	blockhash, err := u.rpc.GetLatestBlockhash(ctx, rpc.CommitmentConfirmed)
	if err != nil {
		return nil, fmt.Errorf("blockhash fetch failed: %w", err)
	}
	if blockhash == nil || blockhash.Value == nil {
		return nil, errors.New("blockhash fetch failed: empty response")
	}
	tx, err := solana.NewTransaction(instructions, blockhash.Value.Blockhash, solana.TransactionPayer(u.feePayer))
	if err != nil {
		return nil, fmt.Errorf("build settlement transaction: %w", err)
	}
	// settle_and_seal is signed by the fee payer (the channel payee); the
	// receiver authorizer signs only the Ed25519 voucher above.
	if err := signPaykitTransaction(ctx, tx, u.cfg.FeePayerSigner); err != nil {
		return nil, fmt.Errorf("fee payer signing failed: %w", err)
	}
	return tx, nil
}

// Settlement submission budget; tests shorten it. The window is about the
// lifetime of a blockhash: a transaction still missing after it is unlikely to
// land.
var (
	uptoSettleWindow      = 60 * time.Second
	uptoSettleResendEvery = 5 * time.Second
)

// submitSettlement sends the signed settlement and reports whether it landed.
// False means its outcome is unknown and it may still land. An error means it
// moved nothing: no node took it, or it landed and failed.
//
// A lost response, a timeout or a 5xx from a proxy that already forwarded it
// is not a failure, so the signature decides. Until it does, the same signed
// transaction is sent again, which cannot settle twice. A refusal is final
// after a short look at the signature: a retrying proxy may relay the refusal
// of its own repeat.
func (u *X402Upto) submitSettlement(ctx context.Context, tx *solana.Transaction) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, uptoSettleWindow)
	defer cancel()
	deadline, _ := ctx.Deadline()
	sendTimeout := 3 * uptoSettleResendEvery
	maybeSent := false
	var err error
	for first := true; ; first = false {
		// The end of the window would cut a late send off, and that reads
		// like a send whose answer was lost.
		if first || time.Until(deadline) >= sendTimeout {
			if err = ctx.Err(); err == nil {
				err = u.sendSettlement(ctx, tx, sendTimeout)
				maybeSent = maybeSent || !solanatx.IsNotSent(err)
			}
		}
		refused := !maybeSent && solanatx.IsRefused(err)
		wait := uptoSettleResendEvery
		if refused {
			wait /= 5
		}

		waitCtx, stop := context.WithTimeout(ctx, wait)
		waitErr := solanatx.WaitForConfirmation(waitCtx, u.rpc, tx.Signatures[0])
		stop()
		switch {
		case waitErr == nil:
			return true, nil
		case !errors.Is(waitErr, context.DeadlineExceeded) && !errors.Is(waitErr, context.Canceled):
			return false, fmt.Errorf("settle confirmation failed: %w", waitErr)
		case ctx.Err() != nil && maybeSent:
			return false, nil
		case refused || ctx.Err() != nil:
			return false, fmt.Errorf("settle broadcast failed: %w", err)
		}
	}
}

func (u *X402Upto) sendSettlement(ctx context.Context, tx *solana.Transaction, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err := solanatx.SendTransaction(ctx, u.rpc, tx)
	return err
}

// distribution returns the sealed recipient split: always the explicit
// single-entry 100% payTo split. The payee seat is held by the facilitator
// (fee payer) with a zero implicit remainder, so all settled funds must be
// assigned to the recipient through the recipients list.
func (u *X402Upto) distribution() ([]paymentchannels.Distribution, error) {
	recipient, err := solana.PublicKeyFromBase58(u.cfg.Recipient)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient: %w", err)
	}
	return []paymentchannels.Distribution{{
		Recipient: recipient,
		Bps:       10_000,
	}}, nil
}

func (u *X402Upto) reserveChannel(channelID solana.PublicKey) (*uptoInFlightGuard, error) {
	key := channelID.String()
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.inFlight[key]; ok {
		return nil, errors.New("channel is already being processed (concurrent request)")
	}
	u.inFlight[key] = struct{}{}
	return &uptoInFlightGuard{engine: u, key: key}, nil
}

func (u *X402Upto) fetchChannel(ctx context.Context, channelID solana.PublicKey) (*pcgen.Channel, error) {
	info, err := u.rpc.GetAccountInfoWithOpts(ctx, channelID, &rpc.GetAccountInfoOpts{Commitment: rpc.CommitmentConfirmed, Encoding: solana.EncodingBase64})
	if err != nil {
		return nil, fmt.Errorf("channel account fetch failed: %w", err)
	}
	if info == nil || info.Value == nil || info.Value.Data == nil {
		return nil, errors.New("channel account fetch failed: missing account data")
	}
	data := info.Value.Data.GetBinary()
	if len(data) == 0 {
		return nil, errors.New("channel account fetch failed: empty account data")
	}
	channel := new(pcgen.Channel)
	if err := channel.UnmarshalWithDecoder(bin.NewBorshDecoder(data)); err != nil {
		return nil, fmt.Errorf("channel decode failed: %w", err)
	}
	return channel, nil
}

// recentLifetime returns the challenge lifetime pair: a recent blockhash and
// the current slot (the channel open_slot advertised as extra.recentSlot).
// One getLatestBlockhash call supplies both — the response context already
// carries the slot — unless the config providers override them.
func (u *X402Upto) recentLifetime() (string, uint64, error) {
	if u.cfg.RecentBlockhashProvider != nil {
		blockhash, err := u.cfg.RecentBlockhashProvider()
		if err != nil {
			return "", 0, err
		}
		if u.cfg.RecentSlotProvider == nil {
			return "", 0, errors.New("RecentSlotProvider is required when RecentBlockhashProvider is set")
		}
		slot, err := u.cfg.RecentSlotProvider()
		if err != nil {
			return "", 0, err
		}
		return blockhash, slot, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := u.rpc.GetLatestBlockhash(ctx, rpc.CommitmentConfirmed)
	if err != nil {
		return "", 0, err
	}
	if out == nil || out.Value == nil {
		return "", 0, errors.New("empty blockhash response")
	}
	return out.Value.Blockhash.String(), out.Context.Slot, nil
}

func signPaykitTransaction(ctx context.Context, tx *solana.Transaction, signer uptoSigner) error {
	message, err := tx.Message.MarshalBinary()
	if err != nil {
		return err
	}
	sigBytes, err := signer.Sign(ctx, message)
	if err != nil {
		return err
	}
	if len(sigBytes) != 64 {
		return fmt.Errorf("signature length %d, want 64", len(sigBytes))
	}
	pubkey, err := solana.PublicKeyFromBase58(signer.Pubkey())
	if err != nil {
		return err
	}
	signers := tx.Message.Signers()
	if len(tx.Signatures) != len(signers) {
		tx.Signatures = make([]solana.Signature, len(signers))
	}
	for i, key := range signers {
		if key.Equals(pubkey) {
			var sig solana.Signature
			copy(sig[:], sigBytes)
			tx.Signatures[i] = sig
			return nil
		}
	}
	return fmt.Errorf("signer %s is not required by transaction", pubkey)
}

func parseDecimalUnits(amount string, decimals uint8) (string, error) {
	d, err := decimal.NewFromString(amount)
	if err != nil {
		return "", fmt.Errorf("invalid amount %q: %w", amount, err)
	}
	return d.Shift(int32(decimals)).Truncate(0).String(), nil
}

// DistributionHash is the program distribution_hash: sha256 over the u32 LE
// count, then each recipient key and u16 LE bps.
func DistributionHash(recipients []paymentchannels.Distribution) [32]byte {
	hasher := sha256.New()
	var count [4]byte
	binary.LittleEndian.PutUint32(count[:], uint32(len(recipients)))
	_, _ = hasher.Write(count[:])
	for _, recipient := range recipients {
		_, _ = hasher.Write(recipient.Recipient.Bytes())
		var bps [2]byte
		binary.LittleEndian.PutUint16(bps[:], recipient.Bps)
		_, _ = hasher.Write(bps[:])
	}
	var out [32]byte
	copy(out[:], hasher.Sum(nil))
	return out
}

func emptyDistributionHash() []byte { return EmptyDistributionHash[:] }

var EmptyDistributionHash = [32]byte{223, 63, 97, 152, 4, 169, 47, 219, 64, 87, 25, 45, 196, 61, 215, 72, 234, 119, 138, 220, 82, 188, 73, 140, 232, 5, 36, 192, 20, 184, 17, 25}
