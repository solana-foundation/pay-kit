package batchsettlement

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// The server self-facilitates: one fee-payer key is the transaction fee
// payer, the channel rent_payer and the zero-share channel payee (a
// lifecycle authority that can seal and reclaim, but never advance the
// settled watermark, since only the client's payerAuthorizer signs vouchers).
//
// Request lifecycle (the authorization flow): VerifyAndReservePayment runs
// before the resource handler; it verifies the payload, refreshes the
// channel from confirmed chain state, and durably reserves the
// authorization. A handler that succeeds is recorded (MarkHandlerSucceeded)
// and committed (FinishCommit: broadcasts any deposit, advances the
// watermark); a handler that fails releases it (ReleaseAuthorization).

const (
	solanaDevnetCAIP2  = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"
	solanaTestnetCAIP2 = "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z"
	solanaMainnetCAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
	// chargeReservationLeaseSeconds is the floor of a request's reservation lease.
	chargeReservationLeaseSeconds int64 = 60
	// defaultSnapshotMaxAgeSeconds is how long a confirmed channel read is trusted.
	defaultSnapshotMaxAgeSeconds int64 = 30
	rpcTimeout                         = 10 * time.Second
)

// devnetTreasuryOwner is the treasury owner baked into the devnet build of
// the payment-channels program (the mainnet one is paymentchannels.TreasuryOwner).
var devnetTreasuryOwner = solana.MustPublicKeyFromBase58("4zTeC5mVqWLruDexgU2mV66p9t5vCA9JyiZqdGDUspap")

// Signer is the fee-payer key: it signs raw message bytes.
type Signer = solanatx.Signer

// RPC is the chain access the server needs; *rpc.Client satisfies it.
type RPC interface {
	GetAccountInfoWithOpts(ctx context.Context, account solana.PublicKey, opts *rpc.GetAccountInfoOpts) (*rpc.GetAccountInfoResult, error)
	GetLatestBlockhash(ctx context.Context, commitment rpc.CommitmentType) (*rpc.GetLatestBlockhashResult, error)
	IsBlockhashValid(ctx context.Context, blockHash solana.Hash, commitment rpc.CommitmentType) (*rpc.IsValidBlockhashResult, error)
	GetSignatureStatuses(ctx context.Context, searchTransactionHistory bool, signatures ...solana.Signature) (*rpc.GetSignatureStatusesResult, error)
	SimulateRawTransactionWithOpts(ctx context.Context, wire []byte, opts *rpc.SimulateTransactionOpts) (*rpc.SimulateTransactionResponse, error)
	SendRawTransactionWithOpts(ctx context.Context, wire []byte, opts rpc.TransactionOpts) (solana.Signature, error)
}

// Config configures a batch-settlement server. Fields without a stated
// default are required.
type Config struct {
	PayTo          string
	Cluster        string
	FeePayerSigner Signer
	// Currency is a stablecoin symbol or a mint address.
	Currency string
	Decimals uint8
	// TokenProgram defaults to the currency's known token program.
	TokenProgram string
	// RPCURL defaults to the cluster's public endpoint; RPC overrides it.
	RPCURL            string
	RPC               RPC
	MaxTimeoutSeconds uint64
	WithdrawDelay     uint32
	Memo              *string
	// ReceiverAuthorizer defaults to the fee payer.
	ReceiverAuthorizer *string
	// ProgramID defaults to the canonical payment-channels program.
	ProgramID *string
	// ChannelSnapshotMaxAgeSeconds defaults to 30.
	ChannelSnapshotMaxAgeSeconds *int64
	// TransactionVersions is the set this server accepts and advertises;
	// nil means [0]. Accepting 1 also advertises version-1 redemption capacity.
	TransactionVersions []txv1.Version
	// Clock returns unix seconds; defaults to the wall clock.
	Clock func() int64
}

// Server is the resource-server handler for the SVM batch-settlement scheme.
type Server struct {
	cfg                Config
	rpc                RPC
	store              Store
	feePayer           solana.PublicKey
	receiverAuthorizer solana.PublicKey
	programID          solana.PublicKey
	mint               solana.PublicKey
	tokenProgram       solana.PublicKey
	payTo              solana.PublicKey
	acceptedVersions   []txv1.Version
	snapshotMaxAge     int64
	clock              func() int64
	mu                 sync.Mutex
	inFlight           map[string]struct{}
}

// NewServer validates cfg and returns a server backed by store.
func NewServer(cfg Config, store Store) (*Server, error) {
	if store == nil {
		return nil, errors.New("batch-settlement server requires a channel store")
	}
	if cfg.FeePayerSigner == nil {
		return nil, errors.New("batch-settlement server requires a fee payer signer")
	}
	s := &Server{cfg: cfg, store: store, feePayer: cfg.FeePayerSigner.PublicKey(), inFlight: map[string]struct{}{}}
	if err := s.resolveKeys(); err != nil {
		return nil, err
	}
	if err := s.resolveLimits(); err != nil {
		return nil, err
	}
	s.rpc = cfg.RPC
	if s.rpc == nil {
		url := cfg.RPCURL
		if url == "" {
			url = paycore.DefaultRPCURL(cfg.Cluster)
		}
		s.rpc = rpc.New(url)
	}
	s.clock = cfg.Clock
	if s.clock == nil {
		s.clock = func() int64 { return time.Now().Unix() }
	}
	return s, nil
}

func (s *Server) resolveKeys() error {
	var err error
	if s.payTo, err = ParsePubkey(s.cfg.PayTo); err != nil {
		return fmt.Errorf("payTo: %w", err)
	}
	s.receiverAuthorizer = s.feePayer
	if s.cfg.ReceiverAuthorizer != nil {
		if s.receiverAuthorizer, err = ParsePubkey(*s.cfg.ReceiverAuthorizer); err != nil {
			return fmt.Errorf("receiverAuthorizer: %w", err)
		}
	}
	s.programID = paymentchannels.ProgramPubkey()
	if s.cfg.ProgramID != nil {
		if s.programID, err = ParsePubkey(*s.cfg.ProgramID); err != nil {
			return fmt.Errorf("programId: %w", err)
		}
	}
	mint := paycore.ResolveMint(s.cfg.Currency, s.cfg.Cluster)
	if mint == "" {
		return errors.New("batch-settlement requires an SPL token")
	}
	if s.mint, err = ParsePubkey(mint); err != nil {
		return fmt.Errorf("currency: %w", err)
	}
	declared := s.cfg.TokenProgram
	if declared == "" {
		declared = paycore.DefaultTokenProgramForCurrency(s.cfg.Currency, s.cfg.Cluster)
	}
	s.tokenProgram, err = CheckTokenProgram(declared)
	return err
}

func (s *Server) resolveLimits() error {
	if err := CheckWithdrawDelay(s.cfg.WithdrawDelay, s.cfg.MaxTimeoutSeconds); err != nil {
		return err
	}
	s.snapshotMaxAge = defaultSnapshotMaxAgeSeconds
	if s.cfg.ChannelSnapshotMaxAgeSeconds != nil {
		s.snapshotMaxAge = *s.cfg.ChannelSnapshotMaxAgeSeconds
	}
	if s.snapshotMaxAge < 0 {
		return errors.New("channel snapshot max age must not be negative")
	}
	if lease := s.leaseSeconds(); s.snapshotMaxAge+lease >= int64(s.cfg.WithdrawDelay) {
		return fmt.Errorf("channel snapshot max age %ds plus the %ds reservation lease must be shorter than withdrawDelay %d",
			s.snapshotMaxAge, lease, s.cfg.WithdrawDelay)
	}
	versions := s.cfg.TransactionVersions
	if versions == nil {
		versions = txv1.DefaultAcceptedVersions
	}
	if len(versions) == 0 {
		return errors.New("transactionVersions must accept at least one version")
	}
	seen := map[txv1.Version]bool{}
	for _, version := range versions {
		if version != txv1.V0 && version != txv1.V1 {
			return fmt.Errorf("unsupported transaction version %d", version)
		}
		if !seen[version] {
			seen[version] = true
			s.acceptedVersions = append(s.acceptedVersions, version)
		}
	}
	sort.Slice(s.acceptedVersions, func(i, j int) bool { return s.acceptedVersions[i] < s.acceptedVersions[j] })
	return nil
}

func (s *Server) leaseSeconds() int64 {
	if timeout := int64(s.cfg.MaxTimeoutSeconds); timeout > chargeReservationLeaseSeconds {
		return timeout
	}
	return chargeReservationLeaseSeconds
}

// FeePayer is the advertised extra.feePayer.
func (s *Server) FeePayer() solana.PublicKey { return s.feePayer }

// Network is the CAIP-2 network of the configured cluster.
func (s *Server) Network() string {
	switch s.cfg.Cluster {
	case "devnet", "localnet", "solana-devnet", solanaDevnetCAIP2:
		return solanaDevnetCAIP2
	case "testnet", "solana-testnet", solanaTestnetCAIP2:
		return solanaTestnetCAIP2
	default:
		return solanaMainnetCAIP2
	}
}

func (s *Server) treasuryOwner() solana.PublicKey {
	if s.cfg.ProgramID == nil && (s.cfg.Cluster == "devnet" || s.cfg.Cluster == "solana-devnet" || s.cfg.Cluster == solanaDevnetCAIP2) {
		return devnetTreasuryOwner
	}
	return paymentchannels.TreasuryOwner()
}

// Binding is the deployment binding stamped on and required of every record.
func (s *Server) Binding() ChannelBinding {
	return ChannelBinding{Scheme: Scheme, PayTo: s.cfg.PayTo, Network: s.Network(), ProgramID: s.programID.String()}
}

func (s *Server) highestVersion() txv1.Version { return s.acceptedVersions[len(s.acceptedVersions)-1] }

// Requirements is the route's batch-settlement requirement for a decimal
// price. Pure: no RPC.
func (s *Server) Requirements(price string) (Requirements, error) {
	amount, err := parseUnits(price, s.cfg.Decimals)
	if err != nil {
		return Requirements{}, err
	}
	receiverAuthorizer := s.receiverAuthorizer.String()
	extra := Extra{
		FeePayer: s.feePayer.String(), ReceiverAuthorizer: &receiverAuthorizer, WithdrawDelay: s.cfg.WithdrawDelay,
		TokenProgram: s.tokenProgram.String(), Memo: s.cfg.Memo,
	}
	if len(s.acceptedVersions) != 1 || s.acceptedVersions[0] != txv1.V0 {
		versions := append([]txv1.Version(nil), s.acceptedVersions...)
		extra.TransactionVersions = &versions
	}
	if s.highestVersion() == txv1.V1 {
		claims, settles := uint32(V1MaxClaimChannels), uint32(V1MaxSettleChannels)
		extra.MaxClaimChannels, extra.MaxSettleChannels = &claims, &settles
	}
	return Requirements{
		Scheme: Scheme, Network: s.Network(), Amount: amount, Asset: s.mint.String(), PayTo: s.cfg.PayTo,
		MaxTimeoutSeconds: s.cfg.MaxTimeoutSeconds, Extra: extra,
	}, nil
}

// ParsePayment decodes a PAYMENT-SIGNATURE header into a batch payment.
func ParsePayment(header string) (PaymentPayload, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(header)
	if err != nil {
		return PaymentPayload{}, fmt.Errorf("%w: %v", ErrInvalidPayment, err)
	}
	var envelope PaymentPayload
	if err := json.Unmarshal(raw, &envelope); err != nil {
		var coded *Error
		if errors.As(err, &coded) {
			return PaymentPayload{}, err
		}
		return PaymentPayload{}, fmt.Errorf("%w: %v", ErrInvalidPayment, err)
	}
	if envelope.Accepted.Scheme != Scheme {
		return PaymentPayload{}, fmt.Errorf("%w %q", ErrUnsupportedScheme, envelope.Accepted.Scheme)
	}
	return envelope, nil
}

// parseUnits converts a decimal amount to base units, refusing signs,
// exponents, empty halves and more fractional digits than decimals.
func parseUnits(amount string, decimals uint8) (string, error) {
	amount = strings.TrimSpace(amount)
	whole, fraction, hasFraction := strings.Cut(amount, ".")
	invalid := fmt.Errorf("invalid amount: %q", amount)
	if whole == "" || (hasFraction && fraction == "") || !isDigits(whole) || (hasFraction && !isDigits(fraction)) {
		return "", invalid
	}
	if len(fraction) > int(decimals) {
		return "", fmt.Errorf("amount %s has too many decimal places for %d decimals", amount, decimals)
	}
	digits := strings.TrimLeft(whole+fraction+strings.Repeat("0", int(decimals)-len(fraction)), "0")
	if digits == "" {
		digits = "0"
	}
	if _, err := ParseAmount(digits, "amount"); err != nil {
		return "", invalid
	}
	return digits, nil
}

func isDigits(text string) bool {
	for _, ch := range text {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return text != ""
}

// acquire takes the channel's in-flight slot.
func (s *Server) acquire(channelID string) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.inFlight[channelID]; busy {
		return nil, fail(CodeDuplicateSettlement, fmt.Sprintf("channel %s already has a request in flight", channelID))
	}
	s.inFlight[channelID] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			delete(s.inFlight, channelID)
		})
	}, nil
}

func rpcContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, rpcTimeout)
}
