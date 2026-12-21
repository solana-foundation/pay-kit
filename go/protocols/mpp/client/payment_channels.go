// Client-side payment-channel opens for the session intent.
//
// These builders turn a parsed session challenge into the on-chain open
// transaction and the matching open action. The escrow terms are the
// caller's (SessionOpenAuthorization), never the challenge's: the deposit,
// whether an operator may sign vouchers, and the longest grace period. The
// open uses the challenge's recentBlockhash once the client's own cluster
// confirms it (OpenBlockhash) and its recentSlot as openSlot. When the
// challenge sponsors fees, feePayerKey is the fee payer and rent payer and
// its signature slot is left for the server.
package client

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// MaxSessionGracePeriodSeconds is the longest grace period an authorization
// accepts unless the caller sets another (30 days). The grace period is how
// long the payer waits, after asking to close, before it can withdraw what
// was not settled.
const MaxSessionGracePeriodSeconds uint32 = 2_592_000

// SessionOpenAuthorization is the escrow terms a caller authorizes for one
// channel open. Construct it with ClientSignedOpen or OperatorSignedOpen;
// the zero value authorizes nothing.
type SessionOpenAuthorization struct {
	depositBaseUnits      uint64
	operator              *solana.PublicKey
	maxGracePeriodSeconds uint32
}

// ClientSignedOpen authorizes locking depositBaseUnits in a channel whose
// vouchers the client signs. A challenge asking for operator vouchers is
// refused.
func ClientSignedOpen(depositBaseUnits uint64) SessionOpenAuthorization {
	return SessionOpenAuthorization{
		depositBaseUnits:      depositBaseUnits,
		maxGracePeriodSeconds: MaxSessionGracePeriodSeconds,
	}
}

// OperatorSignedOpen also accepts a challenge whose vouchers operator signs.
// That operator can settle up to the whole deposit, so depositBaseUnits is
// what the caller is prepared to pay it.
func OperatorSignedOpen(depositBaseUnits uint64, operator solana.PublicKey) SessionOpenAuthorization {
	authorization := ClientSignedOpen(depositBaseUnits)
	authorization.operator = &operator
	return authorization
}

// WithMaxGracePeriod replaces the grace-period ceiling.
func (a SessionOpenAuthorization) WithMaxGracePeriod(seconds uint32) (SessionOpenAuthorization, error) {
	if seconds == 0 {
		return SessionOpenAuthorization{}, fmt.Errorf("maximum grace period must be greater than zero")
	}
	a.maxGracePeriodSeconds = seconds
	return a, nil
}

// DepositBaseUnits returns the authorized deposit.
func (a SessionOpenAuthorization) DepositBaseUnits() uint64 { return a.depositBaseUnits }

// MaxGracePeriodSeconds returns the grace-period ceiling.
func (a SessionOpenAuthorization) MaxGracePeriodSeconds() uint32 { return a.maxGracePeriodSeconds }

// SessionPayout is where a channel pays out: the payee and the ordered
// distribution splits committed at open. These decide who can settle the
// escrow, so they belong in any approval of a session challenge.
type SessionPayout struct {
	Payee  solana.PublicKey
	Splits []paymentchannels.Distribution
}

// SessionPayoutFromRequest returns the payout a challenge asks the client to
// commit to.
func SessionPayoutFromRequest(request intents.SessionRequest) (SessionPayout, error) {
	payee, err := parseChallengePubkey(request.Recipient, "recipient")
	if err != nil {
		return SessionPayout{}, err
	}
	splits, err := parseSessionSplits(request.MethodDetails.DistributionSplits)
	if err != nil {
		return SessionPayout{}, err
	}
	return SessionPayout{Payee: payee, Splits: splits}, nil
}

// PaymentChannelOpenOptions adjusts a derived open. Every field is optional.
type PaymentChannelOpenOptions struct {
	// MaxTransactionVersion is the highest message version the payer's
	// signer signs (a hardware wallet may sign version 0 only); nil is
	// unrestricted.
	MaxTransactionVersion *intents.TransactionVersion
	// GracePeriodSeconds replaces the challenge's gracePeriodSeconds; either
	// is bounded by the authorization's maximum.
	GracePeriodSeconds *uint32
	// OpenSlot replaces the challenge's recentSlot. It may be earlier
	// (shortening the operator's post-close rent float) but never later: the
	// server rejects an openSlot ahead of its challenged recentSlot.
	OpenSlot *uint64
	// Salt fixes the channel salt; nil draws a random u64.
	Salt *uint64
	// ApprovedPayout, when set, refuses an open whose payee and splits are
	// not exactly these, so a challenge cannot commit escrow to destinations
	// nobody approved.
	ApprovedPayout *SessionPayout
}

// PaymentChannelOpen is a fully derived payment-channel open.
type PaymentChannelOpen struct {
	ChannelID          solana.PublicKey
	Payer              solana.PublicKey
	Payee              solana.PublicKey
	Mint               solana.PublicKey
	AuthorizedSigner   solana.PublicKey
	Salt               uint64
	OpenSlot           uint64
	DepositBaseUnits   uint64
	GracePeriodSeconds uint32
	Recipients         []paymentchannels.Distribution
	TokenProgram       solana.PublicKey
	// Deployment is the program and ABI version the channel lives under.
	Deployment paymentchannels.Deployment
	// Hooks is the hook policy a V2 channel commits; nil for V1.
	Hooks *paymentchannels.ChannelHooks
}

// openInstruction is the open for the channel's ABI: the V1 open, or the
// hooked V2 open committing Hooks.
func (o PaymentChannelOpen) openInstruction(rentPayer solana.PublicKey) (solana.Instruction, error) {
	params := o.openChannelParams(rentPayer)
	if o.Deployment.Version() == paymentchannels.ChannelVersion2 {
		return paymentchannels.BuildOpenWithHooksInstruction(params, *o.Hooks)
	}
	return paymentchannels.BuildOpenInstruction(params)
}

// openChannelParams is the instruction input with rentPayer pinned to the
// fee payer in scope. It stays unexported so no caller can build an open
// whose rent payer is not the transaction fee payer.
func (o PaymentChannelOpen) openChannelParams(rentPayer solana.PublicKey) paymentchannels.OpenChannelParams {
	return paymentchannels.OpenChannelParams{
		Payer:            o.Payer,
		RentPayer:        rentPayer,
		Payee:            o.Payee,
		Mint:             o.Mint,
		AuthorizedSigner: o.AuthorizedSigner,
		Salt:             o.Salt,
		OpenSlot:         o.OpenSlot,
		Deposit:          o.DepositBaseUnits,
		GracePeriod:      o.GracePeriodSeconds,
		Recipients:       o.Recipients,
		TokenProgram:     o.TokenProgram,
		ProgramID:        o.Deployment.ProgramID(),
	}
}

// OpenPayload builds the open action payload carrying every field the open
// instruction commits to, plus the payer-signed transaction.
func (o PaymentChannelOpen) OpenPayload(transaction string) intents.OpenPayload {
	splits := make([]intents.SessionSplit, 0, len(o.Recipients))
	for _, recipient := range o.Recipients {
		splits = append(splits, intents.SessionSplit{Recipient: recipient.Recipient.String(), ShareBps: recipient.Bps})
	}
	return intents.OpenPayload{
		ChannelID:          o.ChannelID.String(),
		Payer:              o.Payer.String(),
		Payee:              o.Payee.String(),
		Mint:               o.Mint.String(),
		AuthorizedSigner:   o.AuthorizedSigner.String(),
		Salt:               intents.DecimalU64(o.Salt),
		DepositAmount:      formatBaseUnits(o.DepositBaseUnits),
		GracePeriodSeconds: o.GracePeriodSeconds,
		OpenSlot:           intents.DecimalU64(o.OpenSlot),
		DistributionSplits: splits,
		Transaction:        transaction,
	}
}

// BuildTopUpTransaction builds the payer-signed version 0 topUp of this
// channel for TopUpAction. feePayer is the payer, or the server's
// feePayerKey when it sponsors fees (its slot is left for the server).
func (o PaymentChannelOpen) BuildTopUpTransaction(
	payer solanatx.Signer,
	feePayer solana.PublicKey,
	blockhash OpenBlockhash,
	additionalBaseUnits uint64,
) (string, error) {
	if additionalBaseUnits == 0 {
		return "", fmt.Errorf("top-up additionalAmount must be positive")
	}
	if !payer.PublicKey().Equals(o.Payer) {
		return "", fmt.Errorf("top-up signer %s is not the channel payer %s", payer.PublicKey(), o.Payer)
	}
	params := paymentchannels.TopUpParams{
		Payer:        o.Payer,
		Channel:      o.ChannelID,
		Mint:         o.Mint,
		Amount:       additionalBaseUnits,
		TokenProgram: o.TokenProgram,
		ProgramID:    o.Deployment.ProgramID(),
	}
	var ix solana.Instruction
	var err error
	if o.Deployment.Version() == paymentchannels.ChannelVersion2 {
		ix, err = paymentchannels.BuildTopUpWithHooksInstruction(params, *o.Hooks)
	} else {
		ix, err = paymentchannels.BuildTopUpInstruction(params)
	}
	if err != nil {
		return "", err
	}
	return signPayerTransaction(ix, payer, feePayer, blockhash)
}

// PaymentChannelOpenTransaction is the payer-signed open transaction.
type PaymentChannelOpenTransaction struct {
	ChannelID solana.PublicKey
	// Transaction is the standard base64 wire transaction for
	// OpenPayload.Transaction.
	Transaction string
	// Version is the message version built.
	Version intents.TransactionVersion
}

// DerivePaymentChannelOpen validates the challenge and resolves every open
// parameter: mint and token program, payee, deposit, grace period, splits,
// deployment, openSlot and salt, then derives the channel PDA.
func DerivePaymentChannelOpen(
	request intents.SessionRequest,
	payer, authorizedSigner solana.PublicKey,
	authorization SessionOpenAuthorization,
	options PaymentChannelOpenOptions,
) (PaymentChannelOpen, error) {
	if authorization.maxGracePeriodSeconds == 0 {
		return PaymentChannelOpen{}, fmt.Errorf("session open authorization must come from ClientSignedOpen or OperatorSignedOpen")
	}
	if err := ValidateSessionChallenge(request); err != nil {
		return PaymentChannelOpen{}, err
	}
	channel, err := resolveSessionDeployment(request.MethodDetails)
	if err != nil {
		return PaymentChannelOpen{}, err
	}
	if err := checkVoucherAuthority(request.MethodDetails, authorization, authorizedSigner); err != nil {
		return PaymentChannelOpen{}, err
	}
	open := PaymentChannelOpen{
		Payer: payer, AuthorizedSigner: authorizedSigner, Deployment: channel.deployment, Hooks: channel.hooks,
	}
	if open.Mint, open.TokenProgram, err = resolveSessionMint(request); err != nil {
		return PaymentChannelOpen{}, err
	}
	if open.DepositBaseUnits, err = resolveDeposit(request, authorization); err != nil {
		return PaymentChannelOpen{}, err
	}
	if open.GracePeriodSeconds, err = resolveGracePeriod(request.MethodDetails, authorization, options.GracePeriodSeconds); err != nil {
		return PaymentChannelOpen{}, err
	}
	payout, err := SessionPayoutFromRequest(request)
	if err != nil {
		return PaymentChannelOpen{}, err
	}
	if options.ApprovedPayout != nil && !payout.equal(*options.ApprovedPayout) {
		return PaymentChannelOpen{}, fmt.Errorf("session payout does not match the approved payee and distribution splits")
	}
	open.Payee, open.Recipients = payout.Payee, payout.Splits
	if open.OpenSlot, err = resolveOpenSlot(request.MethodDetails, options.OpenSlot); err != nil {
		return PaymentChannelOpen{}, err
	}
	if open.Salt, err = resolveSalt(options.Salt); err != nil {
		return PaymentChannelOpen{}, err
	}
	open.ChannelID, _, err = paymentchannels.FindChannelPDAForProgram(
		payer, open.Payee, open.Mint, authorizedSigner, open.Salt, open.OpenSlot, channel.deployment.ProgramID())
	if err != nil {
		return PaymentChannelOpen{}, err
	}
	return open, nil
}

// PaymentChannelSessionOpen bundles a derived open, the session tracking it
// and the open action to send.
type PaymentChannelSessionOpen struct {
	Open    PaymentChannelOpen
	Session *ActiveSession
	Action  intents.SessionAction
}

// PaymentChannelSessionOpenOptions configures CreatePaymentChannelSessionOpener.
type PaymentChannelSessionOpenOptions struct {
	Open PaymentChannelOpenOptions
	// Authentication is the payer's reusable proof, required when the
	// operator signs vouchers.
	Authentication *intents.SessionAuthentication
	// IdleTimeoutSeconds selects one of the challenge's
	// idleTimeoutOptionsSeconds.
	IdleTimeoutSeconds *uint32
	// CumulativeBaseUnits resumes the session watermark; nil is zero.
	CumulativeBaseUnits *uint64
	// ExpiresAtUnixSeconds sets the voucher expiry; nil is
	// intents.DefaultSessionExpiresAt.
	ExpiresAtUnixSeconds *int64
}

// CreatePaymentChannelSessionOpener derives the open from the challenge,
// builds and signs the open transaction over the proven blockhash, and
// returns the session plus the open action. The authorized signer is the
// session signer, or the challenge's operator when it signs vouchers.
func CreatePaymentChannelSessionOpener(
	request intents.SessionRequest,
	payer solanatx.Signer,
	sessionSigner VoucherSigner,
	blockhash OpenBlockhash,
	authorization SessionOpenAuthorization,
	options PaymentChannelSessionOpenOptions,
) (PaymentChannelSessionOpen, error) {
	authorizedSigner, err := resolveAuthorizedSigner(request.MethodDetails, sessionSigner, options.Authentication)
	if err != nil {
		return PaymentChannelSessionOpen{}, err
	}
	if err := checkIdleTimeoutSelection(request.MethodDetails, options.IdleTimeoutSeconds); err != nil {
		return PaymentChannelSessionOpen{}, err
	}
	open, tx, err := buildOpen(request, payer, authorizedSigner, blockhash, authorization, options.Open)
	if err != nil {
		return PaymentChannelSessionOpen{}, err
	}
	cumulative := uint64(0)
	if options.CumulativeBaseUnits != nil {
		cumulative = *options.CumulativeBaseUnits
	}
	expiresAt := intents.DefaultSessionExpiresAt
	if options.ExpiresAtUnixSeconds != nil {
		expiresAt = *options.ExpiresAtUnixSeconds
	}
	payload := open.OpenPayload(tx.Transaction)
	payload.Authentication = options.Authentication
	payload.IdleTimeoutSeconds = options.IdleTimeoutSeconds
	return PaymentChannelSessionOpen{
		Open:    open,
		Session: NewActiveSessionWithWatermark(open.ChannelID, sessionSigner, cumulative, expiresAt),
		Action:  intents.NewOpenAction(payload),
	}, nil
}

// BuildOpenPaymentChannelTransaction derives the open and builds its
// payer-signed transaction without a session, for callers that track
// vouchers themselves.
func BuildOpenPaymentChannelTransaction(
	request intents.SessionRequest,
	payer solanatx.Signer,
	authorizedSigner solana.PublicKey,
	blockhash OpenBlockhash,
	authorization SessionOpenAuthorization,
	options PaymentChannelOpenOptions,
) (PaymentChannelOpenTransaction, error) {
	_, tx, err := buildOpen(request, payer, authorizedSigner, blockhash, authorization, options)
	return tx, err
}

// buildOpen negotiates the message version, resolves the fee payer, derives
// the open and signs the payer's slot. Every check runs before signing.
func buildOpen(
	request intents.SessionRequest,
	payer solanatx.Signer,
	authorizedSigner solana.PublicKey,
	blockhash OpenBlockhash,
	authorization SessionOpenAuthorization,
	options PaymentChannelOpenOptions,
) (PaymentChannelOpen, PaymentChannelOpenTransaction, error) {
	version, err := negotiateOpenVersion(request.MethodDetails.TransactionVersions, options.MaxTransactionVersion)
	if err != nil {
		return PaymentChannelOpen{}, PaymentChannelOpenTransaction{}, err
	}
	feePayer, err := SessionFeePayer(request.MethodDetails, payer.PublicKey())
	if err != nil {
		return PaymentChannelOpen{}, PaymentChannelOpenTransaction{}, err
	}
	open, err := DerivePaymentChannelOpen(request, payer.PublicKey(), authorizedSigner, authorization, options)
	if err != nil {
		return PaymentChannelOpen{}, PaymentChannelOpenTransaction{}, err
	}
	ix, err := open.openInstruction(feePayer)
	if err != nil {
		return PaymentChannelOpen{}, PaymentChannelOpenTransaction{}, err
	}
	sign := signPayerTransaction
	if version == intents.TransactionVersionV1 {
		sign = signPayerTransactionV1
	}
	encoded, err := sign(ix, payer, feePayer, blockhash)
	if err != nil {
		return PaymentChannelOpen{}, PaymentChannelOpenTransaction{}, fmt.Errorf("payment-channel open: %w", err)
	}
	return open, PaymentChannelOpenTransaction{ChannelID: open.ChannelID, Transaction: encoded, Version: version}, nil
}

// SessionFeePayer is the fee payer and rent payer the challenge's policy
// names: feePayerKey when the server sponsors fees, the payer otherwise.
func SessionFeePayer(details intents.SessionMethodDetails, payer solana.PublicKey) (solana.PublicKey, error) {
	if details.FeePayer == nil || !*details.FeePayer {
		return payer, nil
	}
	if details.FeePayerKey == nil {
		return solana.PublicKey{}, invalidChallenge("feePayerKey is required when feePayer is true")
	}
	return parseChallengePubkey(*details.FeePayerKey, "feePayerKey")
}

// signPayerTransaction builds a single-instruction version 0 transaction and
// signs the payer's slot only. A bare instruction carries no ComputeBudget
// prefix: every pay-kit server accepts it, and instructions a verifier does
// not expect would turn a valid payment into a rejected one.
func signPayerTransaction(
	ix solana.Instruction,
	payer solanatx.Signer,
	feePayer solana.PublicKey,
	blockhash OpenBlockhash,
) (string, error) {
	if blockhash.hash.IsZero() {
		return "", fmt.Errorf("blockhash must come from VerifyOpenBlockhash or OpenBlockhashFromClientCluster")
	}
	tx, err := solanatx.NewV0Transaction([]solana.Instruction{ix}, blockhash.hash, solana.TransactionPayer(feePayer))
	if err != nil {
		return "", fmt.Errorf("build transaction: %w", err)
	}
	if err := solanatx.SignTransaction(tx, payer); err != nil {
		return "", fmt.Errorf("payer signing failed: %w", err)
	}
	encoded, err := solanatx.EncodeTransactionBase64(tx)
	if err != nil {
		return "", fmt.Errorf("serialize transaction: %w", err)
	}
	return encoded, nil
}

// openComputeUnitLimit is the version-1 open's header unit limit: the
// runtime default for one instruction, within the server's 200,000 cap.
const openComputeUnitLimit uint32 = 200_000

// signPayerTransactionV1 builds a single-instruction version-1 transaction
// whose budget lives in the header (the open's unit limit, no priority fee,
// the maximum loaded-accounts data size, never ComputeBudget
// instructions), signs the payer's slot and leaves a sponsor's slot empty.
func signPayerTransactionV1(
	ix solana.Instruction,
	payer solanatx.Signer,
	feePayer solana.PublicKey,
	blockhash OpenBlockhash,
) (string, error) {
	if blockhash.hash.IsZero() {
		return "", fmt.Errorf("blockhash must come from VerifyOpenBlockhash or OpenBlockhashFromClientCluster")
	}
	limit, loaded, fee := openComputeUnitLimit, txv1.MaxLoadedAccountsDataSizeBytes, uint64(0)
	tx, err := txv1.Compile([]solana.Instruction{ix}, feePayer, blockhash.hash, txv1.Config{
		PriorityFeeLamports: &fee, ComputeUnitLimit: &limit, LoadedAccountsDataSizeLimitBytes: &loaded,
	})
	if err != nil {
		return "", fmt.Errorf("build version 1 transaction: %w", err)
	}
	message, err := tx.MessageBytes()
	if err != nil {
		return "", fmt.Errorf("serialize version 1 transaction: %w", err)
	}
	signed := false
	for index := range tx.Signatures {
		if tx.Message.AccountKeys[index].Equals(payer.PublicKey()) {
			if tx.Signatures[index], err = payer.Sign(message); err != nil {
				return "", fmt.Errorf("payer signing failed: %w", err)
			}
			signed = true
		}
	}
	if !signed {
		return "", fmt.Errorf("payer signing failed: payer is not a transaction signer")
	}
	wire, err := tx.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("serialize version 1 transaction: %w", err)
	}
	return base64.StdEncoding.EncodeToString(wire), nil
}

// resolveAuthorizedSigner is the session signer, or the challenge's operator
// when it signs vouchers; operator channels also need the payer's proof.
func resolveAuthorizedSigner(
	details intents.SessionMethodDetails,
	sessionSigner VoucherSigner,
	authentication *intents.SessionAuthentication,
) (solana.PublicKey, error) {
	if details.VoucherSigner == nil || *details.VoucherSigner == intents.SessionVoucherSignerClient {
		return sessionSigner.PublicKey(), nil
	}
	if details.Operator == nil {
		return solana.PublicKey{}, invalidChallenge("operator is required for operator vouchers")
	}
	operator, err := parseChallengePubkey(*details.Operator, "operator")
	if err != nil {
		return solana.PublicKey{}, err
	}
	if authentication == nil {
		return solana.PublicKey{}, fmt.Errorf("operator voucher signing requires the payer's session authentication")
	}
	return operator, nil
}

// checkVoucherAuthority refuses operator vouchers the caller did not
// authorize, and an authorized signer that is not that operator.
func checkVoucherAuthority(
	details intents.SessionMethodDetails,
	authorization SessionOpenAuthorization,
	authorizedSigner solana.PublicKey,
) error {
	if details.VoucherSigner == nil || *details.VoucherSigner == intents.SessionVoucherSignerClient {
		return nil
	}
	if details.Operator == nil {
		return invalidChallenge("operator is required for operator vouchers")
	}
	operator, err := parseChallengePubkey(*details.Operator, "operator")
	if err != nil {
		return err
	}
	if authorization.operator == nil || !authorization.operator.Equals(operator) {
		return invalidChallenge(
			"session challenge asks for vouchers signed by operator %s, which the caller did not authorize", operator)
	}
	if !authorizedSigner.Equals(operator) {
		return fmt.Errorf("authorized signer is not the challenge's operator")
	}
	return nil
}

// checkIdleTimeoutSelection refuses an idle timeout the server did not offer.
func checkIdleTimeoutSelection(details intents.SessionMethodDetails, selected *uint32) error {
	if selected == nil {
		return nil
	}
	for _, offered := range details.IdleTimeoutOptionsSeconds {
		if offered == *selected {
			return nil
		}
	}
	return fmt.Errorf("idleTimeoutSeconds %d is not one of the challenge's idleTimeoutOptionsSeconds", *selected)
}

// resolveSessionMint resolves the currency to an SPL mint and its token
// program: the challenge's tokenProgram, else the currency's default.
func resolveSessionMint(request intents.SessionRequest) (solana.PublicKey, solana.PublicKey, error) {
	network := request.MethodDetails.Network
	address := paycore.ResolveMint(request.Currency, network)
	if address == "" {
		return solana.PublicKey{}, solana.PublicKey{}, invalidChallenge("session payment channels require an SPL token")
	}
	mint, err := parseChallengePubkey(address, "mint")
	if err != nil {
		return solana.PublicKey{}, solana.PublicKey{}, err
	}
	program := paycore.DefaultTokenProgramForCurrency(request.Currency, network)
	if request.MethodDetails.TokenProgram != nil {
		program = *request.MethodDetails.TokenProgram
	}
	tokenProgram, err := parseChallengePubkey(program, "tokenProgram")
	if err != nil {
		return solana.PublicKey{}, solana.PublicKey{}, err
	}
	return mint, tokenProgram, nil
}

// resolveDeposit is the authorized deposit, checked against the challenge's
// minimumDeposit. The challenge's suggestedDeposit is never used.
func resolveDeposit(request intents.SessionRequest, authorization SessionOpenAuthorization) (uint64, error) {
	deposit := authorization.depositBaseUnits
	if deposit == 0 {
		return 0, fmt.Errorf("deposit must be greater than zero")
	}
	if request.MinimumDeposit != nil {
		minimum, err := intents.ParseBaseUnits(*request.MinimumDeposit, "minimumDeposit")
		if err != nil {
			return 0, invalidChallenge("%v", err)
		}
		if deposit < minimum {
			return 0, fmt.Errorf("deposit %d is below minimumDeposit %d", deposit, minimum)
		}
	}
	return deposit, nil
}

// resolveGracePeriod is the override or the challenge's gracePeriodSeconds,
// bounded by the authorization.
func resolveGracePeriod(
	details intents.SessionMethodDetails,
	authorization SessionOpenAuthorization,
	override *uint32,
) (uint32, error) {
	var seconds uint32
	switch {
	case override != nil:
		seconds = *override
	case details.GracePeriodSeconds != nil:
		seconds = *details.GracePeriodSeconds
	default:
		return 0, invalidChallenge("session challenge missing gracePeriodSeconds")
	}
	if seconds == 0 {
		return 0, fmt.Errorf("grace period must be greater than zero")
	}
	if seconds > authorization.maxGracePeriodSeconds {
		return 0, fmt.Errorf("session gracePeriodSeconds %d exceeds the authorized maximum %d",
			seconds, authorization.maxGracePeriodSeconds)
	}
	return seconds, nil
}

// resolveOpenSlot is the challenge's recentSlot, or an override no later
// than it.
func resolveOpenSlot(details intents.SessionMethodDetails, override *uint64) (uint64, error) {
	if override == nil {
		if details.RecentSlot == nil {
			return 0, invalidChallenge("session challenge is missing recentSlot; a new-channel challenge must provide it")
		}
		return uint64(*details.RecentSlot), nil
	}
	if details.RecentSlot != nil && *override > uint64(*details.RecentSlot) {
		return 0, fmt.Errorf("openSlot override %d is ahead of the challenged recentSlot %d",
			*override, uint64(*details.RecentSlot))
	}
	return *override, nil
}

// resolveSalt is the fixed salt or a random u64 from the system CSPRNG.
func resolveSalt(fixed *uint64) (uint64, error) {
	if fixed != nil {
		return *fixed, nil
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, fmt.Errorf("generate channel salt: %w", err)
	}
	return binary.LittleEndian.Uint64(buf[:]), nil
}

// equal reports whether two payouts name the same payee and ordered splits.
func (p SessionPayout) equal(other SessionPayout) bool {
	if !p.Payee.Equals(other.Payee) || len(p.Splits) != len(other.Splits) {
		return false
	}
	for i := range p.Splits {
		if !p.Splits[i].Recipient.Equals(other.Splits[i].Recipient) || p.Splits[i].Bps != other.Splits[i].Bps {
			return false
		}
	}
	return true
}

// parseSessionSplits converts challenge splits into instruction distributions.
func parseSessionSplits(splits []intents.SessionSplit) ([]paymentchannels.Distribution, error) {
	recipients := make([]paymentchannels.Distribution, 0, len(splits))
	for _, split := range splits {
		recipient, err := parseChallengePubkey(split.Recipient, "split recipient")
		if err != nil {
			return nil, err
		}
		recipients = append(recipients, paymentchannels.Distribution{Recipient: recipient, Bps: split.ShareBps})
	}
	return recipients, nil
}

// parseChallengePubkey parses a base58 pubkey a challenge supplied.
func parseChallengePubkey(value, label string) (solana.PublicKey, error) {
	key, err := solana.PublicKeyFromBase58(value)
	if err != nil {
		return solana.PublicKey{}, invalidChallenge("invalid %s %q: %v", label, value, err)
	}
	return key, nil
}

// NewEphemeralSessionSigner generates a fresh in-memory session key. Session
// voucher keys authorize spend only within one channel's deposit, so one per
// session is the production path.
func NewEphemeralSessionSigner() (VoucherSigner, error) {
	key, err := solana.NewRandomPrivateKey()
	if err != nil {
		return nil, fmt.Errorf("generate session signer: %w", err)
	}
	return key, nil
}

// formatBaseUnits renders a u64 amount as the wire's decimal string.
func formatBaseUnits(amountBaseUnits uint64) string {
	return strconv.FormatUint(amountBaseUnits, 10)
}
