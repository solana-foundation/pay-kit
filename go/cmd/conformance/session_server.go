package main

// Session server vectors (input.sessionServerVerify, input.sessionOpenVerify),
// mirroring rust/crates/kit/examples/vector_runner/session.rs: the SDK
// SessionServer configured from the vector's `server`, over a store seeded
// with the vector's `channel`, handed the `credential` parsed with the SDK
// wire types. The SDK's checks decide; this file only maps the SDK's error
// messages onto the shared reject codes.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/server"
)

// sessionServerJSON is the vector's `server` block.
type sessionServerJSON struct {
	Operator                  string                        `json:"operator"`
	Recipient                 string                        `json:"recipient"`
	Amount                    json.Number                   `json:"amount"`
	Currency                  string                        `json:"currency"`
	Decimals                  uint8                         `json:"decimals"`
	Network                   string                        `json:"network"`
	DistributionSplits        []intents.SessionSplit        `json:"distributionSplits"`
	TokenProgram              string                        `json:"tokenProgram"`
	SuggestedDeposit          *json.Number                  `json:"suggestedDeposit"`
	MinimumDeposit            *json.Number                  `json:"minimumDeposit"`
	GracePeriodSeconds        uint32                        `json:"gracePeriodSeconds"`
	IdleTimeoutSeconds        uint32                        `json:"idleTimeoutSeconds"`
	IdleTimeoutOptionsSeconds []uint32                      `json:"idleTimeoutOptionsSeconds"`
	VoucherSigner             intents.SessionVoucherSigner  `json:"voucherSigner"`
	FeePayer                  string                        `json:"feePayer"`
	ChannelProgram            string                        `json:"channelProgram"`
	ChannelVersion            *uint8                        `json:"channelVersion"`
	ChannelHooks              *paymentchannels.ChannelHooks `json:"channelHooks"`
	TransactionVersions       []intents.TransactionVersion  `json:"transactionVersions"`
}

// sessionServerVerifyJSON is input.sessionServerVerify.
type sessionServerVerifyJSON struct {
	Server     sessionServerJSON `json:"server"`
	Channel    json.RawMessage   `json:"channel"`
	Credential json.RawMessage   `json:"credential"`
	Challenge  struct {
		ID              string             `json:"id"`
		RecentBlockhash string             `json:"recentBlockhash"`
		RecentSlot      intents.DecimalU64 `json:"recentSlot"`
	} `json:"challenge"`
	IdempotencyKey string       `json:"idempotencyKey"`
	MeteredAmount  *json.Number `json:"meteredAmount"`
}

// sessionOpenVerifyJSON is input.sessionOpenVerify.
type sessionOpenVerifyJSON struct {
	Server              sessionServerJSON `json:"server"`
	Open                json.RawMessage   `json:"open"`
	ChallengedBlockhash string            `json:"challengedBlockhash"`
}

func optionalU64(value *json.Number, name string) (*uint64, error) {
	if value == nil {
		return nil, nil
	}
	parsed, err := strconv.ParseUint(value.String(), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", name, err)
	}
	return &parsed, nil
}

// errUnsupportedServer marks a server configuration the SDK cannot express.
type errUnsupportedServer struct{ reason string }

func (e errUnsupportedServer) Error() string { return e.reason }

// sessionServer builds the SDK SessionServer the vector's `server` block
// configures, over store.
func sessionServer(in sessionServerJSON, input VectorInput, store server.ChannelStore) (*server.SessionServer, error) {
	for _, version := range in.TransactionVersions {
		if version != intents.TransactionVersionV0 {
			return nil, errUnsupportedServer{"the Go session server accepts transaction version 0 only"}
		}
	}
	amount, err := strconv.ParseUint(in.Amount.String(), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid server.amount: %w", err)
	}
	config := server.SessionConfig{
		Operator: in.Operator, Recipient: in.Recipient, Amount: amount, Currency: in.Currency,
		Decimals: in.Decimals, Network: in.Network, TokenProgram: in.TokenProgram,
		GracePeriodSeconds: in.GracePeriodSeconds, IdleTimeoutSeconds: in.IdleTimeoutSeconds,
		IdleTimeoutOptionsSeconds: in.IdleTimeoutOptionsSeconds, VoucherSigner: in.VoucherSigner,
		ChannelVersion: in.ChannelVersion, ChannelHooks: in.ChannelHooks,
		TransactionVersions: in.TransactionVersions,
	}
	if config.SuggestedDeposit, err = optionalU64(in.SuggestedDeposit, "suggestedDeposit"); err != nil {
		return nil, err
	}
	if config.MinimumDeposit, err = optionalU64(in.MinimumDeposit, "minimumDeposit"); err != nil {
		return nil, err
	}
	for _, split := range in.DistributionSplits {
		recipient, err := solana.PublicKeyFromBase58(split.Recipient)
		if err != nil {
			return nil, fmt.Errorf("invalid split recipient: %w", err)
		}
		config.Splits = append(config.Splits, server.Split{Recipient: recipient, BPS: split.ShareBps})
	}
	if in.ChannelProgram != "" {
		program, err := solana.PublicKeyFromBase58(in.ChannelProgram)
		if err != nil {
			return nil, fmt.Errorf("invalid channelProgram: %w", err)
		}
		config.ChannelProgram = &program
	}
	if in.FeePayer != "" {
		if input.SessionServerFeePayerSecretKey == nil {
			return nil, fmt.Errorf("server.feePayer without its secret key")
		}
		signer, err := newLocalSigner(input.SessionServerFeePayerSecretKey)
		if err != nil {
			return nil, err
		}
		if signer.PublicKey().String() != in.FeePayer {
			return nil, fmt.Errorf("sessionServerFeePayerSecretKey is not server.feePayer")
		}
		config.FeePayer = signer
	}
	if input.SessionServerOperatorSecretKey != nil {
		signer, err := newLocalSigner(input.SessionServerOperatorSecretKey)
		if err != nil {
			return nil, err
		}
		config.OperatorSigner = signer
	}
	return server.NewSessionServer(config, store), nil
}

func runSessionServerVerify(vector Vector) RunnerResult {
	var params sessionServerVerifyJSON
	if err := json.Unmarshal(vector.Input.SessionServerVerify, &params); err != nil {
		return rejected(vector.ID, fmt.Errorf("invalid sessionServerVerify input: %w", err))
	}
	store := server.NewMemoryChannelStore()
	ctx := context.Background()
	if len(params.Channel) > 0 {
		state, err := storedChannel(params.Channel)
		if err != nil {
			return rejected(vector.ID, err)
		}
		if _, err := store.UpdateChannel(ctx, state.ChannelID, func(*server.ChannelState) (server.ChannelState, error) {
			return state, nil
		}); err != nil {
			return rejected(vector.ID, err)
		}
	}
	sdk, err := sessionServer(params.Server, vector.Input, store)
	if err != nil {
		return sessionServerSetupFailure(vector.ID, err)
	}
	var action intents.SessionAction
	if err := json.Unmarshal(params.Credential, &action); err != nil {
		return sessionReject(vector.ID, fmt.Errorf("invalid payload: session credential: %w", err))
	}
	result := RunnerResult{ID: vector.ID, Outcome: "accept"}
	switch {
	case action.Open != nil:
		_, err = sdk.VerifyOpenPreBroadcast(action.Open, server.SessionOpenContext{
			ChallengeID: params.Challenge.ID, RecentBlockhash: params.Challenge.RecentBlockhash,
			RecentSlot: uint64(params.Challenge.RecentSlot),
		})
	case action.Voucher != nil:
		_, err = sdk.VerifyVoucher(ctx, action.Voucher, sdk.Config().Amount)
	case action.TopUp != nil:
		_, err = sdk.VerifyTopUpPreBroadcast(ctx, action.TopUp)
	case action.Close != nil:
		_, err = sdk.ProcessClose(ctx, action.Close)
	case action.Use != nil:
		result.SessionVoucher, err = sessionUse(ctx, sdk, store, params, action.Use)
	}
	if err != nil {
		return sessionReject(vector.ID, err)
	}
	return result
}

// sessionUse charges a use: the challenged price through ProcessUse, or the
// vector's meteredAmount through AuthenticateUse then
// ChargeOperatorRequest; the result is read back from the store, so a
// voucher the SDK returns but does not persist fails.
func sessionUse(ctx context.Context, sdk *server.SessionServer, store server.ChannelStore, params sessionServerVerifyJSON, use *intents.UsePayload) (*SessionVoucherResult, error) {
	metered, err := optionalU64(params.MeteredAmount, "meteredAmount")
	if err != nil {
		return nil, err
	}
	var charge server.OperatorCharge
	if metered == nil {
		charge, err = sdk.ProcessUse(ctx, use, params.Challenge.ID, params.IdempotencyKey)
	} else {
		var authenticated server.AuthenticatedUse
		authenticated, err = sdk.AuthenticateUse(ctx, use, params.Challenge.ID, params.IdempotencyKey)
		if err == nil {
			charge, err = sdk.ChargeOperatorRequest(ctx, authenticated, sdk.Config().OperatorSigner, *metered)
		}
	}
	if err != nil {
		return nil, err
	}
	stored, err := store.GetChannel(ctx, use.ChannelID)
	if err != nil || stored == nil {
		return nil, fmt.Errorf("channel missing after use: %v", err)
	}
	if stored.HighestVoucherSignature == nil || *stored.HighestVoucherSignature != charge.Voucher.Signature ||
		strconv.FormatUint(stored.Cumulative, 10) != charge.Voucher.Data.CumulativeAmount {
		return nil, fmt.Errorf("the returned use voucher is not the persisted one")
	}
	return &SessionVoucherResult{
		ChannelID:        stored.ChannelID,
		CumulativeAmount: strconv.FormatUint(stored.Cumulative, 10),
		SpentAmount:      strconv.FormatUint(stored.SpentAmount, 10),
		Signer:           charge.Voucher.Signer,
	}, nil
}

func runSessionOpenVerify(vector Vector) RunnerResult {
	var params sessionOpenVerifyJSON
	if err := json.Unmarshal(vector.Input.SessionOpenVerify, &params); err != nil {
		return rejected(vector.ID, fmt.Errorf("invalid sessionOpenVerify input: %w", err))
	}
	sdk, err := sessionServer(params.Server, vector.Input, server.NewMemoryChannelStore())
	if err != nil {
		return sessionServerSetupFailure(vector.ID, err)
	}
	var open intents.OpenPayload
	if err := json.Unmarshal(params.Open, &open); err != nil {
		return sessionReject(vector.ID, fmt.Errorf("invalid payload: open: %w", err))
	}
	if _, err := sdk.VerifyOpenTransactionPreBroadcast(&open, params.ChallengedBlockhash); err != nil {
		return sessionReject(vector.ID, err)
	}
	return RunnerResult{ID: vector.ID, Outcome: "accept"}
}

func sessionServerSetupFailure(id string, err error) RunnerResult {
	if unsupported, ok := err.(errUnsupportedServer); ok {
		return RunnerResult{ID: id, Outcome: "unsupported-mode", Error: "unsupported-mode: " + unsupported.reason}
	}
	return rejected(id, err)
}

// storedChannelJSON is the vector's `channel`: the server's per-channel
// record.
type storedChannelJSON struct {
	ChannelID          string                         `json:"channelId"`
	AuthorizedSigner   string                         `json:"authorizedSigner"`
	EscrowedAmount     json.Number                    `json:"escrowedAmount"`
	AcceptedCumulative json.Number                    `json:"acceptedCumulative"`
	SpentAmount        json.Number                    `json:"spentAmount"`
	SettledOnChain     json.Number                    `json:"settledOnChain"`
	Status             string                         `json:"status"`
	OpenSlot           *json.Number                   `json:"openSlot"`
	Payer              string                         `json:"payer"`
	RentPayer          string                         `json:"rentPayer"`
	OpeningChallengeID string                         `json:"openingChallengeId"`
	Authentication     *intents.SessionAuthentication `json:"authentication"`
	VoucherSigner      intents.SessionVoucherSigner   `json:"voucherSigner"`
	IdleTimeoutSeconds *uint32                        `json:"idleTimeoutSeconds"`
	ClosureStartedAt   *uint64                        `json:"closureStartedAt"`
	HighestVoucher     *struct {
		Signature string `json:"signature"`
		Voucher   struct {
			ExpiresAt *int64 `json:"expiresAt"`
		} `json:"voucher"`
	} `json:"highestVoucher"`
	ProcessedUses []struct {
		ChallengeID      string       `json:"challengeId"`
		IdempotencyKey   string       `json:"idempotencyKey"`
		CumulativeAmount json.Number  `json:"cumulativeAmount"`
		VoucherSignature string       `json:"voucherSignature"`
		Amount           *json.Number `json:"amount"`
	} `json:"processedUses"`
}

func storedChannel(raw json.RawMessage) (server.ChannelState, error) {
	var in storedChannelJSON
	if err := json.Unmarshal(raw, &in); err != nil {
		return server.ChannelState{}, fmt.Errorf("invalid channel: %w", err)
	}
	numbers := map[string]*uint64{}
	state := server.ChannelState{
		ChannelID: in.ChannelID, AuthorizedSigner: in.AuthorizedSigner, Sealed: in.Status == "closed",
		Payer: in.Payer, RentPayer: in.RentPayer, OpeningChallengeID: in.OpeningChallengeID,
		Authentication: in.Authentication, VoucherSigner: in.VoucherSigner,
		IdleTimeoutSeconds: in.IdleTimeoutSeconds, CloseRequestedAt: in.ClosureStartedAt,
	}
	numbers["escrowedAmount"], numbers["acceptedCumulative"] = &state.Deposit, &state.Cumulative
	numbers["spentAmount"], numbers["settledOnChain"] = &state.SpentAmount, &state.SettledOnChain
	values := map[string]json.Number{
		"escrowedAmount": in.EscrowedAmount, "acceptedCumulative": in.AcceptedCumulative,
		"spentAmount": in.SpentAmount, "settledOnChain": in.SettledOnChain,
	}
	for name, value := range values {
		parsed, err := strconv.ParseUint(value.String(), 10, 64)
		if err != nil {
			return server.ChannelState{}, fmt.Errorf("invalid channel.%s: %w", name, err)
		}
		*numbers[name] = parsed
	}
	if openSlot, err := optionalU64(in.OpenSlot, "openSlot"); err != nil {
		return server.ChannelState{}, err
	} else if openSlot != nil {
		state.OpenSlot = *openSlot
	}
	if in.HighestVoucher != nil {
		signature := in.HighestVoucher.Signature
		expiresAt := int64(0)
		if in.HighestVoucher.Voucher.ExpiresAt != nil {
			expiresAt = *in.HighestVoucher.Voucher.ExpiresAt
		}
		state.HighestVoucherSignature, state.HighestVoucherExpiresAt = &signature, &expiresAt
	}
	for _, use := range in.ProcessedUses {
		cumulative, err := strconv.ParseUint(use.CumulativeAmount.String(), 10, 64)
		if err != nil {
			return server.ChannelState{}, fmt.Errorf("invalid processedUses cumulativeAmount: %w", err)
		}
		amount, err := optionalU64(use.Amount, "processedUses amount")
		if err != nil {
			return server.ChannelState{}, err
		}
		state.ProcessedUses = append(state.ProcessedUses, server.ProcessedUse{
			ChallengeID: use.ChallengeID, IdempotencyKey: use.IdempotencyKey, Cumulative: cumulative,
			VoucherSignature: use.VoucherSignature, Amount: amount,
		})
	}
	return state, nil
}

// sessionRejectPatterns map the SDK's session refusals onto the shared
// reject codes (mirrors `code_for` in the Rust runner); first match wins.
var sessionRejectPatterns = []struct {
	re   *regexp.Regexp
	code string
}{
	{regexp.MustCompile(`(?i)transaction version .*not accepted`), "unsupported-version"},
	{regexp.MustCompile(`(?i)used for a different request`), "invalid-challenge"},
	{regexp.MustCompile(`(?i)compute unit price .*(exceed|maximum)`), "compute-price-over-cap"},
	{regexp.MustCompile(`(?i)compute unit limit .*(exceed|maximum)`), "compute-limit-over-cap"},
	{regexp.MustCompile(`(?i)invalid payload|unknown field|missing field`), "invalid-payload"},
	{regexp.MustCompile(`(?i)client close requires a final voucher|client close must|operator close must|operator close requires`), "close-authorization"},
	{regexp.MustCompile(`(?i)authentication|only valid for (an )?operator-signed|only valid for a client-signed`), "authentication-invalid"},
	{regexp.MustCompile(`(?i)payer must differ from the sponsored fee payer`), "fee-payer-not-authority"},
	{regexp.MustCompile(`(?i)fee payer does not match|fee payer must be`), "fee-payer-mismatch"},
	{regexp.MustCompile(`(?i)does not match (the )?derived channel pda|action channelid .*does not match|close voucher channelid .*does not match|do not match the stored channel`), "channel-id-mismatch"},
	{regexp.MustCompile(`(?i)unexpected instruction|unsupported compute budget`), "unexpected-instruction"},
	{regexp.MustCompile(`(?i)below minimumdeposit|deposit must be greater than zero|additionalamount must be positive|does not match additionalamount|insufficient authorized voucher availability|charge amount must be positive`), "amount-mismatch"},
	{regexp.MustCompile(`(?i)open transaction|open instruction|payment-channel open|opensl|idletimeoutseconds|authorizedsigner|privileges`), "open-binding-mismatch"},
	{regexp.MustCompile(`(?i)signature verification failed|signer does not match|invalid voucher signature`), "voucher-signature"},
	{regexp.MustCompile(`(?i)must exceed watermark|already accepted`), "cumulative-amount-mismatch"},
	{regexp.MustCompile(`(?i)exceeds deposit|insufficient channel availability`), "cumulative-exceeds-deposit"},
	{regexp.MustCompile(`(?i)voucher has expired`), "voucher-expired"},
	{regexp.MustCompile(`(?i)settlement window`), "voucher-expires-before-settlement"},
	{regexp.MustCompile(`(?i)close is pending|close already requested`), "channel-closing"},
	{regexp.MustCompile(`(?i)already sealed|closed or close`), "close-state"},
	{regexp.MustCompile(`(?i)not found`), "channel-state"},
	{regexp.MustCompile(`(?i)address lookup tables|byte limit|session transaction|invalid|decode`), "invalid-payload"},
}

func sessionReject(id string, err error) RunnerResult {
	message := err.Error()
	result := RunnerResult{ID: id, Outcome: "reject", Error: message}
	for _, pattern := range sessionRejectPatterns {
		if pattern.re.MatchString(message) {
			result.RejectCode = pattern.code
			break
		}
	}
	return result
}

// SessionVoucherResult is the persisted voucher state of an accepted use.
type SessionVoucherResult struct {
	ChannelID        string `json:"channelId"`
	CumulativeAmount string `json:"cumulativeAmount"`
	SpentAmount      string `json:"spentAmount"`
	Signer           string `json:"signer"`
}
