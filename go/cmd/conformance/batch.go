package main

// x402-batch-settlement vectors. The testee passes each vector's input to
// the SDK unchanged, mirroring the Rust testee
// (rust/crates/kit/examples/vector_runner/batch.rs):
//
//   - canonical-bytes: the SDK's voucher layout, payer-proof message,
//     channel PDA, CloseAuthorization digest, receiver-binding memo and wire
//     types;
//   - verify-transaction: batchsettlement.Server configured from
//     batchServer, its store seeded with the record batchServerChannel
//     describes, runs VerifyAndReservePayment against input.rpcUrl;
//     batchCorrective runs the client's AdoptCorrectiveState;
//   - build-transaction: the SDK client (ResolveTerms on input.rpcUrl, then
//     BuildDeposit / VoucherPayload / BuildTopUp / BuildRefund, then
//     EncodePaymentHeader).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
	bs "github.com/solana-foundation/pay-kit/go/protocols/x402/batchsettlement"
)

const batchIntent = "x402-batch-settlement"

// batchRejectCodes maps the scheme's wire codes onto the shared vocabulary.
var batchRejectCodes = map[bs.Code]string{
	bs.CodePayloadType:                "payload-type",
	bs.CodePaymentFlow:                "payment-flow",
	bs.CodeTokenProgram:               "token-program",
	bs.CodeVoucherSignature:           "voucher-signature",
	bs.CodeChannelIDMismatch:          "channel-id-mismatch",
	bs.CodeFeePayerMismatch:           "fee-payer-mismatch",
	bs.CodeReceiverAuthorizerMismatch: "receiver-authorizer-mismatch",
	bs.CodeCloseAuthorization:         "close-authorization",
	bs.CodeCloseAmountUnsupported:     "close-amount-unsupported",
	bs.CodeCloseState:                 "close-state",
	bs.CodeWithdrawDelayMismatch:      "withdraw-delay-mismatch",
	bs.CodeWithdrawDelayOutOfRange:    "withdraw-delay-out-of-range",
	bs.CodeCumulativeAmountMismatch:   "cumulative-amount-mismatch",
	bs.CodeCumulativeExceedsDeposit:   "cumulative-exceeds-deposit",
	bs.CodeVoucherExpiry:              "voucher-expiry",
	bs.CodeSetupTransaction:           "setup-transaction",
	bs.CodeSettlementSimulation:       "settlement-simulation",
	bs.CodeChannelState:               "channel-state",
	bs.CodeRefundTransaction:          "refund-transaction",
	bs.CodeChannelClosing:             "channel-closing",
	bs.CodeReceiverBindingUnavailable: "receiver-binding-unavailable",
	bs.CodeX402Version:                "unsupported-version",
	bs.CodeUnsupportedTxVersion:       "unsupported-version",
	bs.CodePaymentRequirements:        "accepted-mismatch",
	bs.CodeDuplicateSettlement:        "duplicate-settlement",
}

// errUnsupportedBatch marks an input this runner cannot express.
var errUnsupportedBatch = errors.New("unsupported-mode")

func batchReject(id string, err error, code string) RunnerResult {
	return RunnerResult{ID: id, Outcome: "reject", Error: err.Error(), RejectCode: code}
}

func kitRejectCode(err error) string {
	if code, ok := bs.CodeOf(err); ok {
		return batchRejectCodes[code]
	}
	switch {
	case errors.Is(err, bs.ErrUnsupportedScheme):
		return "unsupported-scheme"
	case errors.Is(err, bs.ErrInvalidPayment):
		return "invalid-payload"
	}
	return ""
}

func clientRejectCode(err error) string {
	if code, ok := bs.CodeOf(err); ok {
		return batchRejectCodes[code]
	}
	return "invalid-challenge"
}

func runBatch(id, mode string, raw json.RawMessage) RunnerResult {
	var input map[string]json.RawMessage
	if err := json.Unmarshal(raw, &input); err != nil {
		return rejected(id, err)
	}
	var result RunnerResult
	var err error
	switch {
	case mode == "canonical-bytes":
		result, err = batchCanonical(id, input)
	case mode == "verify-transaction" && input["batchCorrective"] != nil:
		result, err = batchCorrective(id, input["batchCorrective"])
	case mode == "verify-transaction":
		result, err = batchServerVerify(id, input)
	case mode == "build-transaction":
		result, err = batchClientBuild(id, input)
	default:
		err = fmt.Errorf("%w: %s", errUnsupportedBatch, mode)
	}
	if errors.Is(err, errUnsupportedBatch) {
		return RunnerResult{ID: id, Outcome: "unsupported-mode", Error: err.Error()}
	}
	if err != nil {
		return rejected(id, err)
	}
	return result
}

func bytesOutcome(id string, raw []byte) RunnerResult {
	ints := make([]int, len(raw))
	for i, b := range raw {
		ints[i] = int(b)
	}
	return RunnerResult{ID: id, Outcome: "accept", ExactBytes: &ExactBytes{Bytes: ints, Base64URL: wire.Base64URLEncode(raw)}}
}

func invalidPayload(id string, err error) RunnerResult {
	return batchReject(id, err, "invalid-payload")
}

func batchCanonical(id string, input map[string]json.RawMessage) (RunnerResult, error) {
	switch {
	case input["batchVoucherMessage"] != nil:
		var v struct {
			ChannelID          string `json:"channelId"`
			MaxClaimableAmount string `json:"maxClaimableAmount"`
			ExpiresAt          int64  `json:"expiresAt"`
		}
		if err := json.Unmarshal(input["batchVoucherMessage"], &v); err != nil {
			return invalidPayload(id, err), nil
		}
		raw, err := bs.Voucher{ChannelID: v.ChannelID, MaxClaimableAmount: v.MaxClaimableAmount, ExpiresAt: v.ExpiresAt}.MessageBytes()
		if err != nil {
			return invalidPayload(id, err), nil
		}
		return bytesOutcome(id, raw), nil
	case input["batchAuthorizationMessage"] != nil:
		return batchAuthorizationMessage(id, input["batchAuthorizationMessage"]), nil
	case input["batchCloseAuthorizationDigest"] != nil:
		return batchCloseDigest(id, input["batchCloseAuthorizationDigest"]), nil
	case input["batchReceiverBindingMemo"] != nil:
		var v struct {
			ReceiverAuthorizer string `json:"receiverAuthorizer"`
		}
		if err := json.Unmarshal(input["batchReceiverBindingMemo"], &v); err != nil {
			return invalidPayload(id, err), nil
		}
		key, err := bs.ParsePubkey(v.ReceiverAuthorizer)
		if err != nil {
			return invalidPayload(id, err), nil
		}
		return bytesOutcome(id, []byte(bs.ReceiverBindingMemo(key))), nil
	case input["batchChannelId"] != nil:
		return batchChannelID(id, input["batchChannelId"]), nil
	case input["batchWire"] != nil:
		return batchWire(id, input["batchWire"])
	}
	return RunnerResult{}, fmt.Errorf("%w: no batch-settlement canonical-bytes key in input", errUnsupportedBatch)
}

func batchAuthorizationMessage(id string, raw json.RawMessage) RunnerResult {
	var v struct {
		ChannelID, Payer, Operator, RequestID, AuthorizedAmount string
		ExpiresAt                                               int64
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return invalidPayload(id, err)
	}
	message := bs.AuthorizationMessage{RequestID: v.RequestID, ExpiresAt: v.ExpiresAt}
	for _, key := range []struct {
		value string
		out   *solana.PublicKey
	}{{v.ChannelID, &message.ChannelID}, {v.Payer, &message.Payer}, {v.Operator, &message.Operator}} {
		parsed, err := bs.ParsePubkey(key.value)
		if err != nil {
			return invalidPayload(id, err)
		}
		*key.out = parsed
	}
	amount, err := bs.ParseAmount(v.AuthorizedAmount, "authorizedAmount")
	if err != nil {
		return invalidPayload(id, err)
	}
	message.AuthorizedAmount = amount
	bytes, err := message.Bytes()
	if err != nil {
		return invalidPayload(id, err)
	}
	return bytesOutcome(id, bytes)
}

func batchCloseDigest(id string, raw json.RawMessage) RunnerResult {
	var v struct {
		Network, ProgramID, FeePayer, ChannelID, MaxClaimableAmount string
		VoucherExpiresAt, ValidBefore                               int64
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return invalidPayload(id, err)
	}
	scope := bs.CloseAuthorizationScope{Network: v.Network, VoucherExpiresAt: v.VoucherExpiresAt}
	for _, key := range []struct {
		value string
		out   *solana.PublicKey
	}{{v.ProgramID, &scope.ProgramID}, {v.FeePayer, &scope.FeePayer}, {v.ChannelID, &scope.ChannelID}} {
		parsed, err := bs.ParsePubkey(key.value)
		if err != nil {
			return invalidPayload(id, err)
		}
		*key.out = parsed
	}
	amount, err := bs.ParseAmount(v.MaxClaimableAmount, "maxClaimableAmount")
	if err != nil {
		return invalidPayload(id, err)
	}
	scope.MaxClaimableAmount = amount
	digest, err := bs.CloseAuthorizationDigest(scope, v.ValidBefore)
	if err != nil {
		return invalidPayload(id, err)
	}
	return bytesOutcome(id, digest)
}

func batchChannelID(id string, raw json.RawMessage) RunnerResult {
	var v struct {
		ChannelConfig bs.ChannelConfig `json:"channelConfig"`
		FeePayer      string           `json:"feePayer"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return invalidPayload(id, fmt.Errorf("invalid channelConfig: %w", err))
	}
	channel, err := bs.DeriveChannelID(v.ChannelConfig, v.FeePayer, paymentchannels.ProgramPubkey())
	if err != nil {
		return invalidPayload(id, fmt.Errorf("invalid channelConfig: %w", err))
	}
	return bytesOutcome(id, channel[:])
}

func batchWire(id string, raw json.RawMessage) (RunnerResult, error) {
	var v struct {
		Shape string          `json:"shape"`
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return invalidPayload(id, err), nil
	}
	shape, err := bs.ParseWireShape(v.Shape)
	if err != nil {
		return RunnerResult{}, fmt.Errorf("%w: %w", errUnsupportedBatch, err)
	}
	if len(v.Value) == 0 {
		v.Value = json.RawMessage("null")
	}
	canonical, err := bs.WireRoundTrip(shape, v.Value)
	if err != nil {
		return invalidPayload(id, fmt.Errorf("invalid batch-settlement wire object: %w", err)), nil
	}
	return RunnerResult{ID: id, Outcome: "accept", ExactBytes: &ExactBytes{
		CanonicalJSON: string(canonical), Base64URL: wire.Base64URLEncode(canonical),
	}}, nil
}

// batchServerInput is input.batchServer.
type batchServerInput struct {
	PayTo               string  `json:"payTo"`
	Cluster             string  `json:"cluster"`
	FeePayerSecretKey   []byte  `json:"feePayerSecretKey"`
	Currency            string  `json:"currency"`
	Decimals            uint8   `json:"decimals"`
	MaxTimeoutSeconds   uint64  `json:"maxTimeoutSeconds"`
	WithdrawDelay       uint32  `json:"withdrawDelay"`
	Memo                *string `json:"memo"`
	ReceiverAuthorizer  *string `json:"receiverAuthorizer"`
	TransactionVersions []int64 `json:"transactionVersions"`
	Price               string  `json:"price"`
}

func batchServer(raw json.RawMessage, rpcURL string, store bs.Store) (*bs.Server, string, error) {
	var in batchServerInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, "", fmt.Errorf("batchServer: %w", err)
	}
	signer, err := newLocalSigner(in.FeePayerSecretKey)
	if err != nil {
		return nil, "", err
	}
	var versions []txv1.Version
	for _, entry := range in.TransactionVersions {
		version, err := txv1.ParseVersion(entry)
		if err != nil {
			return nil, "", err
		}
		versions = append(versions, version)
	}
	server, err := bs.NewServer(bs.Config{
		PayTo: in.PayTo, Cluster: in.Cluster, FeePayerSigner: signer, Currency: in.Currency, Decimals: in.Decimals,
		RPCURL: rpcURL, MaxTimeoutSeconds: in.MaxTimeoutSeconds, WithdrawDelay: in.WithdrawDelay, Memo: in.Memo,
		ReceiverAuthorizer: in.ReceiverAuthorizer, TransactionVersions: versions,
	}, store)
	return server, in.Price, err
}

// batchServerChannelInput is input.batchServerChannel.
type batchServerChannelInput struct {
	ChannelID        string  `json:"channelId"`
	PayerAuthorizer  string  `json:"payerAuthorizer"`
	Payer            string  `json:"payer"`
	Deposit          string  `json:"deposit"`
	Charged          string  `json:"chargedCumulativeAmount"`
	OpenSlot         uint64  `json:"openSlot"`
	Settled          *string `json:"settled"`
	CloseRequestedAt *int64  `json:"closeRequestedAt"`
	Sealed           bool    `json:"sealed"`
}

func seedBatchChannel(server *bs.Server, store *bs.MemoryStore, raw json.RawMessage) error {
	var in batchServerChannelInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return fmt.Errorf("batchServerChannel: %w", err)
	}
	deposit, err := strconv.ParseUint(in.Deposit, 10, 64)
	if err != nil {
		return fmt.Errorf("batchServerChannel.deposit: %w", err)
	}
	charged, err := strconv.ParseUint(in.Charged, 10, 64)
	if err != nil {
		return fmt.Errorf("batchServerChannel.chargedCumulativeAmount: %w", err)
	}
	var settled uint64
	if in.Settled != nil {
		if settled, err = strconv.ParseUint(*in.Settled, 10, 64); err != nil {
			return fmt.Errorf("batchServerChannel.settled: %w", err)
		}
	}
	binding := server.Binding()
	openSlot := in.OpenSlot
	return store.Put(context.Background(), &bs.ChannelRecord{
		ChannelID: in.ChannelID, PayerAuthorizer: in.PayerAuthorizer, Payer: in.Payer,
		RentPayer: server.FeePayer().String(), Deposit: deposit, Cumulative: charged, OpenSlot: &openSlot,
		SettledOnChain: settled, CloseRequestedAtSeconds: in.CloseRequestedAt, Sealed: in.Sealed, Binding: &binding,
	})
}

func batchServerVerify(id string, input map[string]json.RawMessage) (RunnerResult, error) {
	var rpcURL, header string
	if err := json.Unmarshal(input["rpcUrl"], &rpcURL); err != nil {
		return RunnerResult{}, fmt.Errorf("driver did not inject input.rpcUrl: %w", err)
	}
	if raw := input["x402PaymentHeader"]; raw != nil {
		if err := json.Unmarshal(raw, &header); err != nil {
			return RunnerResult{}, err
		}
	}
	store := bs.NewMemoryStore()
	server, price, err := batchServer(input["batchServer"], rpcURL, store)
	if err != nil {
		return RunnerResult{}, err
	}
	if raw := input["batchServerChannel"]; raw != nil {
		if err := seedBatchChannel(server, store, raw); err != nil {
			return RunnerResult{}, err
		}
	}
	access, err := server.VerifyAndReservePayment(context.Background(), header, price)
	if err != nil {
		return batchReject(id, err, kitRejectCode(err)), nil
	}
	if access.Outcome != nil {
		access.Outcome.Release()
	}
	if access.Kind == bs.AccessServe || access.Kind == bs.AccessControl {
		return RunnerResult{ID: id, Outcome: "accept"}, nil
	}
	return batchReject(id, errors.New("verify did not serve the request (replay or in progress)"), ""), nil
}

// batchChannelInput is a client-side channel (batchClient.channel / batchCorrective.channel).
type batchChannelInput struct {
	ChannelConfig bs.ChannelConfig `json:"channelConfig"`
	Charged       string           `json:"chargedCumulativeAmount"`
	Deposit       string           `json:"deposit"`
}

func batchTracker(raw json.RawMessage, requirements bs.Requirements) (*bs.Channel, error) {
	var in batchChannelInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("channel: %w", err)
	}
	charged, err := strconv.ParseUint(in.Charged, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("channel.chargedCumulativeAmount: %w", err)
	}
	deposit, err := strconv.ParseUint(in.Deposit, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("channel.deposit: %w", err)
	}
	return bs.ChannelFor(in.ChannelConfig, requirements, charged, deposit)
}

func batchCorrective(id string, raw json.RawMessage) (RunnerResult, error) {
	var in struct {
		Requirements bs.Requirements `json:"requirements"`
		Channel      json.RawMessage `json:"channel"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return RunnerResult{}, err
	}
	channel, err := batchTracker(in.Channel, in.Requirements)
	if err != nil {
		return RunnerResult{}, err
	}
	if _, err := channel.AdoptCorrectiveState(in.Requirements); err != nil {
		return batchReject(id, err, kitRejectCode(err)), nil
	}
	return RunnerResult{ID: id, Outcome: "accept"}, nil
}

// batchClientInput is input.batchClient.
type batchClientInput struct {
	Requirements          json.RawMessage `json:"requirements"`
	SecretKey             []byte          `json:"secretKey"`
	MaxTransactionVersion *int64          `json:"maxTransactionVersion"`
	Operation             string          `json:"operation"`
	DepositAmount         string          `json:"depositAmount"`
	Blockhash             string          `json:"blockhash"`
	OpenSlot              uint64          `json:"openSlot"`
	Channel               json.RawMessage `json:"channel"`
}

func batchClientBuild(id string, input map[string]json.RawMessage) (RunnerResult, error) {
	var in batchClientInput
	if err := json.Unmarshal(input["batchClient"], &in); err != nil {
		return RunnerResult{}, fmt.Errorf("batchClient: %w", err)
	}
	var requirements bs.Requirements
	if err := json.Unmarshal(in.Requirements, &requirements); err != nil {
		return batchReject(id, err, clientRejectCode(err)), nil
	}
	signer, err := newLocalSigner(in.SecretKey)
	if err != nil {
		return RunnerResult{}, err
	}
	var rpcURL string
	if err := json.Unmarshal(input["rpcUrl"], &rpcURL); err != nil {
		return RunnerResult{}, fmt.Errorf("driver did not inject input.rpcUrl: %w", err)
	}
	var maxVersion *txv1.Version
	if in.MaxTransactionVersion != nil {
		version := txv1.V1
		if *in.MaxTransactionVersion == 0 {
			version = txv1.V0
		}
		maxVersion = &version
	}
	terms, err := bs.ResolveTerms(context.Background(), rpc.New(rpcURL), requirements, maxVersion)
	if err != nil {
		return batchReject(id, err, clientRejectCode(err)), nil
	}
	payload, err := batchClientPayload(signer, in, requirements, terms)
	if errors.Is(err, errUnsupportedBatch) {
		return RunnerResult{}, err
	}
	if err == nil {
		var header string
		if header, err = bs.EncodePaymentHeader(requirements, payload); err == nil {
			return RunnerResult{ID: id, Outcome: "accept", X402PaymentHeader: header}, nil
		}
	}
	return batchReject(id, err, clientRejectCode(err)), nil
}

func batchClientPayload(signer *localSigner, in batchClientInput, requirements bs.Requirements, terms bs.Terms) (bs.Payload, error) {
	amount := func() (uint64, error) { return strconv.ParseUint(in.DepositAmount, 10, 64) }
	switch in.Operation {
	case "deposit":
		deposit, err := amount()
		if err != nil {
			return bs.Payload{}, err
		}
		blockhash, err := solana.HashFromBase58(in.Blockhash)
		if err != nil {
			return bs.Payload{}, err
		}
		_, payload, err := bs.BuildDeposit(signer, requirements, terms, deposit, blockhash, in.OpenSlot)
		return payload, err
	case "voucher", "topUp", "refund":
	default:
		return bs.Payload{}, fmt.Errorf("%w: batchClient.operation %q", errUnsupportedBatch, in.Operation)
	}
	channel, err := batchTracker(in.Channel, requirements)
	if err != nil {
		return bs.Payload{}, err
	}
	switch in.Operation {
	case "voucher":
		return channel.VoucherPayload(signer, terms.Amount)
	case "topUp":
		deposit, err := amount()
		if err != nil {
			return bs.Payload{}, err
		}
		blockhash, err := solana.HashFromBase58(in.Blockhash)
		if err != nil {
			return bs.Payload{}, err
		}
		return bs.BuildTopUp(signer, channel, terms, deposit, blockhash)
	default:
		return bs.BuildRefund(signer, channel)
	}
}
