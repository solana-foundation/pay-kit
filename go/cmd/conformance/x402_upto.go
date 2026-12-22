package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	x402 "github.com/solana-foundation/pay-kit/go/protocols/x402"
	x402client "github.com/solana-foundation/pay-kit/go/protocols/x402/client"
)

// x402-upto vectors. The vector input goes to the SDK unchanged
// (harness/AGENTS.md):
//
//   - build  -> x402client.BuildUptoHeader on input.x402Offer (parsed by
//     x402.ParseUptoRequirements), with the caller parameters its API takes
//     (x402UptoExpiresAt, x402UptoRequestNonce,
//     x402ClientMaxTransactionVersion) and the fixture RPC.
//   - verify -> x402.VerifyUptoOpenPreflight, every check the server makes
//     before it broadcasts the open (co-signature included), against the
//     requirement the x402Server* route offers, at nowSeconds.
//   - canonical bytes -> the voucher message, the distribution hash and the
//     channel PDA the SDK binds a channel to.
//
// Reject codes are the SDK's typed x402.UptoRejectReason, named in the
// shared vocabulary.

// uptoInput is the x402-upto slice of a vector input.
type uptoInput struct {
	RPCURL          string          `json:"rpcUrl"`
	NowSeconds      *int64          `json:"nowSeconds"`
	SignerSecretKey []byte          `json:"signerSecretKey"`
	Offer           json.RawMessage `json:"x402Offer"`
	ExpiresAt       *int64          `json:"x402UptoExpiresAt"`
	RequestNonce    string          `json:"x402UptoRequestNonce"`
	MaxTxVersion    *uint8          `json:"x402ClientMaxTransactionVersion"`

	PaymentHeader           string          `json:"x402PaymentHeader"`
	ServerNetwork           string          `json:"x402ServerNetwork"`
	ServerAmount            string          `json:"x402ServerAmount"`
	ServerCurrency          string          `json:"x402ServerCurrency"`
	ServerTokenProgram      string          `json:"x402ServerTokenProgram"`
	ServerRecipient         string          `json:"x402ServerRecipient"`
	ServerFeePayer          string          `json:"x402ServerFeePayer"`
	ServerFeePayerSecret    []byte          `json:"x402ServerFeePayerSecretKey"`
	ServerReceiverAuth      string          `json:"x402ServerReceiverAuthorizer"`
	ServerReceiverSecret    []byte          `json:"x402ServerReceiverAuthorizerSecretKey"`
	ServerWithdrawDelay     *uint32         `json:"x402ServerWithdrawDelay"`
	ServerMaxTimeout        *uint64         `json:"x402ServerMaxTimeoutSeconds"`
	ServerMaxLifetime       *uint64         `json:"x402ServerMaxChannelLifetimeSeconds"`
	ServerMemo              string          `json:"x402ServerMemo"`
	ServerRoute             string          `json:"x402ServerRoute"`
	ServerTransactionVersns json.RawMessage `json:"x402ServerTransactionVersions"`

	Voucher *struct {
		ChannelID        string          `json:"channelId"`
		CumulativeAmount json.RawMessage `json:"cumulativeAmount"`
		ExpiresAt        int64           `json:"expiresAt"`
	} `json:"x402UptoVoucher"`
	Distribution *struct {
		Recipients []struct {
			Recipient string `json:"recipient"`
			Bps       uint16 `json:"bps"`
		} `json:"recipients"`
	} `json:"x402UptoDistribution"`
	ChannelPDA *struct {
		Payer            string `json:"payer"`
		Payee            string `json:"payee"`
		Mint             string `json:"mint"`
		AuthorizedSigner string `json:"authorizedSigner"`
		Salt             string `json:"salt"`
		OpenSlot         string `json:"openSlot"`
	} `json:"x402UptoChannelPda"`
}

// uptoRejectCodes names each SDK reject reason in the shared vocabulary.
var uptoRejectCodes = map[x402.UptoRejectReason]string{
	x402.UptoRejectInvalidPayload:             "invalid-payload",
	x402.UptoRejectInvalidChallenge:           "invalid-challenge",
	x402.UptoRejectUnsupportedVersion:         "unsupported-version",
	x402.UptoRejectUnexpectedInstruction:      "unexpected-instruction",
	x402.UptoRejectComputeLimitOverCap:        "compute-limit-over-cap",
	x402.UptoRejectComputePriceOverCap:        "compute-price-over-cap",
	x402.UptoRejectFeePayerNotAuthority:       "fee-payer-not-authority",
	x402.UptoRejectOpenBindingMismatch:        "open-binding-mismatch",
	x402.UptoRejectChannelIDMismatch:          "channel-id-mismatch",
	x402.UptoRejectAcceptedMismatch:           "accepted-mismatch",
	x402.UptoRejectAmountMismatch:             "amount-mismatch",
	x402.UptoRejectDepositNotCeiling:          "deposit-not-ceiling",
	x402.UptoRejectNotYetActive:               "not-yet-active",
	x402.UptoRejectVoucherExpired:             "voucher-expired",
	x402.UptoRejectReceiverAuthorizerMismatch: "receiver-authorizer-mismatch",
	x402.UptoRejectChannelLifetimeExceeded:    "channel-lifetime-exceeded",
	x402.UptoRejectExpiresAtMismatch:          "expires-at-mismatch",
	x402.UptoRejectUnexpectedVoucher:          "unexpected-voucher",
	x402.UptoRejectUnexpectedType:             "unexpected-type",
	x402.UptoRejectChannelAlreadyOpen:         "channel-already-open",
}

func uptoRejected(id string, err error) RunnerResult {
	return RunnerResult{ID: id, Outcome: "reject", Error: err.Error(), RejectCode: uptoRejectCodes[x402.UptoReasonOf(err)]}
}

// runX402Upto dispatches one x402-upto vector by mode.
func runX402Upto(vector Vector) RunnerResult {
	var in uptoInput
	if err := json.Unmarshal(vector.RawInput, &in); err != nil {
		return rejected(vector.ID, fmt.Errorf("decode x402-upto input: %w", err))
	}
	switch vector.Mode {
	case "build-transaction":
		header, err := buildUpto(in)
		if err != nil {
			return uptoRejected(vector.ID, err)
		}
		return RunnerResult{ID: vector.ID, Outcome: "accept", X402PaymentHeader: header}
	case "verify-transaction":
		if err := verifyUpto(in); err != nil {
			return uptoRejected(vector.ID, err)
		}
		return RunnerResult{ID: vector.ID, Outcome: "accept", X402PaymentHeader: in.PaymentHeader}
	case "canonical-bytes":
		exact, err := uptoCanonicalBytes(in)
		if err != nil {
			return uptoRejected(vector.ID, err)
		}
		return RunnerResult{ID: vector.ID, Outcome: "accept", ExactBytes: exact}
	default:
		return RunnerResult{ID: vector.ID, Outcome: "unsupported-mode", Error: "unsupported-mode: " + vector.Mode}
	}
}

func buildUpto(in uptoInput) (string, error) {
	if in.ExpiresAt == nil {
		return "", fmt.Errorf("upto build vector is missing input.x402UptoExpiresAt")
	}
	signer, err := newLocalSigner(in.SignerSecretKey)
	if err != nil {
		return "", err
	}
	if in.RPCURL == "" {
		return "", fmt.Errorf("driver did not inject input.rpcUrl")
	}
	requirements, err := x402.ParseUptoRequirements(in.Offer)
	if err != nil {
		return "", err
	}
	options := x402client.UptoBuildOptions{RPC: rpc.New(in.RPCURL)}
	if in.MaxTxVersion != nil {
		version := txv1.Version(*in.MaxTxVersion)
		options.MaxTransactionVersion = &version
	}
	return x402client.BuildUptoHeader(context.Background(), signer, &requirements, *in.ExpiresAt, in.RequestNonce, options)
}

// uptoSigner adapts a 64-byte secret key to the server's signer surface.
type uptoSigner struct{ key solana.PrivateKey }

func newUptoSigner(secret []byte, field string) (uptoSigner, error) {
	if len(secret) != 64 {
		return uptoSigner{}, fmt.Errorf("input.%s must be a 64-byte secret key", field)
	}
	return uptoSigner{key: solana.PrivateKey(secret)}, nil
}

func (s uptoSigner) Pubkey() string { return s.key.PublicKey().String() }

func (s uptoSigner) Sign(_ context.Context, message []byte) ([]byte, error) {
	signature, err := s.key.Sign(message)
	return signature[:], err
}

func verifyUpto(in uptoInput) error {
	if in.PaymentHeader == "" || in.NowSeconds == nil || in.ServerWithdrawDelay == nil ||
		in.ServerMaxTimeout == nil || in.ServerMaxLifetime == nil || in.RPCURL == "" {
		return fmt.Errorf("upto verify vector is missing a required x402Server* input, nowSeconds or rpcUrl")
	}
	feePayer, err := newUptoSigner(in.ServerFeePayerSecret, "x402ServerFeePayerSecretKey")
	if err != nil {
		return err
	}
	receiver, err := newUptoSigner(in.ServerReceiverSecret, "x402ServerReceiverAuthorizerSecretKey")
	if err != nil {
		return err
	}
	if feePayer.Pubkey() != in.ServerFeePayer || receiver.Pubkey() != in.ServerReceiverAuth {
		return fmt.Errorf("x402Server* keys do not match their secret keys")
	}
	amount, err := strconv.ParseUint(in.ServerAmount, 10, 64)
	if err != nil {
		return fmt.Errorf("input.x402ServerAmount: %w", err)
	}
	versions, present, err := txv1.ParseVersions(in.ServerTransactionVersns, "x402ServerTransactionVersions")
	if err != nil {
		return err
	}
	memo := in.ServerMemo
	if in.ServerRoute != "" {
		memo = x402.UptoRouteMemo(in.ServerRoute)
	}
	route := x402.UptoRoute{
		Network: in.ServerNetwork, AmountBaseUnits: amount, Asset: in.ServerCurrency, TokenProgram: in.ServerTokenProgram,
		PayTo: in.ServerRecipient, FeePayer: in.ServerFeePayer, ReceiverAuthorizer: in.ServerReceiverAuth,
		WithdrawDelaySeconds: *in.ServerWithdrawDelay, MaxTimeoutSeconds: *in.ServerMaxTimeout, Memo: memo,
	}
	if present {
		route.TransactionVersions = versions
	}
	requirements, err := route.Requirements()
	if err != nil {
		return err
	}
	_, err = x402.VerifyUptoOpenPreflight(context.Background(), rpc.New(in.RPCURL), in.PaymentHeader,
		[]x402.UptoRequirements{requirements}, feePayer, x402.UptoOpenPolicy{
			ReceiverAuthorizer:        receiver.key.PublicKey(),
			AcceptedVersions:          route.AcceptedVersions(),
			MaxChannelLifetimeSeconds: *in.ServerMaxLifetime,
			NowSeconds:                *in.NowSeconds,
		})
	return err
}

func uptoExactBytes(raw []byte) *ExactBytes {
	ints := make([]int, len(raw))
	for i, b := range raw {
		ints[i] = int(b)
	}
	return &ExactBytes{Bytes: ints, Base64URL: base64.RawURLEncoding.EncodeToString(raw)}
}

func uptoKey(value, label string) (solana.PublicKey, error) {
	key, err := solana.PublicKeyFromBase58(value)
	if err != nil {
		return solana.PublicKey{}, &x402.UptoError{Reason: x402.UptoRejectInvalidPayload, Message: fmt.Sprintf("invalid payload: %s: %v", label, err)}
	}
	return key, nil
}

func uptoCanonicalBytes(in uptoInput) (*ExactBytes, error) {
	switch {
	case in.Voucher != nil:
		channel, err := uptoKey(in.Voucher.ChannelID, "channelId")
		if err != nil {
			return nil, err
		}
		var cumulative x402.Slot // a u64 as a decimal string or a JSON integer
		if err := json.Unmarshal(in.Voucher.CumulativeAmount, &cumulative); err != nil {
			return nil, fmt.Errorf("invalid cumulativeAmount %s", in.Voucher.CumulativeAmount)
		}
		message, err := paymentchannels.VoucherMessageBytes(channel, uint64(cumulative), in.Voucher.ExpiresAt)
		if err != nil {
			return nil, err
		}
		return uptoExactBytes(message), nil
	case in.Distribution != nil:
		recipients := make([]paymentchannels.Distribution, 0, len(in.Distribution.Recipients))
		for _, entry := range in.Distribution.Recipients {
			key, err := uptoKey(entry.Recipient, "recipient")
			if err != nil {
				return nil, err
			}
			recipients = append(recipients, paymentchannels.Distribution{Recipient: key, Bps: entry.Bps})
		}
		hash := x402.DistributionHash(recipients)
		return uptoExactBytes(hash[:]), nil
	case in.ChannelPDA != nil:
		return uptoChannelPDA(in)
	default:
		return nil, fmt.Errorf("upto canonical-bytes vector carries no known input")
	}
}

func uptoChannelPDA(in uptoInput) (*ExactBytes, error) {
	p := in.ChannelPDA
	keys := make([]solana.PublicKey, 4)
	for i, field := range []struct{ value, label string }{
		{p.Payer, "payer"}, {p.Payee, "payee"}, {p.Mint, "mint"}, {p.AuthorizedSigner, "authorizedSigner"},
	} {
		key, err := uptoKey(field.value, field.label)
		if err != nil {
			return nil, err
		}
		keys[i] = key
	}
	salt, err := strconv.ParseUint(p.Salt, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid payload: salt must be a decimal u64")
	}
	openSlot, err := strconv.ParseUint(p.OpenSlot, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid payload: openSlot must be a decimal u64")
	}
	pda, _, err := paymentchannels.FindChannelPDAForProgram(keys[0], keys[1], keys[2], keys[3], salt, openSlot, paymentchannels.ProgramPubkey())
	if err != nil {
		return nil, err
	}
	return uptoExactBytes(pda[:]), nil
}
