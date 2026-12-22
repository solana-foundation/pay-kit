package batchsettlement

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
)

// Domain separators and memo prefix (spec §3, §4.2).
const (
	// ReceiverBindingMemoPrefix leads the receiver-binding Memo every open carries.
	ReceiverBindingMemoPrefix = "x402:batch-settlement:svm:rcvauth:v1:"
	// CloseAuthorizationDomain separates the CloseAuthorization digest.
	CloseAuthorizationDomain = "x402:batch-settlement:svm:close:v1"
	// AuthorizationDomain separates the server-mode payer proof.
	AuthorizationDomain = "x402-batch-authorization-v2"
	// VoucherSignerClient is the client-signed voucher mode, the default.
	VoucherSignerClient = "client"
	// VoucherSignerServer is the server-signed voucher mode.
	VoucherSignerServer = "server"

	maxAuthorizationRequestIDBytes = 256
)

// ParsePubkey parses a base58 address.
func ParsePubkey(value string) (solana.PublicKey, error) {
	key, err := solana.PublicKeyFromBase58(value)
	if err != nil {
		return solana.PublicKey{}, fmt.Errorf("invalid pubkey %s: %w", value, err)
	}
	return key, nil
}

// codedKey parses a configuration address, failing with code.
func codedKey(value, field string, code Code) (solana.PublicKey, error) {
	key, err := ParsePubkey(value)
	if err != nil {
		return key, fail(code, fmt.Sprintf("%s: %v", field, err))
	}
	return key, nil
}

// ReceiverBindingMemo is x402:batch-settlement:svm:rcvauth:v1:<base58 key>.
func ReceiverBindingMemo(receiverAuthorizer solana.PublicKey) string {
	return ReceiverBindingMemoPrefix + receiverAuthorizer.String()
}

// parseReceiverBindingMemo returns the key a receiver-binding Memo binds and
// false when data is not one. A memo with the binding prefix but no
// canonical base58 key binds nothing and is refused.
func parseReceiverBindingMemo(data []byte) (solana.PublicKey, bool, error) {
	prefix := []byte(ReceiverBindingMemoPrefix)
	if len(data) < len(prefix) || string(data[:len(prefix)]) != ReceiverBindingMemoPrefix {
		return solana.PublicKey{}, false, nil
	}
	key, err := solana.PublicKeyFromBase58(string(data[len(prefix):]))
	if err != nil || ReceiverBindingMemo(key) != string(data) {
		return solana.PublicKey{}, true, fail(CodeReceiverAuthorizerMismatch,
			"receiver-binding memo does not name a base58 Solana address")
	}
	return key, true, nil
}

// CheckPaymentFlow requires extra.paymentFlow, when present, to be "authorization".
func CheckPaymentFlow(paymentFlow *string) error {
	if paymentFlow != nil && *paymentFlow != PaymentFlowAuthorization {
		return fail(CodePaymentFlow, fmt.Sprintf("extra.paymentFlow must be %q, got %q", PaymentFlowAuthorization, *paymentFlow))
	}
	return nil
}

// CheckWithdrawDelay is the x402 bound on the forced-close grace period,
// which must also outlast the HTTP completion window.
func CheckWithdrawDelay(withdrawDelay uint32, maxTimeoutSeconds uint64) error {
	if withdrawDelay < MinWithdrawDelaySeconds || withdrawDelay > MaxWithdrawDelaySeconds {
		return fail(CodeWithdrawDelayOutOfRange, fmt.Sprintf("withdrawDelay %d is outside %d..=%d seconds",
			withdrawDelay, MinWithdrawDelaySeconds, MaxWithdrawDelaySeconds))
	}
	if uint64(withdrawDelay) < maxTimeoutSeconds {
		return fail(CodeWithdrawDelayOutOfRange, fmt.Sprintf("withdrawDelay %d is shorter than maxTimeoutSeconds %d",
			withdrawDelay, maxTimeoutSeconds))
	}
	return nil
}

// CheckTokenProgram requires extra.tokenProgram to name SPL Token or
// Token-2022 (shape only: callers also confirm it owns the mint onchain).
func CheckTokenProgram(tokenProgram string) (solana.PublicKey, error) {
	if tokenProgram != paycore.TokenProgram && tokenProgram != paycore.Token2022Program {
		return solana.PublicKey{}, fail(CodeTokenProgram, "unsupported tokenProgram "+tokenProgram)
	}
	return codedKey(tokenProgram, "extra.tokenProgram", CodeTokenProgram)
}

// DeriveChannelID is the canonical channel PDA: ["channel", payer, feePayer,
// token, payerAuthorizer, u64(salt).le, u64(openSlot).le].
func DeriveChannelID(config ChannelConfig, feePayer string, programID solana.PublicKey) (solana.PublicKey, error) {
	payer, err := codedKey(config.Payer, "channelConfig.payer", CodeChannelState)
	if err != nil {
		return payer, err
	}
	payee, err := codedKey(feePayer, "extra.feePayer", CodeChannelState)
	if err != nil {
		return payee, err
	}
	token, err := codedKey(config.Token, "channelConfig.token", CodeChannelState)
	if err != nil {
		return token, err
	}
	authorizedSigner, err := codedKey(config.PayerAuthorizer, "channelConfig.payerAuthorizer", CodeChannelState)
	if err != nil {
		return authorizedSigner, err
	}
	salt, err := config.SaltValue()
	if err != nil {
		return solana.PublicKey{}, fail(CodeChannelState, err.Error())
	}
	channel, _, err := paymentchannels.FindChannelPDAForProgram(payer, payee, token, authorizedSigner, salt, config.OpenSlot, programID)
	if err != nil {
		return channel, fail(CodeChannelState, err.Error())
	}
	return channel, nil
}

// CheckChannelConfig binds a client's channel configuration to the
// requirements it answers.
func CheckChannelConfig(config ChannelConfig, requirements Requirements) error {
	extra := requirements.Extra
	if err := CheckPaymentFlow(extra.PaymentFlow); err != nil {
		return err
	}
	if err := CheckWithdrawDelay(extra.WithdrawDelay, requirements.MaxTimeoutSeconds); err != nil {
		return err
	}
	if _, err := CheckTokenProgram(extra.TokenProgram); err != nil {
		return err
	}
	if extra.FeePayer == config.Payer || extra.FeePayer == config.PayerAuthorizer {
		return fail(CodeFeePayerMismatch, "channelConfig.payer and payerAuthorizer must not equal extra.feePayer")
	}
	if config.Receiver != requirements.PayTo {
		return fail(CodeChannelState, fmt.Sprintf("channelConfig.receiver %s does not match payTo %s", config.Receiver, requirements.PayTo))
	}
	if config.Token != requirements.Asset {
		return fail(CodeChannelState, fmt.Sprintf("channelConfig.token %s does not match asset %s", config.Token, requirements.Asset))
	}
	if config.WithdrawDelay != extra.WithdrawDelay {
		return fail(CodeWithdrawDelayMismatch, fmt.Sprintf("channelConfig.withdrawDelay %d does not match extra.withdrawDelay %d",
			config.WithdrawDelay, extra.WithdrawDelay))
	}
	if config.ReceiverAuthorizer == nil || extra.ReceiverAuthorizer == nil || *config.ReceiverAuthorizer != *extra.ReceiverAuthorizer {
		return fail(CodeReceiverAuthorizerMismatch, "channelConfig.receiverAuthorizer and extra.receiverAuthorizer must both be present and equal")
	}
	return checkClientSignedMode(config, extra)
}

func voucherMode(signer *string) string {
	if signer == nil {
		return VoucherSignerClient
	}
	return *signer
}

// checkClientSignedMode refuses server-signed channels, which this
// implementation does not offer.
func checkClientSignedMode(config ChannelConfig, extra Extra) error {
	configMode, extraMode := voucherMode(config.VoucherSigner), voucherMode(extra.VoucherSigner)
	if configMode != extraMode {
		return fail(CodeChannelState, fmt.Sprintf("channelConfig.voucherSigner %q does not match extra.voucherSigner %q", configMode, extraMode))
	}
	if extraMode != VoucherSignerClient || extra.Operator != nil {
		return fail(CodeChannelState, `server-signed channels (extra.voucherSigner "server" / extra.operator) are not supported `+
			"by this implementation; use client-signed vouchers")
	}
	return nil
}

// checkClientSignedPayload refuses the server-mode variants this
// implementation does not serve.
func checkClientSignedPayload(payload Payload) error {
	refused := false
	switch payload.Type {
	case PayloadAuthorization:
		refused = true
	case PayloadDeposit:
		refused = payload.Authorization != nil || payload.Voucher == nil
	case PayloadRefund:
		refused = payload.Authorization != nil
	}
	if refused {
		return fail(CodePayloadType, fmt.Sprintf("%s payloads belong to server-signed channels, which this implementation "+
			"does not offer; send a client-signed voucher", payload.Type))
	}
	return nil
}

// checkRefundShape refuses a refund naming an amount (the program returns
// all unused escrow) or carrying a client-authored closeAuthorization.
func checkRefundShape(payload Payload) error {
	if payload.Type != PayloadRefund {
		return nil
	}
	if payload.Amount != nil {
		return fail(CodeCloseAmountUnsupported, fmt.Sprintf("refund carries amount %q; this scheme returns the full unused escrow", *payload.Amount))
	}
	if payload.CloseAuthorization != nil {
		return fail(CodeCloseAuthorization, "a client-authored refund must not carry closeAuthorization; the server adds it")
	}
	return nil
}

// CheckVoucherExpiry requires every voucher to be non-expiring (expiresAt == 0).
func CheckVoucherExpiry(expiresAt int64) error {
	if expiresAt != VoucherExpiresAt {
		return fail(CodeVoucherExpiry, fmt.Sprintf("voucher expiresAt must be 0, got %d", expiresAt))
	}
	return nil
}

// VerifyVoucherSignature verifies an Ed25519 voucher signature over the
// canonical 50-byte message, with the precompile's strict point checks.
func VerifyVoucherSignature(channelID string, maxClaimable uint64, expiresAt int64, signature, payerAuthorizer string) error {
	channel, err := solana.PublicKeyFromBase58(channelID)
	if err != nil {
		return fail(CodeVoucherSignature, "invalid channelId: "+err.Error())
	}
	message, err := paymentchannels.VoucherMessageBytes(channel, maxClaimable, expiresAt)
	if err != nil {
		return fail(CodeVoucherSignature, err.Error())
	}
	parsed, err := solana.SignatureFromBase58(signature)
	if err != nil {
		return fail(CodeVoucherSignature, "invalid signature encoding: "+err.Error())
	}
	key, err := solana.PublicKeyFromBase58(payerAuthorizer)
	if err != nil {
		return fail(CodeVoucherSignature, "invalid authorized_signer: "+err.Error())
	}
	// The precompile a claim runs through verifies strictly: a weak point
	// that a plain Ed25519 check accepts would leave the voucher unclaimable.
	if err := paymentchannels.VerifyVoucherSignature(key, message, parsed); err != nil {
		return fail(CodeVoucherSignature, err.Error())
	}
	return nil
}

// CheckVoucher verifies a voucher against its channel and returns the
// cumulative it authorizes: it must name the derived channel, never expire,
// and carry a valid signature by channelConfig.payerAuthorizer.
func CheckVoucher(voucher Voucher, config ChannelConfig, channelID solana.PublicKey) (uint64, error) {
	if voucher.ChannelID != channelID.String() {
		return 0, fail(CodeChannelIDMismatch, fmt.Sprintf("voucher.channelId %s does not match the derived PDA %s", voucher.ChannelID, channelID))
	}
	if err := CheckVoucherExpiry(voucher.ExpiresAt); err != nil {
		return 0, err
	}
	maxClaimable, err := voucher.MaxClaimable()
	if err != nil {
		return 0, fail(CodeVoucherSignature, err.Error())
	}
	if err := VerifyVoucherSignature(voucher.ChannelID, maxClaimable, voucher.ExpiresAt, voucher.Signature, config.PayerAuthorizer); err != nil {
		return 0, err
	}
	return maxClaimable, nil
}

// CloseAuthorizationScope is every field one cooperative close's
// receiver-authorizer signature binds.
type CloseAuthorizationScope struct {
	Network            string
	ProgramID          solana.PublicKey
	FeePayer           solana.PublicKey
	ChannelID          solana.PublicKey
	MaxClaimableAmount uint64
	VoucherExpiresAt   int64
}

// CloseAuthorizationDigest is SHA-256(domain || 0x00 || u16(len(network)).le
// || network || programId || feePayer || channelId ||
// u64(maxClaimableAmount).le || i64(voucherExpiresAt).le || i64(validBefore).le).
func CloseAuthorizationDigest(scope CloseAuthorizationScope, validBefore int64) ([]byte, error) {
	network := []byte(scope.Network)
	if len(network) > math.MaxUint16 {
		return nil, fail(CodeCloseAuthorization, "network identifier is longer than 65535 bytes")
	}
	hasher := sha256.New()
	hasher.Write([]byte(CloseAuthorizationDomain))
	hasher.Write([]byte{0})
	hasher.Write(binary.LittleEndian.AppendUint16(nil, uint16(len(network))))
	hasher.Write(network)
	hasher.Write(scope.ProgramID[:])
	hasher.Write(scope.FeePayer[:])
	hasher.Write(scope.ChannelID[:])
	hasher.Write(binary.LittleEndian.AppendUint64(nil, scope.MaxClaimableAmount))
	hasher.Write(binary.LittleEndian.AppendUint64(nil, uint64(scope.VoucherExpiresAt)))
	hasher.Write(binary.LittleEndian.AppendUint64(nil, uint64(validBefore)))
	return hasher.Sum(nil), nil
}

// CheckCorrectiveVoucherState is the client check before adopting a
// corrective 402's snapshot: the server must prove a voucher the client
// itself signed at signedMaxClaimable, and may not claim more charged than
// proven. It returns the cumulative the client may adopt.
func CheckCorrectiveVoucherState(state VoucherState, channelID, payerAuthorizer string, charged uint64) (uint64, error) {
	if err := CheckVoucherExpiry(state.ExpiresAt); err != nil {
		return 0, err
	}
	signed, err := ParseAmount(state.SignedMaxClaimable, "voucherState.signedMaxClaimable")
	if err != nil {
		return 0, fail(CodeCumulativeAmountMismatch, err.Error())
	}
	if err := VerifyVoucherSignature(channelID, signed, state.ExpiresAt, state.Signature, payerAuthorizer); err != nil {
		return 0, err
	}
	if charged > signed {
		return 0, fail(CodeCumulativeAmountMismatch, fmt.Sprintf(
			"corrective chargedCumulativeAmount %d exceeds the proven signedMaxClaimable %d", charged, signed))
	}
	return charged, nil
}

// AuthorizationMessage is the server-mode payer proof message (spec §4.2):
// domain || channelId || payer || operator || u16(len(requestId)).le ||
// requestId || u64(authorizedAmount).le || i64(expiresAt).le.
type AuthorizationMessage struct {
	ChannelID        solana.PublicKey
	Payer            solana.PublicKey
	Operator         solana.PublicKey
	RequestID        string
	AuthorizedAmount uint64
	ExpiresAt        int64
}

// Bytes returns the signed message bytes.
func (m AuthorizationMessage) Bytes() ([]byte, error) {
	request := []byte(m.RequestID)
	if len(request) < 1 || len(request) > maxAuthorizationRequestIDBytes {
		return nil, fmt.Errorf("batch authorization requestId must encode to 1 through %d bytes", maxAuthorizationRequestIDBytes)
	}
	if m.ExpiresAt <= 0 {
		return nil, fmt.Errorf("batch authorization expiresAt must be positive")
	}
	out := append([]byte(AuthorizationDomain), m.ChannelID[:]...)
	out = append(out, m.Payer[:]...)
	out = append(out, m.Operator[:]...)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(request)))
	out = append(out, request...)
	out = binary.LittleEndian.AppendUint64(out, m.AuthorizedAmount)
	return binary.LittleEndian.AppendUint64(out, uint64(m.ExpiresAt)), nil
}

func sha256Sum(data []byte) [32]byte { return sha256.Sum256(data) }
