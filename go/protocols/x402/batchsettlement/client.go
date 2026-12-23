package batchsettlement

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// The client opens one escrow channel, then pays per request by signing a
// cumulative voucher; no onchain transaction is in the request path after
// the first. Channel tracks the cumulative watermark for one channel and
// advances only on a confirmed PAYMENT-RESPONSE: a payment payload is an
// authorization, not a receipt. This client signs client-mode vouchers only:
// a server-signed offer makes the operator the channel's authorized signer,
// able to claim the whole deposit, so it is refused.

// PaymentSignatureHeader is the request header carrying the payment.
const PaymentSignatureHeader = "PAYMENT-SIGNATURE"

// ClientRPC is the chain access the client needs; *rpc.Client satisfies it.
type ClientRPC interface {
	GetAccountInfoWithOpts(ctx context.Context, account solana.PublicKey, opts *rpc.GetAccountInfoOpts) (*rpc.GetAccountInfoResult, error)
}

// Terms are a challenge's terms, after the checks the client owes itself.
type Terms struct {
	FeePayer      solana.PublicKey
	Mint          solana.PublicKey
	TokenProgram  solana.PublicKey
	Receiver      solana.PublicKey
	WithdrawDelay uint32
	Amount        uint64
	// Memo is extra.memo, or a fresh hex nonce when the seller declared none.
	Memo string
	// BindingMemo is the receiver-binding Memo every open carries beside Memo.
	BindingMemo string
	// TxVersion is the highest advertised version the signer signs.
	TxVersion txv1.Version
}

func randomHexNonce() (string, error) {
	nonce := make([]byte, MinMemoNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("random memo nonce: %w", err)
	}
	return hex.EncodeToString(nonce), nil
}

func challengeErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidChallenge, fmt.Sprintf(format, args...))
}

// ResolveTermsWithTokenProgram validates a challenge's terms offline;
// tokenProgram must already be the mint's confirmed onchain owner (see
// ResolveTerms). maxSignable nil means the signer signs every version.
func ResolveTermsWithTokenProgram(requirements Requirements, tokenProgram solana.PublicKey, maxSignable *txv1.Version) (Terms, error) {
	extra := requirements.Extra
	if err := CheckPaymentFlow(extra.PaymentFlow); err != nil {
		return Terms{}, err
	}
	switch voucherMode(extra.VoucherSigner) {
	case VoucherSignerClient:
		if extra.Operator != nil {
			return Terms{}, challengeErr(`extra.operator is only valid when extra.voucherSigner is "server"`)
		}
	case VoucherSignerServer:
		return Terms{}, challengeErr("server-signed batch operator %v is not trusted; this client signs client-mode vouchers only", extra.Operator)
	default:
		return Terms{}, challengeErr(`extra.voucherSigner must be "client" or "server", got %q`, *extra.VoucherSigner)
	}
	if err := CheckWithdrawDelay(extra.WithdrawDelay, requirements.MaxTimeoutSeconds); err != nil {
		return Terms{}, err
	}
	declared, err := CheckTokenProgram(extra.TokenProgram)
	if err != nil {
		return Terms{}, err
	}
	if !declared.Equals(tokenProgram) {
		return Terms{}, fail(CodeTokenProgram, fmt.Sprintf("extra.tokenProgram %s does not own asset %s", extra.TokenProgram, requirements.Asset))
	}
	if extra.ReceiverAuthorizer == nil {
		return Terms{}, challengeErr("batch-settlement challenge carries no extra.receiverAuthorizer")
	}
	return termsFrom(requirements, tokenProgram, maxSignable)
}

func termsFrom(requirements Requirements, tokenProgram solana.PublicKey, maxSignable *txv1.Version) (Terms, error) {
	extra := requirements.Extra
	terms := Terms{TokenProgram: tokenProgram, WithdrawDelay: extra.WithdrawDelay}
	keys := []struct {
		value string
		out   *solana.PublicKey
		label string
	}{
		{extra.FeePayer, &terms.FeePayer, "extra.feePayer"}, {requirements.Asset, &terms.Mint, "asset"},
		{requirements.PayTo, &terms.Receiver, "payTo"},
	}
	for _, key := range keys {
		parsed, err := ParsePubkey(key.value)
		if err != nil {
			return Terms{}, challengeErr("%s: %v", key.label, err)
		}
		*key.out = parsed
	}
	receiverAuthorizer, err := ParsePubkey(*extra.ReceiverAuthorizer)
	if err != nil {
		return Terms{}, challengeErr("extra.receiverAuthorizer: %v", err)
	}
	terms.BindingMemo = ReceiverBindingMemo(receiverAuthorizer)
	if terms.Amount, err = requirements.AmountUnits(); err != nil {
		return Terms{}, challengeErr("%v", err)
	}
	if extra.Memo != nil {
		terms.Memo = *extra.Memo
	} else if terms.Memo, err = randomHexNonce(); err != nil {
		return Terms{}, err
	}
	if terms.TxVersion, err = txv1.Negotiate(extra.AcceptedVersions(), maxSignable); err != nil {
		return Terms{}, fail(CodeUnsupportedTxVersion, err.Error())
	}
	return terms, nil
}

// ResolveTerms validates a challenge's terms, confirming the advertised
// token program really owns the asset (every ATA in the open derives from it).
func ResolveTerms(ctx context.Context, client ClientRPC, requirements Requirements, maxSignable *txv1.Version) (Terms, error) {
	mint, err := ParsePubkey(requirements.Asset)
	if err != nil {
		return Terms{}, challengeErr("asset: %v", err)
	}
	ctx, cancel := rpcContext(ctx)
	defer cancel()
	result, err := client.GetAccountInfoWithOpts(ctx, mint, &rpc.GetAccountInfoOpts{Commitment: rpc.CommitmentConfirmed, Encoding: solana.EncodingBase64})
	if errors.Is(err, rpc.ErrNotFound) || (err == nil && (result == nil || result.Value == nil)) {
		return Terms{}, challengeErr("mint fetch failed: account %s not found", mint)
	}
	if err != nil {
		return Terms{}, fmt.Errorf("mint fetch failed: %w", err)
	}
	return ResolveTermsWithTokenProgram(requirements, result.Value.Owner, maxSignable)
}

// SignVoucher signs a never-expiring cumulative voucher over the 50-byte message.
func SignVoucher(signer Signer, channelID solana.PublicKey, maxClaimable uint64) (Voucher, error) {
	message, err := paymentchannels.VoucherMessageBytes(channelID, maxClaimable, VoucherExpiresAt)
	if err != nil {
		return Voucher{}, err
	}
	signature, err := signer.Sign(message)
	if err != nil {
		return Voucher{}, fmt.Errorf("sign voucher: %w", err)
	}
	return Voucher{
		ChannelID: channelID.String(), MaxClaimableAmount: strconv.FormatUint(maxClaimable, 10),
		ExpiresAt: VoucherExpiresAt, Signature: signature.String(),
	}, nil
}

// Channel is a client's view of one channel: its configuration and the
// cumulative the server has confirmed charging.
type Channel struct {
	ID      solana.PublicKey
	Config  ChannelConfig
	Charged uint64
	Deposit uint64
}

// ChannelFor tracks an existing channel addressed by config.
func ChannelFor(config ChannelConfig, requirements Requirements, charged, deposit uint64) (*Channel, error) {
	id, err := DeriveChannelID(config, requirements.Extra.FeePayer, paymentchannels.ProgramPubkey())
	if err != nil {
		return nil, err
	}
	return &Channel{ID: id, Config: config, Charged: charged, Deposit: deposit}, nil
}

// CanCover reports whether one more request still fits under the deposit.
func (c *Channel) CanCover(amount uint64) bool {
	return c.Charged <= math.MaxUint64-amount && c.Charged+amount <= c.Deposit
}

func (c *Channel) nextVoucher(signer Signer, amount uint64) (Voucher, error) {
	if c.Charged > math.MaxUint64-amount {
		return Voucher{}, fail(CodeChannelState, "cumulative amount overflow")
	}
	return SignVoucher(signer, c.ID, c.Charged+amount)
}

// VoucherPayload is a steady-state voucher payload for one request. It
// does not advance local state.
func (c *Channel) VoucherPayload(signer Signer, amount uint64) (Payload, error) {
	voucher, err := c.nextVoucher(signer, amount)
	if err != nil {
		return Payload{}, err
	}
	return Payload{Type: PayloadVoucher, ChannelConfig: c.Config, Voucher: &voucher}, nil
}

// AdoptCorrectiveState resynchronizes from a corrective 402, only against a
// voucher this channel's payerAuthorizer signed at that amount. It returns
// the adopted cumulative; the deposit ceiling never moves.
func (c *Channel) AdoptCorrectiveState(requirements Requirements) (uint64, error) {
	state := requirements.Extra.ChannelState
	if state == nil {
		return 0, fail(CodeCumulativeAmountMismatch, "corrective challenge carries no channelState")
	}
	if state.ChannelID != c.ID.String() {
		return 0, fail(CodeChannelIDMismatch, "corrective channelState names a different channel")
	}
	chargedText := "0"
	if state.ChargedCumulativeAmount != nil {
		chargedText = *state.ChargedCumulativeAmount
	}
	charged, err := ParseAmount(chargedText, "chargedCumulativeAmount")
	if err != nil {
		return 0, fail(CodeCumulativeAmountMismatch, err.Error())
	}
	proof := requirements.Extra.VoucherState
	if proof == nil {
		return 0, fail(CodeCumulativeAmountMismatch, "corrective challenge carries no voucherState proof")
	}
	adopted, err := CheckCorrectiveVoucherState(*proof, state.ChannelID, c.Config.PayerAuthorizer, charged)
	if err != nil {
		return 0, err
	}
	if adopted > c.Deposit {
		return 0, fail(CodeChannelState, fmt.Sprintf("corrective cumulative %d exceeds local escrow ceiling %d", adopted, c.Deposit))
	}
	c.Charged = adopted
	return adopted, nil
}

// ApplyPaymentResponse adopts the server's confirmed state from a
// successful PAYMENT-RESPONSE. It must confirm the exact commitment sent: a
// non-empty commitmentId, the advertised price, and a cumulative equal to
// the voucher this client signed.
func (c *Channel) ApplyPaymentResponse(response SettlementResponse, requirements Requirements, submitted Voucher) error {
	if !response.Success {
		return fail(CodeChannelState, "settlement failed")
	}
	extra := response.Extra
	switch {
	case extra == nil:
		return fail(CodeChannelState, "PAYMENT-RESPONSE has no extra")
	case extra.CommitmentID == nil || *extra.CommitmentID == "":
		return fail(CodeChannelState, "PAYMENT-RESPONSE carries no commitmentId")
	case extra.ChargedAmount == nil || *extra.ChargedAmount != requirements.Amount:
		return fail(CodeChannelState, "PAYMENT-RESPONSE charged an amount other than the advertised price")
	case extra.ChannelState == nil || extra.ChannelState.ChargedCumulativeAmount == nil:
		return fail(CodeChannelState, "PAYMENT-RESPONSE channelState has no chargedCumulativeAmount")
	}
	charged, err := ParseAmount(*extra.ChannelState.ChargedCumulativeAmount, "chargedCumulativeAmount")
	if err != nil {
		return fail(CodeChannelState, err.Error())
	}
	submittedCumulative, err := submitted.MaxClaimable()
	if err != nil {
		return fail(CodeChannelState, err.Error())
	}
	if charged != submittedCumulative {
		return fail(CodeCumulativeAmountMismatch, fmt.Sprintf("server charged %d, submitted %d", charged, submittedCumulative))
	}
	deposit, err := ParseAmount(extra.ChannelState.Balance, "channelState.balance")
	if err != nil {
		return fail(CodeChannelState, err.Error())
	}
	c.Deposit, c.Charged = deposit, charged
	return nil
}

func memoInstruction(memo string) (solana.Instruction, error) {
	if len(memo) > OpenMaxMemoBytes {
		return nil, fmt.Errorf("memo is %d bytes, over the %d-byte maximum", len(memo), OpenMaxMemoBytes)
	}
	return solana.NewInstruction(memoProgram, solana.AccountMetaSlice{}, []byte(memo)), nil
}

// signSponsored compiles with the sponsor as fee payer, signs the payer
// slot and returns the base64 wire transaction. Version 1 carries the
// runtime-default unit limit (capped) in its header.
func signSponsored(signer Signer, terms Terms, instructions []solana.Instruction, blockhash solana.Hash, unitLimitCap uint32) (string, error) {
	var config txv1.Config
	if terms.TxVersion == txv1.V1 {
		limit := min(txv1.RuntimeDefaultUnitLimit(len(instructions)), uint64(unitLimitCap))
		config = txv1.V1ConfigFor(uint32(limit), 0)
	}
	tx, err := txv1.BuildPartiallySigned(terms.TxVersion, terms.FeePayer, instructions, blockhash, config, signer)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(tx.Bytes()), nil
}

func randomSalt() (uint64, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, fmt.Errorf("random salt: %w", err)
	}
	return binary.LittleEndian.Uint64(buf[:]), nil
}

// BuildDeposit is the first deposit payload: a channel open plus the first
// voucher. The payer key doubles as payerAuthorizer (client mode); the
// sponsor is the transaction fee payer and channel rent_payer.
func BuildDeposit(signer Signer, requirements Requirements, terms Terms, depositAmount uint64, blockhash solana.Hash, openSlot uint64) (*Channel, Payload, error) {
	if depositAmount < terms.Amount {
		return nil, Payload{}, fmt.Errorf("deposit %d must cover at least one request of %d", depositAmount, terms.Amount)
	}
	payer := signer.PublicKey()
	if payer.Equals(terms.FeePayer) {
		return nil, Payload{}, fail(CodeFeePayerMismatch, "the channel payer must not be the sponsor")
	}
	salt, err := randomSalt()
	if err != nil {
		return nil, Payload{}, err
	}
	programID := paymentchannels.ProgramPubkey()
	channelID, _, err := paymentchannels.FindChannelPDAForProgram(payer, terms.FeePayer, terms.Mint, payer, salt, openSlot, programID)
	if err != nil {
		return nil, Payload{}, err
	}
	open, err := paymentchannels.BuildOpenInstruction(paymentchannels.OpenChannelParams{
		Payer: payer, RentPayer: terms.FeePayer, Payee: terms.FeePayer, Mint: terms.Mint, AuthorizedSigner: payer,
		Salt: salt, OpenSlot: openSlot, Deposit: depositAmount, GracePeriod: terms.WithdrawDelay,
		Recipients:   []paymentchannels.Distribution{{Recipient: terms.Receiver, Bps: fullShareBps}},
		TokenProgram: terms.TokenProgram, ProgramID: programID,
	})
	if err != nil {
		return nil, Payload{}, err
	}
	memo, err := memoInstruction(terms.Memo)
	if err != nil {
		return nil, Payload{}, err
	}
	binding, err := memoInstruction(terms.BindingMemo)
	if err != nil {
		return nil, Payload{}, err
	}
	transaction, err := signSponsored(signer, terms, []solana.Instruction{open, memo, binding}, blockhash, OpenMaxComputeUnitLimit)
	if err != nil {
		return nil, Payload{}, err
	}
	config := ChannelConfig{
		Payer: payer.String(), PayerAuthorizer: payer.String(), Receiver: requirements.PayTo,
		ReceiverAuthorizer: requirements.Extra.ReceiverAuthorizer, Token: requirements.Asset,
		WithdrawDelay: terms.WithdrawDelay, Salt: strconv.FormatUint(salt, 10), OpenSlot: openSlot,
	}
	channel := &Channel{ID: channelID, Config: config, Deposit: depositAmount}
	voucher, err := channel.nextVoucher(signer, terms.Amount)
	if err != nil {
		return nil, Payload{}, err
	}
	deposit := Deposit{Amount: strconv.FormatUint(depositAmount, 10), Transaction: transaction}
	return channel, Payload{Type: PayloadDeposit, ChannelConfig: config, Voucher: &voucher, Deposit: &deposit}, nil
}

// BuildTopUp is a deposit payload topping up an existing channel and
// authorizing this request (used when the next voucher would exceed the deposit).
func BuildTopUp(signer Signer, channel *Channel, terms Terms, topUpAmount uint64, blockhash solana.Hash) (Payload, error) {
	topUp, err := paymentchannels.BuildTopUpInstruction(paymentchannels.TopUpParams{
		Payer: signer.PublicKey(), Channel: channel.ID, Mint: terms.Mint, Amount: topUpAmount,
		TokenProgram: terms.TokenProgram, ProgramID: paymentchannels.ProgramPubkey(),
	})
	if err != nil {
		return Payload{}, err
	}
	memo, err := memoInstruction(terms.Memo)
	if err != nil {
		return Payload{}, err
	}
	transaction, err := signSponsored(signer, terms, []solana.Instruction{topUp, memo}, blockhash, math.MaxUint32)
	if err != nil {
		return Payload{}, err
	}
	voucher, err := channel.nextVoucher(signer, terms.Amount)
	if err != nil {
		return Payload{}, err
	}
	deposit := Deposit{Amount: strconv.FormatUint(topUpAmount, 10), Transaction: transaction}
	return Payload{Type: PayloadDeposit, ChannelConfig: channel.Config, Voucher: &voucher, Deposit: &deposit}, nil
}

// BuildRefund is the cooperative refund: the server's accepted cumulative
// as a voucher. The channel cannot be reused afterwards.
func BuildRefund(signer Signer, channel *Channel) (Payload, error) {
	voucher, err := SignVoucher(signer, channel.ID, channel.Charged)
	if err != nil {
		return Payload{}, err
	}
	return Payload{Type: PayloadRefund, ChannelConfig: channel.Config, Voucher: &voucher}, nil
}

// EncodePaymentHeader wraps a payload in a PAYMENT-SIGNATURE envelope
// (accepted echoes the requirements) and base64-encodes it.
func EncodePaymentHeader(requirements Requirements, payload Payload) (string, error) {
	raw, err := json.Marshal(PaymentPayload{X402Version: X402Version, Accepted: requirements, Payload: payload})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
