package server

// Open credential checks: every rule an open must pass before its
// transaction is examined, in the reference order (challenge expiry, idle
// timeout, a nonzero deposit, the open parameters, the openSlot window
// against the challenged recentSlot, the voucher-signer mode and its proof).

import (
	"fmt"
	"time"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// ValidatedOpen is what ValidateOpenRequest established about an open.
type ValidatedOpen struct {
	Deposit            uint64
	IdleTimeoutSeconds uint32
	// Params is the payment-channel open the server accepts for the
	// payload: the instruction the transaction must contain exactly.
	Params paymentchannels.OpenChannelParams
}

// ValidateOpenRequest checks an open credential against the server's
// configuration and the challenge that authorized it. It does not examine
// the transaction (VerifyOpenTx does) nor the live cluster slot.
func (s *SessionServer) ValidateOpenRequest(payload *intents.OpenPayload, open SessionOpenContext) (ValidatedOpen, error) {
	if open.Expires != "" {
		expires, err := time.Parse(time.RFC3339, open.Expires)
		if err != nil {
			return ValidatedOpen{}, fmt.Errorf("invalid challenge expires %q: %w", open.Expires, err)
		}
		if !time.Now().Before(expires) {
			return ValidatedOpen{}, fmt.Errorf("challenge expired at %s", open.Expires)
		}
	}
	deposit, err := payload.DepositBaseUnits()
	if err != nil {
		return ValidatedOpen{}, err
	}
	// Resolve the idle timeout before anything is broadcast: an unsupported
	// selection must fail while the deposit is still in the client's wallet.
	idle, err := intents.ResolveIdleTimeoutSeconds(s.idleTimeoutSeconds(), s.config.IdleTimeoutOptionsSeconds, payload.IdleTimeoutSeconds)
	if err != nil {
		return ValidatedOpen{}, err
	}
	if deposit == 0 {
		return ValidatedOpen{}, fmt.Errorf("deposit must be greater than zero")
	}
	params, err := s.PaymentChannelOpenParams(payload)
	if err != nil {
		return ValidatedOpen{}, err
	}
	// The client takes openSlot from the challenged recentSlot (earlier is
	// allowed, later never), so an openSlot outside this window was not
	// built for this challenge.
	if err := checkOpenSlotWindow(uint64(payload.OpenSlot), open.RecentSlot, "challenged recentSlot"); err != nil {
		return ValidatedOpen{}, err
	}
	if err := s.checkOpenAuthentication(payload, open); err != nil {
		return ValidatedOpen{}, err
	}
	return ValidatedOpen{Deposit: deposit, IdleTimeoutSeconds: idle, Params: params}, nil
}

// checkOpenAuthentication requires the operator mode's payer proof, bound
// to the opening challenge and the channel payer, and refuses a proof in
// client mode.
func (s *SessionServer) checkOpenAuthentication(payload *intents.OpenPayload, open SessionOpenContext) error {
	proof := payload.Authentication
	if s.voucherSigner() != intents.SessionVoucherSignerOperator {
		if proof != nil {
			return fmt.Errorf("authentication is only valid when voucherSigner is operator")
		}
		return nil
	}
	switch {
	case proof == nil:
		return fmt.Errorf("operator voucher signing requires authentication")
	case proof.ChallengeID != open.ChallengeID:
		return fmt.Errorf("session authentication challengeId does not match the opening challenge")
	case proof.Payer != payload.Payer:
		return fmt.Errorf("session authentication payer does not match the channel payer")
	case !proof.Verify(payload.ChannelID):
		return fmt.Errorf("invalid session authentication signature")
	}
	return nil
}

// PaymentChannelOpenParams binds every open parameter the payload declares
// to the server's configuration (payee, mint, grace period, minimum
// deposit, splits, an on-curve authorized signer, the operator in operator
// mode, the sponsor as rent payer) and requires channelId to be the PDA of
// those seeds.
func (s *SessionServer) PaymentChannelOpenParams(payload *intents.OpenPayload) (paymentchannels.OpenChannelParams, error) {
	keys, err := parseOpenKeys(payload)
	if err != nil {
		return paymentchannels.OpenChannelParams{}, err
	}
	if !keys.authorizedSigner.IsOnCurve() {
		return paymentchannels.OpenChannelParams{}, fmt.Errorf("payment-channel authorizedSigner must be an on-curve Ed25519 public key")
	}
	deposit, err := payload.DepositBaseUnits()
	if err != nil {
		return paymentchannels.OpenChannelParams{}, err
	}
	if err := s.checkOpenTerms(payload, keys, deposit); err != nil {
		return paymentchannels.OpenChannelParams{}, err
	}
	rentPayer := keys.payer
	if s.config.FeePayer != nil {
		rentPayer = s.config.FeePayer.PublicKey()
		// One sponsor signature would also authorize the deposit out of
		// the sponsor's own token account, so the roles must differ.
		if rentPayer.Equals(keys.payer) {
			return paymentchannels.OpenChannelParams{}, fmt.Errorf("payment-channel payer must differ from the sponsored fee payer")
		}
	}
	tokenProgram, err := s.tokenProgram()
	if err != nil {
		return paymentchannels.OpenChannelParams{}, err
	}
	params := paymentchannels.OpenChannelParams{
		Payer: keys.payer, RentPayer: rentPayer, Payee: keys.payee, Mint: keys.mint,
		AuthorizedSigner: keys.authorizedSigner, Salt: uint64(payload.Salt), OpenSlot: uint64(payload.OpenSlot),
		Deposit: deposit, GracePeriod: payload.GracePeriodSeconds, Recipients: s.distribution(),
		TokenProgram: tokenProgram, ProgramID: s.channelProgram(),
	}
	derived, _, err := paymentchannels.FindChannelPDAForProgram(keys.payer, keys.payee, keys.mint,
		keys.authorizedSigner, params.Salt, params.OpenSlot, params.ProgramID)
	if err != nil {
		return paymentchannels.OpenChannelParams{}, err
	}
	if !derived.Equals(keys.channel) {
		return paymentchannels.OpenChannelParams{}, fmt.Errorf("payment-channel open channelId does not match the derived channel PDA")
	}
	return params, nil
}

// checkOpenTerms compares the payload's declared terms with the challenge.
func (s *SessionServer) checkOpenTerms(payload *intents.OpenPayload, keys openKeys, deposit uint64) error {
	payee, err := parseSessionPubkey(s.config.Recipient, "recipient")
	if err != nil {
		return err
	}
	mint, err := s.mint()
	if err != nil {
		return err
	}
	if s.voucherSigner() == intents.SessionVoucherSignerOperator {
		operator, err := parseSessionPubkey(s.config.Operator, "operator")
		if err != nil {
			return err
		}
		if !keys.authorizedSigner.Equals(operator) {
			return fmt.Errorf("operator voucher signing requires authorizedSigner to match the operator")
		}
	}
	switch {
	case !keys.payee.Equals(payee):
		return fmt.Errorf("payment-channel open payee does not match challenge recipient")
	case !keys.mint.Equals(mint):
		return fmt.Errorf("payment-channel open mint does not match challenge currency")
	case payload.GracePeriodSeconds != s.gracePeriodSeconds():
		return fmt.Errorf("payment-channel open gracePeriodSeconds does not match challenge")
	case s.config.MinimumDeposit != nil && deposit < *s.config.MinimumDeposit:
		return fmt.Errorf("payment-channel open depositAmount is below minimumDeposit")
	}
	// The open commits the on-chain distribution hash and settlement
	// distributes from the server's config, so the open must carry exactly
	// the challenged splits.
	if !sameSplits(payload.DistributionSplits, s.config.Splits) {
		return fmt.Errorf("payment-channel open distributionSplits do not match challenge")
	}
	return nil
}

func sameSplits(declared []intents.SessionSplit, configured []Split) bool {
	if len(declared) != len(configured) {
		return false
	}
	for i, split := range declared {
		if split.Recipient != configured[i].Recipient.String() || split.ShareBps != configured[i].BPS {
			return false
		}
	}
	return true
}

func (s *SessionServer) distribution() []paymentchannels.Distribution {
	out := make([]paymentchannels.Distribution, 0, len(s.config.Splits))
	for _, split := range s.config.Splits {
		out = append(out, paymentchannels.Distribution{Recipient: split.Recipient, Bps: split.BPS})
	}
	return out
}

// openKeys are the parsed public keys an open payload declares.
type openKeys struct {
	channel, payer, payee, mint, authorizedSigner solana.PublicKey
}

func parseOpenKeys(payload *intents.OpenPayload) (openKeys, error) {
	var keys openKeys
	fields := []struct {
		value string
		dst   *solana.PublicKey
		name  string
	}{
		{payload.ChannelID, &keys.channel, "channelId"},
		{payload.Payer, &keys.payer, "payer"},
		{payload.Payee, &keys.payee, "payee"},
		{payload.Mint, &keys.mint, "mint"},
		{payload.AuthorizedSigner, &keys.authorizedSigner, "authorizedSigner"},
	}
	for _, field := range fields {
		key, err := parseSessionPubkey(field.value, field.name)
		if err != nil {
			return openKeys{}, err
		}
		*field.dst = key
	}
	return keys, nil
}

// expectedOpenInstruction is the exact open instruction for params under
// the configured deployment: the V1 open, or the hooked V2 open.
func (s *SessionServer) expectedOpenInstruction(params paymentchannels.OpenChannelParams) (solana.Instruction, error) {
	deployment, err := s.deployment()
	if err != nil {
		return nil, err
	}
	if deployment.Version() == paymentchannels.ChannelVersion2 {
		return paymentchannels.BuildOpenWithHooksInstruction(params, *s.config.ChannelHooks)
	}
	return paymentchannels.BuildOpenInstruction(params)
}
