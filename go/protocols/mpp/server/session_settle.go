package server

// Settlement of a close-pending channel: settle_and_seal over the stored
// watermark (after the Ed25519 precompile when a voucher was accepted) plus
// distribute (distributeWithHooks on a hooked V2 channel), in one merchant-signed transaction.

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
)

// SettlementTerms are the server settings a channel is bound to on-chain:
// only a server configured with the same ones can settle it. Sessions that
// share a store use them to tell their channels apart.
type SettlementTerms struct {
	Network   string `json:"network"`
	ProgramID string `json:"programId"`
	Mint      string `json:"mint"`
	Recipient string `json:"recipient"`
	// DistributionHash is the hex form of the hash the channel commits its
	// splits to.
	DistributionHash string `json:"distributionHash"`
}

func (s *SessionServer) settlementTerms() (SettlementTerms, error) {
	mint, err := s.mint()
	if err != nil {
		return SettlementTerms{}, err
	}
	distribution := s.distributionHash()
	return SettlementTerms{
		Network:          paycore.ParseSolanaNetwork(s.config.Network).String(),
		ProgramID:        s.channelProgram().String(),
		Mint:             mint.String(),
		Recipient:        s.config.Recipient,
		DistributionHash: hex.EncodeToString(distribution[:]),
	}, nil
}

func sessionDistributionHash(splits []Split) [32]byte {
	hasher := sha256.New()
	var count [4]byte
	binary.LittleEndian.PutUint32(count[:], uint32(len(splits)))
	_, _ = hasher.Write(count[:])
	for _, split := range splits {
		_, _ = hasher.Write(split.Recipient[:])
		var bps [2]byte
		binary.LittleEndian.PutUint16(bps[:], split.BPS)
		_, _ = hasher.Write(bps[:])
	}
	var out [32]byte
	copy(out[:], hasher.Sum(nil))
	return out
}

// SettlementInstructions builds the on-chain settlement sequence for a
// channel: settle_and_seal over the stored watermark (preceded by the
// Ed25519 precompile instruction when a voucher was accepted) plus the
// distribute instruction, to be bundled into one merchant-signed
// transaction. Hosts drive this after ProcessClose records the close-pending
// state, then call MarkSealed once the transaction confirms.
//
// The mint and token program are resolved from the configured currency and
// network (Token-2022 for PYUSD/USDG/CASH).
func (s *SessionServer) SettlementInstructions(ctx context.Context, channelID string, merchant solana.PublicKey) ([]solana.Instruction, error) {
	state, err := s.store.GetChannel(ctx, channelID)
	if err != nil {
		return nil, err
	}
	if state == nil {
		return nil, fmt.Errorf("channel %s not found", channelID)
	}
	return s.settlementInstructionsForState(*state, channelID, merchant)
}

// settlementInstructionsForState derives the settlement instruction sequence
// for an already-read channel snapshot. The distribute payer is the channel
// payer recorded as state.Operator at open (the program pins it to
// channel.payer); when the channel never recorded a payer this returns the
// strict unknown-payer error rather than refunding any other account.
func (s *SessionServer) settlementInstructionsForState(state ChannelState, channelID string, merchant solana.PublicKey) ([]solana.Instruction, error) {
	channel, err := solana.PublicKeyFromBase58(channelID)
	if err != nil {
		return nil, fmt.Errorf("invalid channel id %q: %w", channelID, err)
	}
	programID := s.channelProgram()

	var voucherSignature *[64]byte
	var authorizedSigner solana.PublicKey
	expiresAt := int64(0)
	if state.HighestVoucherSignature != nil {
		signature, err := solana.SignatureFromBase58(*state.HighestVoucherSignature)
		if err != nil {
			return nil, fmt.Errorf("invalid stored voucher signature: %w", err)
		}
		signatureBytes := [64]byte(signature)
		voucherSignature = &signatureBytes
		authorizedSigner, err = solana.PublicKeyFromBase58(state.AuthorizedSigner)
		if err != nil {
			return nil, fmt.Errorf("invalid stored authorized signer %q: %w", state.AuthorizedSigner, err)
		}
		if state.HighestVoucherExpiresAt == nil {
			return nil, fmt.Errorf("channel %s has a voucher signature but no voucher expiry", channelID)
		}
		expiresAt = *state.HighestVoucherExpiresAt
	}

	instructions, err := paymentchannels.BuildSettleAndSealInstructions(paymentchannels.SettleAndSealParams{
		Payee:            merchant,
		Channel:          channel,
		AuthorizedSigner: authorizedSigner,
		Signature:        voucherSignature,
		CumulativeAmount: state.Cumulative,
		ExpiresAt:        expiresAt,
		ProgramID:        programID,
	})
	if err != nil {
		return nil, err
	}

	mint, err := s.mint()
	if err != nil {
		return nil, err
	}
	tokenProgram, err := s.tokenProgram()
	if err != nil {
		return nil, err
	}
	if state.Payer == "" {
		return nil, fmt.Errorf("channel %s payer is unknown; cannot derive the refund token account", channelID)
	}
	payer, err := solana.PublicKeyFromBase58(state.Payer)
	if err != nil {
		return nil, fmt.Errorf("invalid channel payer %q: %w", state.Payer, err)
	}
	payee, err := solana.PublicKeyFromBase58(s.config.Recipient)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient %q: %w", s.config.Recipient, err)
	}
	// rentPayer recovers the channel rent at distribute; the program pins it
	// to the account recorded at open.
	rentPayer, err := solana.PublicKeyFromBase58(state.RentPayer)
	if err != nil {
		return nil, fmt.Errorf("invalid channel rent payer %q: %w", state.RentPayer, err)
	}
	recipients := s.distribution()

	distribute, err := s.distributeInstruction(paymentchannels.DistributeParams{
		Channel:      channel,
		Payer:        payer,
		RentPayer:    rentPayer,
		Payee:        payee,
		Treasury:     paymentchannels.TreasuryOwner(),
		Mint:         mint,
		Recipients:   recipients,
		TokenProgram: tokenProgram,
		ProgramID:    programID,
	})
	if err != nil {
		return nil, err
	}
	return append(instructions, distribute), nil
}

// distributeInstruction is the configured profile's distribute: the V1
// distribute, or for a hooked V2 channel distributeWithHooks carrying the
// committed distribution-phase hooks, which are mandatory on every
// distribution (a V1 distribute never operates on a V2 account).
func (s *SessionServer) distributeInstruction(params paymentchannels.DistributeParams) (solana.Instruction, error) {
	deployment, err := s.deployment()
	if err != nil {
		return nil, err
	}
	if deployment.Version() == paymentchannels.ChannelVersion2 {
		return paymentchannels.BuildDistributeWithHooksInstruction(params, *s.config.ChannelHooks)
	}
	return paymentchannels.BuildDistributeInstruction(params)
}
