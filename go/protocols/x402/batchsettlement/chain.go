package batchsettlement

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

const (
	channelStatusOpen    uint8 = 0
	channelStatusClosing uint8 = 2
	// channelAccountDiscriminator is the first byte of a live channel account.
	channelAccountDiscriminator byte = 1

	tokenAccountBytes          = 165
	tokenAccountStateOffset    = 108
	tokenAccountInitialized    = 1
	tokenAccountFrozen         = 2
	tokenAccountTypeByte       = 2
	extensionImmutableOwner    = 7
	tokenAmountOffset          = 64
	maxTokenAccountExtensions  = 64
	unparsableExtensionTypeTag = 0xFFFF
)

// account is one confirmed account read.
type account struct {
	data  []byte
	owner solana.PublicKey
}

// getAccount reads an account at confirmed commitment; nil when it does not exist.
func (s *Server) getAccount(ctx context.Context, address solana.PublicKey, minContextSlot *uint64) (*account, uint64, error) {
	ctx, cancel := rpcContext(ctx)
	defer cancel()
	result, err := s.rpc.GetAccountInfoWithOpts(ctx, address, &rpc.GetAccountInfoOpts{
		Commitment: rpc.CommitmentConfirmed, Encoding: solana.EncodingBase64, MinContextSlot: minContextSlot,
	})
	if errors.Is(err, rpc.ErrNotFound) {
		// solana-go drops the response context of a missing account; the
		// node only answers at or above minContextSlot, so that is the
		// newest slot this read proves.
		if minContextSlot != nil {
			return nil, *minContextSlot, nil
		}
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if result == nil || result.Value == nil {
		return nil, 0, nil
	}
	return &account{data: result.Value.Data.GetBinary(), owner: result.Value.Owner}, result.Context.Slot, nil
}

func (s *Server) decodeChannelAccount(channel solana.PublicKey, acc *account) (*pcgen.Channel, error) {
	if !acc.owner.Equals(s.programID) {
		return nil, fmt.Errorf("channel account %s is owned by %s, not the configured program", channel, acc.owner)
	}
	if len(acc.data) == 0 {
		return nil, errors.New("channel decode failed: empty account data")
	}
	if acc.data[0] != channelAccountDiscriminator {
		return nil, fail(CodeChannelState, fmt.Sprintf("account %s carries discriminator %d, not an open payment channel", channel, acc.data[0]))
	}
	decoded := new(pcgen.Channel)
	if err := decoded.UnmarshalWithDecoder(bin.NewBorshDecoder(acc.data)); err != nil {
		return nil, fmt.Errorf("channel decode failed: %w", err)
	}
	return decoded, nil
}

// lookupChannel reads a channel account; nil when it does not exist.
func (s *Server) lookupChannel(ctx context.Context, channel solana.PublicKey) (*pcgen.Channel, error) {
	acc, _, err := s.getAccount(ctx, channel, nil)
	if err != nil {
		return nil, fmt.Errorf("channel account fetch failed: %w", err)
	}
	if acc == nil {
		return nil, nil
	}
	return s.decodeChannelAccount(channel, acc)
}

func (s *Server) fetchChannel(ctx context.Context, channel solana.PublicKey) (*pcgen.Channel, error) {
	onchain, err := s.lookupChannel(ctx, channel)
	if err != nil {
		return nil, err
	}
	if onchain == nil {
		return nil, fail(CodeChannelState, fmt.Sprintf("channel %s does not exist", channel))
	}
	return onchain, nil
}

// observation is one channel read and the slot it was read at.
type observation struct {
	channel *pcgen.Channel
	slot    uint64
}

func (s *Server) observeChannel(ctx context.Context, channel solana.PublicKey, minContextSlot uint64) (observation, error) {
	var minimum *uint64
	if minContextSlot > 0 {
		minimum = &minContextSlot
	}
	acc, slot, err := s.getAccount(ctx, channel, minimum)
	if err != nil {
		return observation{}, fmt.Errorf("channel account fetch failed: %w", err)
	}
	if slot < minContextSlot {
		return observation{}, fmt.Errorf("channel account read at slot %d is behind the recorded slot %d", slot, minContextSlot)
	}
	if acc == nil {
		return observation{slot: slot}, nil
	}
	decoded, err := s.decodeChannelAccount(channel, acc)
	if err != nil {
		return observation{}, err
	}
	return observation{channel: decoded, slot: slot}, nil
}

// checkChannelBindings binds every immutable field of a confirmed channel
// to the payload.
func (s *Server) checkChannelBindings(channel *pcgen.Channel, config ChannelConfig, minDeposit uint64) error {
	expected := distributionHash(s.payTo)
	for _, check := range []struct {
		ok   bool
		what string
	}{
		{channel.Status == channelStatusOpen, "status"},
		{channel.Deposit >= minDeposit, "deposit"},
		{channel.Payer.String() == config.Payer, "payer"},
		{channel.Payee.Equals(s.feePayer), "payee"},
		{channel.RentPayer.Equals(s.feePayer), "rent_payer"},
		{channel.AuthorizedSigner.String() == config.PayerAuthorizer, "authorized_signer"},
		{channel.Mint.String() == config.Token, "mint"},
		{channel.GracePeriod == config.WithdrawDelay, "grace_period"},
		{channel.OpenSlot == config.OpenSlot, "open_slot"},
		{bytes.Equal(channel.DistributionHash[:], expected[:]), "distribution"},
	} {
		if !check.ok {
			return fail(CodeChannelState, fmt.Sprintf("confirmed channel %s does not match the payload", check.what))
		}
	}
	return nil
}

// distributionHash is SHA-256(u32(len).le || (recipient || u16(bps).le)*)
// for the sole 100% recipient, as committed at open.
func distributionHash(receiver solana.PublicKey) [32]byte {
	var preimage []byte
	preimage = binary.LittleEndian.AppendUint32(preimage, 1)
	preimage = append(preimage, receiver[:]...)
	preimage = binary.LittleEndian.AppendUint16(preimage, fullShareBps)
	return sha256Sum(preimage)
}

// unusableSettlementAccount reports why the token account at an owner's ATA
// cannot receive a payout, or "" when it can: an initialized, unfrozen
// account of the declared token program, for mint and owner, with no
// extension outside the allowlist (ImmutableOwner).
func unusableSettlementAccount(acc *account, owner, mint, tokenProgram solana.PublicKey) string {
	if !acc.owner.Equals(tokenProgram) {
		return "is not owned by the declared token program"
	}
	data := acc.data
	if len(data) < tokenAccountBytes {
		return "is not an initialized token account"
	}
	accountMint := solana.PublicKeyFromBytes(data[0:32])
	accountOwner := solana.PublicKeyFromBytes(data[32:64])
	state := data[tokenAccountStateOffset]
	switch {
	case !accountMint.Equals(mint):
		return fmt.Sprintf("holds mint %s rather than %s", accountMint, mint)
	case !accountOwner.Equals(owner):
		return fmt.Sprintf("is owned by %s rather than %s", accountOwner, owner)
	case state == tokenAccountFrozen:
		return "is frozen"
	}
	if extension, found := unsupportedExtension(data); found {
		return fmt.Sprintf("carries token account extension %d, which this server will not settle through", extension)
	}
	if state != tokenAccountInitialized {
		return fmt.Sprintf("is in account state %d", state)
	}
	return ""
}

func unsupportedExtension(data []byte) (uint16, bool) {
	if len(data) == tokenAccountBytes {
		return 0, false
	}
	if data[tokenAccountBytes] != tokenAccountTypeByte {
		return uint16(data[tokenAccountBytes]), true
	}
	cursor := tokenAccountBytes + 1
	for i := 0; i < maxTokenAccountExtensions && cursor < len(data); i++ {
		if allZero(data[cursor:]) {
			return 0, false
		}
		if cursor+4 > len(data) {
			return unparsableExtensionTypeTag, true
		}
		extension := binary.LittleEndian.Uint16(data[cursor:])
		length := int(binary.LittleEndian.Uint16(data[cursor+2:]))
		if extension != extensionImmutableOwner {
			return extension, true
		}
		cursor += 4 + length
		if cursor > len(data) {
			return unparsableExtensionTypeTag, true
		}
	}
	if cursor < len(data) && !allZero(data[cursor:]) {
		return unparsableExtensionTypeTag, true
	}
	return 0, false
}

func allZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}

// checkMintOwner confirms the declared token program owns the mint.
func (s *Server) checkMintOwner(ctx context.Context) error {
	acc, _, err := s.getAccount(ctx, s.mint, nil)
	if err != nil {
		return fmt.Errorf("mint fetch failed: %w", err)
	}
	if acc == nil {
		return fmt.Errorf("mint fetch failed: account %s not found", s.mint)
	}
	if !acc.owner.Equals(s.tokenProgram) {
		return fail(CodeTokenProgram, fmt.Sprintf("tokenProgram %s does not own mint %s", s.tokenProgram, s.mint))
	}
	return nil
}

// checkSettlementAccounts requires each payout destination to be a live
// token account for this mint, owned by its role, before the sponsor
// co-signs the escrow.
func (s *Server) checkSettlementAccounts(ctx context.Context, payer solana.PublicKey) error {
	for _, entry := range []struct {
		role  string
		owner solana.PublicKey
	}{{"payee", s.feePayer}, {"treasury", s.treasuryOwner()}, {"receiver", s.payTo}, {"payer", payer}} {
		address, err := ata(entry.owner, s.mint, s.tokenProgram)
		if err != nil {
			return err
		}
		acc, _, err := s.getAccount(ctx, address, nil)
		if err != nil {
			return fail(CodeSettlementSimulation, fmt.Sprintf("%s settlement ATA %s is unavailable: %v", entry.role, address, err))
		}
		if acc == nil {
			return fail(CodeSettlementSimulation, fmt.Sprintf("%s settlement ATA %s is unavailable: not found", entry.role, address))
		}
		if problem := unusableSettlementAccount(acc, entry.owner, s.mint, s.tokenProgram); problem != "" {
			return fail(CodeSettlementSimulation, fmt.Sprintf("%s settlement ATA %s %s", entry.role, address, problem))
		}
	}
	return nil
}

// checkDepositCanLand requires the deposit, broadcast after the handler
// runs, to be able to land now: a live blockhash and a payer token balance
// covering it.
func (s *Server) checkDepositCanLand(ctx context.Context, blockhash solana.Hash, payer solana.PublicKey, depositAmount uint64) error {
	rpcCtx, cancel := rpcContext(ctx)
	live, err := s.rpc.IsBlockhashValid(rpcCtx, blockhash, rpc.CommitmentConfirmed)
	cancel()
	if err != nil {
		return fail(CodeSettlementSimulation, fmt.Sprintf("deposit blockhash check failed: %v", err))
	}
	if live == nil || !live.Value {
		return fail(CodeSettlementSimulation, fmt.Sprintf("deposit transaction blockhash %s is not live", blockhash))
	}
	address, err := ata(payer, s.mint, s.tokenProgram)
	if err != nil {
		return err
	}
	acc, _, err := s.getAccount(ctx, address, nil)
	if err != nil {
		return fail(CodeSettlementSimulation, fmt.Sprintf("payer token account %s is unavailable: %v", address, err))
	}
	if acc == nil || len(acc.data) < tokenAmountOffset+8 {
		return fail(CodeSettlementSimulation, fmt.Sprintf("payer token account %s is not a token account", address))
	}
	if balance := binary.LittleEndian.Uint64(acc.data[tokenAmountOffset:]); balance < depositAmount {
		return fail(CodeSettlementSimulation, fmt.Sprintf("payer token account %s holds %d, less than the %d deposit", address, balance, depositAmount))
	}
	return nil
}
