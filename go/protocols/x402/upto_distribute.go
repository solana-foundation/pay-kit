package x402

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

const (
	refundReadTimeout = 10 * time.Second
	// distributeTimeout bounds one channel of a DistributeSealed pass: the
	// reads, and then all of uptoSettleWindow.
	distributeTimeout = 2 * time.Minute

	// Borsh layout of pcgen.Channel.
	channelAccountBytes    = 256
	channelStatusOffset    = 3
	channelPayeeOffset     = 120
	channelRentPayerOffset = 216
)

// sealedChannelRPC is what DistributeSealed needs beyond solanatx.RPCClient;
// *rpc.Client provides it.
type sealedChannelRPC interface {
	GetProgramAccountsWithOpts(context.Context, solana.PublicKey, *rpc.GetProgramAccountsOpts) (rpc.GetProgramAccountsResult, error)
	GetBlocksWithLimit(ctx context.Context, startSlot, limit uint64, commitment rpc.CommitmentType) (*rpc.BlocksResult, error)
	GetBlockTime(ctx context.Context, slot uint64) (*solana.UnixTimeSeconds, error)
}

// refundBlocked says why the payer's token account cannot take the refund a
// channel sealed at settled owes it, or "" when it can or nothing is due. The
// program would send such a refund to the treasury. The account is never
// created here: the payer could farm the fee payer's rent.
func (u *X402Upto) refundBlocked(ctx context.Context, open *UptoVerifiedOpen, settled uint64) (string, error) {
	if settled >= open.Deposit {
		return "", nil
	}
	return u.accountBlocked(ctx, open.Payer, open)
}

const accountMissing = "does not exist"

// accountBlocked says why owner's token account cannot take a payout of open,
// or "" when it can.
func (u *X402Upto) accountBlocked(ctx context.Context, owner solana.PublicKey, open *UptoVerifiedOpen) (string, error) {
	ata, _, err := solana.FindAssociatedTokenAddressWithProgram(owner, open.Mint, open.TokenProgram)
	if err != nil {
		return "", fmt.Errorf("derive token account of %s: %w", owner, err)
	}
	ctx, cancel := context.WithTimeout(ctx, refundReadTimeout)
	defer cancel()
	info, err := u.rpc.GetAccountInfoWithOpts(ctx, ata, &rpc.GetAccountInfoOpts{Commitment: rpc.CommitmentConfirmed, Encoding: solana.EncodingBase64})
	if errors.Is(err, rpc.ErrNotFound) || (err == nil && (info == nil || info.Value == nil)) {
		return accountMissing, nil
	}
	if err != nil {
		return "", fmt.Errorf("token account %s read failed: %w", ata, err)
	}
	return unusableTokenAccount(info.Value, owner, open.Mint, open.TokenProgram), nil
}

// DistributeSealed pays out the channels SettleActual sealed without
// distributing and returns the confirmed signatures. Run it periodically.
//
// The channels are found on chain, so nothing is lost on a restart. Each is
// distributed once the payer's token account can take its refund or the payer
// withdrew it, and at the latest when the withdraw delay has passed since the
// open: the refund then goes to the treasury, so a payer cannot hold back the
// payout. While the recipient's own account cannot take its share the channel
// waits regardless. A channel that fails is logged and left for the next pass.
func (u *X402Upto) DistributeSealed(ctx context.Context) ([]string, error) {
	chain, ok := u.rpc.(sealedChannelRPC)
	if !ok {
		return nil, errors.New("the RPC client cannot look up sealed channels")
	}
	programID, err := solana.PublicKeyFromBase58(firstNonEmpty(u.cfg.ChannelProgram, paymentchannels.ProgramID))
	if err != nil {
		return nil, fmt.Errorf("invalid channel program: %w", err)
	}
	accounts, err := chain.GetProgramAccountsWithOpts(ctx, programID, &rpc.GetProgramAccountsOpts{
		Commitment: rpc.CommitmentConfirmed, Encoding: solana.EncodingBase64,
		Filters: []rpc.RPCFilter{
			{DataSize: channelAccountBytes},
			{Memcmp: &rpc.RPCFilterMemcmp{Offset: channelStatusOffset, Bytes: solana.Base58{byte(pcgen.ChannelStatus_Sealed)}}},
			{Memcmp: &rpc.RPCFilterMemcmp{Offset: channelPayeeOffset, Bytes: u.feePayer.Bytes()}},
			{Memcmp: &rpc.RPCFilterMemcmp{Offset: channelRentPayerOffset, Bytes: u.feePayer.Bytes()}},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("sealed channel lookup failed: %w", err)
	}
	u.forgetWaiting(accounts)
	var signatures []string
	for _, entry := range accounts {
		if err := ctx.Err(); err != nil {
			return signatures, err
		}
		channel, open := u.ownSealedChannel(entry, programID)
		if open == nil {
			continue
		}
		signature, err := u.distributeChannel(ctx, chain, channel, open)
		if err != nil {
			slog.Warn("x402 upto: deferred distribute failed", "channel", open.ChannelID, "error", err)
		} else if !signature.IsZero() {
			signatures = append(signatures, signature.String())
		}
	}
	return signatures, nil
}

// ownSealedChannel decodes a listed account; nil unless it is a sealed channel
// this engine opened.
func (u *X402Upto) ownSealedChannel(entry *rpc.KeyedAccount, programID solana.PublicKey) (*pcgen.Channel, *UptoVerifiedOpen) {
	if entry == nil || entry.Account == nil || entry.Account.Data == nil {
		return nil, nil
	}
	channel := new(pcgen.Channel)
	if err := channel.UnmarshalWithDecoder(bin.NewBorshDecoder(entry.Account.Data.GetBinary())); err != nil {
		return nil, nil
	}
	distribution, err := u.distribution()
	if err != nil {
		return nil, nil
	}
	label := u.cfg.Network.MintsLabel()
	if channel.Status != uint8(pcgen.ChannelStatus_Sealed) || !channel.Payee.Equals(u.feePayer) || !channel.RentPayer.Equals(u.feePayer) ||
		!channel.AuthorizedSigner.Equals(u.receiverAuthorizer) ||
		channel.DistributionHash != DistributionHash(distribution) || channel.Mint.String() != paycore.ResolveMint(u.cfg.Currency, label) {
		return nil, nil
	}
	address, _, err := paymentchannels.FindChannelPDAForProgram(channel.Payer, channel.Payee, channel.Mint, channel.AuthorizedSigner, channel.Salt, channel.OpenSlot, programID)
	if err != nil || !address.Equals(entry.Pubkey) {
		return nil, nil
	}
	tokenProgram, err := solana.PublicKeyFromBase58(firstNonEmpty(u.cfg.TokenProgram, paycore.DefaultTokenProgramForCurrency(u.cfg.Currency, label)))
	if err != nil {
		return nil, nil
	}
	return channel, &UptoVerifiedOpen{
		ChannelID: address, Payer: channel.Payer, Payee: channel.Payee, RentPayer: channel.RentPayer, Mint: channel.Mint,
		TokenProgram: tokenProgram, ProgramID: programID, Distribution: distribution, Deposit: channel.Deposit,
	}
}

// distributeChannel distributes one sealed channel, or returns the zero
// signature while its refund has to wait.
func (u *X402Upto) distributeChannel(ctx context.Context, chain sealedChannelRPC, channel *pcgen.Channel, open *UptoVerifiedOpen) (solana.Signature, error) {
	ctx, cancel := context.WithTimeout(ctx, distributeTimeout)
	defer cancel()
	if channel.Settlement.Settled > 0 {
		for _, share := range open.Distribution {
			blocked, err := u.accountBlocked(ctx, share.Recipient, open)
			if err != nil {
				return solana.Signature{}, err
			}
			// The payout creates the fee payer's own account.
			if blocked != "" && !(blocked == accountMissing && share.Recipient.Equals(u.feePayer)) {
				return solana.Signature{}, fmt.Errorf("token account of recipient %s %s", share.Recipient, blocked)
			}
		}
	}
	if channel.PayerWithdrawnAt == 0 {
		blocked, err := u.refundBlocked(ctx, open, channel.Settlement.Settled)
		if err != nil {
			return solana.Signature{}, err
		}
		if blocked != "" {
			delay := time.Duration(channel.GracePeriod) * time.Second
			if time.Since(u.waitingSince(open.ChannelID)) < delay {
				openedAt, err := firstBlockTime(ctx, chain, channel.OpenSlot)
				if err != nil {
					return solana.Signature{}, err
				}
				if until := openedAt.Add(delay); time.Now().Before(until) {
					slog.Info("x402 upto: payer refund account still unusable; payout deferred",
						"channel", open.ChannelID, "reason", blocked, "until", until)
					return solana.Signature{}, nil
				}
			}
			slog.Warn("x402 upto: payer refund account still unusable past the withdraw delay; distributing, the refund goes to the treasury",
				"channel", open.ChannelID, "payer", open.Payer, "refund", open.Deposit-channel.Settlement.Settled, "reason", blocked)
		}
	}
	instructions, err := u.distributeInstructions(open)
	if err != nil {
		return solana.Signature{}, err
	}
	tx, err := u.signSettlement(ctx, instructions)
	if err != nil {
		return solana.Signature{}, err
	}
	landed, err := u.submitSettlement(ctx, tx)
	if err != nil {
		return solana.Signature{}, err
	}
	if !landed {
		// It may still land. The next pass looks again, and the program
		// refuses a second distribute of the same channel.
		return solana.Signature{}, fmt.Errorf("outcome of transaction %s is unknown", tx.Signatures[0])
	}
	u.mu.Lock()
	delete(u.waiting, open.ChannelID)
	u.mu.Unlock()
	return tx.Signatures[0], nil
}

// forgetWaiting drops channels that are no longer sealed: another worker, or a
// payout whose outcome stayed unknown, distributed them.
func (u *X402Upto) forgetWaiting(sealed rpc.GetProgramAccountsResult) {
	listed := make(map[solana.PublicKey]struct{}, len(sealed))
	for _, entry := range sealed {
		if entry != nil {
			listed[entry.Pubkey] = struct{}{}
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	for channel := range u.waiting {
		if _, ok := listed[channel]; !ok {
			delete(u.waiting, channel)
		}
	}
}

// waitingSince is when this engine first saw the channel waiting for its
// payer. The open came before it, so it bounds the wait on a node that has
// pruned the open's blocks, where firstBlockTime keeps moving.
func (u *X402Upto) waitingSince(channel solana.PublicKey) time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	since, ok := u.waiting[channel]
	if !ok {
		since = time.Now()
		u.waiting[channel] = since
	}
	return since
}

// firstBlockTime is the time of the first block the node has from slot on: a
// slot can be skipped or pruned, and a later block only lengthens the wait.
// The program records no seal time, so the open's stands in for it.
func firstBlockTime(ctx context.Context, chain sealedChannelRPC, slot uint64) (time.Time, error) {
	blocks, err := chain.GetBlocksWithLimit(ctx, slot, 1, rpc.CommitmentConfirmed)
	if err != nil {
		return time.Time{}, fmt.Errorf("open block lookup failed: %w", err)
	}
	if blocks == nil || len(*blocks) == 0 {
		return time.Time{}, fmt.Errorf("no block from open slot %d on", slot)
	}
	at, err := chain.GetBlockTime(ctx, (*blocks)[0])
	if err != nil {
		return time.Time{}, fmt.Errorf("open block time read failed: %w", err)
	}
	if at == nil {
		return time.Time{}, fmt.Errorf("no block time for slot %d", (*blocks)[0])
	}
	return at.Time(), nil
}
