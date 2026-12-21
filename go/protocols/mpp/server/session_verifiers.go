package server

// RPC-backed session verifiers: broadcast the verified (and, when sponsored,
// co-signed) open or top-up, confirm it, then compare the confirmed channel
// account. A broadcast error is not authoritative on its own: a retry of an
// open whose first submission landed dies at preflight, so the confirmed
// channel account decides, and only a full field match counts as success.

import (
	"context"
	"fmt"
	"time"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

const (
	// channelAccountDiscriminator is the IDL's explicit channel account
	// discriminator.
	channelAccountDiscriminator = 1
	// channelAccountV1SizeBytes and channelAccountV2SizeBytes are the V1
	// account and the hooked V2 account sizes; V2 opens with the same
	// 256-byte base layout.
	channelAccountV1SizeBytes = 256
	channelAccountV2SizeBytes = 1121
	// confirmationTimeout bounds how long a verifier waits for a broadcast.
	confirmationTimeout = 30 * time.Second
)

// NewOpenTxVerifier returns the open verifier to install on
// SessionConfig.VerifyOpenTx (the server must be the one it verifies for).
func NewOpenTxVerifier(server *SessionServer, rpcClient solanatx.RPCClient) SessionOpenTxVerifier {
	return func(ctx context.Context, payload *intents.OpenPayload, open SessionOpenContext) error {
		if rpcClient == nil {
			return fmt.Errorf("open verification requires an RPC client")
		}
		validated, err := server.ValidateOpenRequest(payload, open)
		if err != nil {
			return err
		}
		tx, err := server.PrepareOpenTransaction(payload, validated.Params, open.RecentBlockhash)
		if err != nil {
			return err
		}
		broadcastErr := broadcastAndConfirm(ctx, rpcClient, tx.Wire(), "open")
		channel, err := readChannelAccount(ctx, rpcClient, payload.ChannelID, validated.Params.ProgramID, 0, server.channelAccountSize())
		if err == nil {
			err = matchOpenedChannel(channel, validated.Params, server.distributionHash())
		}
		if err != nil && broadcastErr != nil {
			return fmt.Errorf("broadcast open transaction: %w (confirmed channel: %v)", broadcastErr, err)
		}
		return err
	}
}

// NewTopUpTxVerifier returns the top-up verifier to install on
// SessionConfig.VerifyTopUpTx: it credits only a finalized top-up whose
// channel account, read at or after its slot, reflects the deposit.
func NewTopUpTxVerifier(server *SessionServer, rpcClient solanatx.RPCClient) SessionTopUpTxVerifier {
	return func(ctx context.Context, payload *intents.TopUpPayload) error {
		if rpcClient == nil {
			return fmt.Errorf("top-up verification requires an RPC client")
		}
		state, amount, err := server.TopUpChannel(ctx, payload)
		if err != nil {
			return err
		}
		tx, err := server.PrepareTopUpTransaction(payload, state, amount)
		if err != nil {
			return err
		}
		if err := broadcastAndConfirm(ctx, rpcClient, tx.Wire(), "top-up"); err != nil {
			return err
		}
		status, err := waitForStatus(ctx, rpcClient, tx.Tx.Signatures[0], rpc.ConfirmationStatusFinalized, "top-up")
		if err != nil {
			return err
		}
		channel, err := readChannelAccount(ctx, rpcClient, payload.ChannelID, server.channelProgram(), status.Slot, server.channelAccountSize())
		if err != nil {
			return err
		}
		if channel.Deposit < state.Deposit+amount {
			return fmt.Errorf("channel account deposit does not reflect the confirmed top-up")
		}
		return nil
	}
}

// broadcastAndConfirm sends a fully signed transaction and waits for
// confirmed commitment.
func broadcastAndConfirm(ctx context.Context, rpcClient solanatx.RPCClient, tx *txv1.Transaction, label string) error {
	if err := sendSessionTransaction(ctx, rpcClient, tx); err != nil {
		return fmt.Errorf("send %s transaction: %w", label, err)
	}
	_, err := waitForStatus(ctx, rpcClient, tx.Signatures[0], rpc.ConfirmationStatusConfirmed, label)
	return err
}

// waitForStatus polls getSignatureStatuses until signature reaches level,
// fails on-chain, or confirmationTimeout elapses.
func waitForStatus(ctx context.Context, rpcClient solanatx.RPCClient, signature solana.Signature, level rpc.ConfirmationStatusType, label string) (*rpc.SignatureStatusesResult, error) {
	ctx, cancel := context.WithTimeout(ctx, confirmationTimeout)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		out, err := rpcClient.GetSignatureStatuses(ctx, true, signature)
		if err == nil && out != nil && len(out.Value) > 0 && out.Value[0] != nil {
			status := out.Value[0]
			if status.Err != nil {
				return nil, fmt.Errorf("%s tx %s failed on-chain: %v", label, signature, status.Err)
			}
			if status.ConfirmationStatus == rpc.ConfirmationStatusFinalized ||
				(level == rpc.ConfirmationStatusConfirmed && status.ConfirmationStatus == rpc.ConfirmationStatusConfirmed) {
				return status, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%s tx %s not %s: %w", label, signature, level, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (s *SessionServer) channelAccountSize() int {
	if s.config.ChannelVersion != nil && *s.config.ChannelVersion == paymentchannels.ChannelVersion2 {
		return channelAccountV2SizeBytes
	}
	return channelAccountV1SizeBytes
}

func (s *SessionServer) distributionHash() [32]byte {
	return sessionDistributionHash(s.config.Splits)
}

// readChannelAccount reads and decodes the channel account owned by
// programID, from a node at or past minSlot.
func readChannelAccount(ctx context.Context, rpcClient solanatx.RPCClient, channelID string, programID solana.PublicKey, minSlot uint64, size int) (pcgen.Channel, error) {
	address, err := solana.PublicKeyFromBase58(channelID)
	if err != nil {
		return pcgen.Channel{}, fmt.Errorf("invalid channel address: %w", err)
	}
	opts := &rpc.GetAccountInfoOpts{Commitment: rpc.CommitmentConfirmed, Encoding: solana.EncodingBase64}
	if minSlot > 0 {
		opts.Commitment, opts.MinContextSlot = rpc.CommitmentFinalized, &minSlot
	}
	info, err := rpcClient.GetAccountInfoWithOpts(ctx, address, opts)
	if err != nil {
		return pcgen.Channel{}, fmt.Errorf("read confirmed channel: %w", err)
	}
	if info == nil || info.Value == nil || info.Value.Data == nil {
		return pcgen.Channel{}, fmt.Errorf("confirmed channel account is missing")
	}
	if !info.Value.Owner.Equals(programID) || info.Value.Executable {
		return pcgen.Channel{}, fmt.Errorf("confirmed channel account has invalid program ownership")
	}
	data := info.Value.Data.GetBinary()
	if len(data) != size {
		return pcgen.Channel{}, fmt.Errorf("confirmed channel account has unexpected size %d", len(data))
	}
	var channel pcgen.Channel
	if err := channel.UnmarshalWithDecoder(bin.NewBorshDecoder(data[:channelAccountV1SizeBytes])); err != nil {
		return pcgen.Channel{}, fmt.Errorf("decode confirmed channel: %w", err)
	}
	if channel.Discriminator != channelAccountDiscriminator {
		return pcgen.Channel{}, fmt.Errorf("confirmed channel account has an unsupported discriminator")
	}
	if channel.Status != uint8(pcgen.ChannelStatus_Open) || channel.ClosureStartedAt != 0 {
		return pcgen.Channel{}, fmt.Errorf("channel is not open after transaction confirmation")
	}
	return channel, nil
}

// matchOpenedChannel requires the confirmed account to be exactly the open
// the server verified, including the distribution the PDA seeds omit.
func matchOpenedChannel(channel pcgen.Channel, params paymentchannels.OpenChannelParams, distribution [32]byte) error {
	matches := channel.Payer.Equals(params.Payer) && channel.RentPayer.Equals(params.RentPayer) &&
		channel.Payee.Equals(params.Payee) && channel.Mint.Equals(params.Mint) &&
		channel.AuthorizedSigner.Equals(params.AuthorizedSigner) && channel.Salt == params.Salt &&
		channel.OpenSlot == params.OpenSlot && channel.Deposit == params.Deposit &&
		channel.GracePeriod == params.GracePeriod && channel.DistributionHash == distribution &&
		channel.Settlement.Settled == 0 && channel.PayerWithdrawnAt == 0
	if !matches {
		return fmt.Errorf("confirmed channel account does not match the verified open")
	}
	return nil
}
