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
	// channelAccountV1SizeBytes is the V1 account, also the base layout a
	// hooked V2 account opens with.
	channelAccountV1SizeBytes = paymentchannels.ChannelAccountV1Size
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
		channel, err := server.readChannelAccount(ctx, rpcClient, payload.ChannelID, validated.Params.ProgramID, 0)
		if err == nil {
			err = matchOpenedChannel(channel, validated.Params, server.distributionHash())
		}
		if err != nil && broadcastErr != nil {
			// Wrap both: the broadcast failure is the cause, the channel
			// read says why it could not be recovered as already landed.
			return fmt.Errorf("broadcast open transaction: %w (confirmed channel: %w)", broadcastErr, err)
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
		channel, err := server.readChannelAccount(ctx, rpcClient, payload.ChannelID, server.channelProgram(), status.Slot)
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
	if err := broadcastSessionTransaction(ctx, rpcClient, tx, label); err != nil {
		return err
	}
	_, err := waitForStatus(ctx, rpcClient, tx.Signatures[0], rpc.ConfirmationStatusConfirmed, label)
	return err
}

// broadcastSessionTransaction sends a fully signed transaction. A send error
// is not authoritative: the retry of a transaction that landed after its
// first request ended (for example during a top-up's finalized wait) is
// refused at preflight as already processed, so the status of this exact
// signature decides whether to carry on.
func broadcastSessionTransaction(ctx context.Context, rpcClient solanatx.RPCClient, tx *txv1.Transaction, label string) error {
	signature := tx.Signatures[0]
	if sendErr := sendSessionTransaction(ctx, rpcClient, tx); sendErr != nil {
		landed, err := signatureLanded(ctx, rpcClient, signature)
		if err != nil {
			return fmt.Errorf("send %s transaction: %w (status of %s: %w)", label, sendErr, signature, err)
		}
		if !landed {
			return fmt.Errorf("send %s transaction: %w", label, sendErr)
		}
	}
	return nil
}

// signatureLanded reports whether signature executed successfully and
// reached confirmed or finalized commitment.
func signatureLanded(ctx context.Context, rpcClient solanatx.RPCClient, signature solana.Signature) (bool, error) {
	out, err := rpcClient.GetSignatureStatuses(ctx, true, signature)
	if err != nil {
		return false, err
	}
	if out == nil || len(out.Value) == 0 || out.Value[0] == nil {
		return false, nil
	}
	status := out.Value[0]
	if status.Err != nil {
		return false, nil
	}
	return status.ConfirmationStatus == rpc.ConfirmationStatusConfirmed ||
		status.ConfirmationStatus == rpc.ConfirmationStatusFinalized, nil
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

func (s *SessionServer) distributionHash() [32]byte {
	return sessionDistributionHash(s.config.Splits)
}

// readChannelAccount reads and decodes the channel account owned by
// programID, from a node at or past minSlot, in the configured channel
// profile: a hooked V2 account must also commit exactly the configured hook
// policy with an idle guard. A client can pre-open the challenged address
// with another policy; the challenged open then fails to broadcast while
// the existing account matches every V1 field.
func (s *SessionServer) readChannelAccount(ctx context.Context, rpcClient solanatx.RPCClient, channelID string, programID solana.PublicKey, minSlot uint64) (pcgen.Channel, error) {
	deployment, err := s.deployment()
	if err != nil {
		return pcgen.Channel{}, err
	}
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
	if err := checkChannelProfile(data, deployment, s.config.ChannelHooks); err != nil {
		return pcgen.Channel{}, err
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

// checkChannelProfile requires the account bytes to be the configured
// profile: the V1 size and version byte, or a V2 account committing exactly
// the configured hooks. Account bytes never select the ABI.
func checkChannelProfile(data []byte, deployment paymentchannels.Deployment, hooks *paymentchannels.ChannelHooks) error {
	if deployment.Version() != paymentchannels.ChannelVersion2 {
		if len(data) != channelAccountV1SizeBytes || data[1] != paymentchannels.ChannelVersion1 {
			return fmt.Errorf("confirmed channel account is not a V1 channel (%d bytes)", len(data))
		}
		return nil
	}
	if hooks == nil {
		return fmt.Errorf("invalid session config: channelVersion 2 requires channelHooks")
	}
	committed, err := paymentchannels.DecodeChannelHooks(data, deployment.ProgramID())
	if err != nil {
		return fmt.Errorf("confirmed channel account: %w", err)
	}
	same, err := paymentchannels.SameHooks(committed, *hooks)
	if err != nil {
		return err
	}
	if !same {
		return fmt.Errorf("confirmed channel hooks do not match the advertised policy")
	}
	return nil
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
