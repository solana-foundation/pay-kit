package batchsettlement

import (
	"context"
	"fmt"
	"strings"
	"time"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

const (
	confirmationTimeout      = 60 * time.Second
	confirmationPollInterval = 400 * time.Millisecond
)

// FinishCommit broadcasts any carried setup transaction, then advances the
// watermark and stores the response in one store transition. It needs the
// reservation VerifyAndReservePayment took, is safe to retry, and frees the
// channel's in-flight slot.
func (s *Server) FinishCommit(ctx context.Context, outcome *Outcome) (SettlementResponse, error) {
	defer outcome.Release()
	if outcome.reservation == nil {
		return SettlementResponse{}, fail(CodePayloadType, "payment was not reserved; only a reserved authorization commits")
	}
	token, voucher := *outcome.reservation, outcome.Payload.Voucher
	if voucher == nil {
		return SettlementResponse{}, fail(CodePayloadType, "payload carries no voucher")
	}
	var transaction, amount string
	var confirmed *pcgen.Channel
	if deposit := outcome.Payload.Deposit; outcome.Payload.Type == PayloadDeposit && deposit != nil {
		signature, err := s.broadcastClientTransaction(ctx, deposit.Transaction)
		if err != nil {
			return SettlementResponse{}, err
		}
		if confirmed, err = s.fetchChannel(ctx, solana.MustPublicKeyFromBase58(outcome.ChannelID)); err != nil {
			return SettlementResponse{}, err
		}
		if err := s.checkChannelBindings(confirmed, outcome.Payload.ChannelConfig, outcome.MaxClaimable); err != nil {
			return SettlementResponse{}, err
		}
		transaction, amount = signature.String(), deposit.Amount
	}
	now, binding := s.clock(), s.Binding()
	var stored *SettlementResponse
	_, err := s.store.Update(ctx, outcome.ChannelID, func(record *ChannelRecord) (*ChannelRecord, error) {
		if record == nil {
			return nil, errChannelNotFound
		}
		if confirmed != nil {
			s.adoptConfirmedSetup(record, confirmed, outcome.DepositSignature, now)
		}
		if err := record.checkBindingComplete(binding); err != nil {
			return nil, err
		}
		record.LastActivityAtSeconds = now
		committed, err := record.commitAuthorization(token, voucher.Signature, voucher.ExpiresAt)
		if err != nil || !committed {
			return record, err
		}
		response := s.acceptedResponse(outcome, voucher.ChannelID+":"+voucher.MaxClaimableAmount, transaction, amount, record)
		record.Committed[len(record.Committed)-1].Response = &response
		stored = &response
		return record, nil
	})
	if err != nil {
		return SettlementResponse{}, fmt.Errorf("store error: %w", err)
	}
	if stored != nil {
		return *stored, nil
	}
	replay, err := s.replayResponse(ctx, outcome)
	if err != nil {
		return SettlementResponse{}, err
	}
	return *replay, nil
}

// adoptConfirmedSetup folds a confirmed open or top-up into the record.
func (s *Server) adoptConfirmedSetup(record *ChannelRecord, confirmed *pcgen.Channel, depositSignature *string, now int64) {
	record.Deposit = max(record.Deposit, confirmed.Deposit)
	record.SettledOnChain = max(record.SettledOnChain, confirmed.Settlement.Settled)
	record.DistributedOnChain = max(record.DistributedOnChain, confirmed.Settlement.PayoutWatermark)
	openSlot, grace := confirmed.OpenSlot, confirmed.GracePeriod
	record.OpenSlot, record.GracePeriodSeconds = &openSlot, &grace
	record.RentPayer = s.feePayer.String()
	record.recordObservation(LifecycleOpen, nil, nil, now)
	record.PendingSetup = nil
	if depositSignature == nil {
		return
	}
	for _, processed := range record.ProcessedTopUpSigs {
		if processed == *depositSignature {
			return
		}
	}
	record.ProcessedTopUpSigs = append(record.ProcessedTopUpSigs, *depositSignature)
}

// broadcastClientTransaction co-signs a validated client transaction as fee
// payer, simulates, sends and confirms it. A transaction that already
// landed (a retried commit) is reported as such.
func (s *Server) broadcastClientTransaction(ctx context.Context, encoded string) (solana.Signature, error) {
	tx, err := decodeSetup(encoded, "setup")
	if err != nil {
		return solana.Signature{}, err
	}
	if keys := tx.Message.AccountKeys; len(keys) == 0 || !keys[0].Equals(s.feePayer) {
		return solana.Signature{}, fmt.Errorf("setup transaction fee payer must be the advertised fee payer %s", s.feePayer)
	}
	feePayerSignature, err := s.cfg.FeePayerSigner.Sign(tx.Message.SignedBytes())
	if err != nil {
		return solana.Signature{}, fmt.Errorf("fee payer signing failed: %w", err)
	}
	signed, err := tx.WithSignature(0, feePayerSignature)
	if err != nil {
		return solana.Signature{}, err
	}
	if landed, err := s.signatureLanded(ctx, feePayerSignature); err != nil || landed {
		return feePayerSignature, err
	}
	if err := s.simulate(ctx, signed.Bytes(), feePayerSignature); err != nil {
		return solana.Signature{}, err
	}
	sendCtx, cancel := rpcContext(ctx)
	_, sendErr := s.rpc.SendRawTransactionWithOpts(sendCtx, signed.Bytes(), rpc.TransactionOpts{
		SkipPreflight: true, PreflightCommitment: rpc.CommitmentConfirmed,
	})
	cancel()
	if err := s.awaitConfirmation(ctx, feePayerSignature); err != nil {
		if sendErr != nil {
			// Wrap both: a transaction that landed and failed carries its
			// coded settlement error, which CodeOf must still find.
			return solana.Signature{}, fmt.Errorf("broadcast failed: %w (confirmation: %w)", sendErr, err)
		}
		return solana.Signature{}, err
	}
	return feePayerSignature, nil
}

func (s *Server) simulate(ctx context.Context, wire []byte, signature solana.Signature) error {
	ctx, cancel := rpcContext(ctx)
	defer cancel()
	result, err := s.rpc.SimulateRawTransactionWithOpts(ctx, wire, &rpc.SimulateTransactionOpts{SigVerify: true, Commitment: rpc.CommitmentConfirmed})
	if err != nil {
		return fmt.Errorf("simulation request failed: %w", err)
	}
	if result == nil || result.Value == nil || result.Value.Err == nil {
		return nil
	}
	if landed, err := s.signatureLanded(ctx, signature); err != nil || landed {
		return err
	}
	return fail(CodeSettlementSimulation, fmt.Sprintf("simulation failed: %v; program logs: %s", result.Value.Err, strings.Join(result.Value.Logs, " | ")))
}

// signatureLanded reports whether a signature is confirmed. A transaction
// that landed and failed is a definite refusal.
func (s *Server) signatureLanded(ctx context.Context, signature solana.Signature) (bool, error) {
	ctx, cancel := rpcContext(ctx)
	defer cancel()
	statuses, err := s.rpc.GetSignatureStatuses(ctx, true, signature)
	if err != nil || statuses == nil || len(statuses.Value) == 0 || statuses.Value[0] == nil {
		return false, nil
	}
	status := statuses.Value[0]
	if status.Err != nil {
		return false, fail(CodeSettlementSimulation, fmt.Sprintf("deposit transaction landed but failed: %v", status.Err))
	}
	return status.ConfirmationStatus == rpc.ConfirmationStatusConfirmed || status.ConfirmationStatus == rpc.ConfirmationStatusFinalized, nil
}

func (s *Server) awaitConfirmation(ctx context.Context, signature solana.Signature) error {
	ctx, cancel := context.WithTimeout(ctx, confirmationTimeout)
	defer cancel()
	ticker := time.NewTicker(confirmationPollInterval)
	defer ticker.Stop()
	for {
		landed, err := s.signatureLanded(ctx, signature)
		if err != nil || landed {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("transaction %s was not confirmed: %w", signature, ctx.Err())
		case <-ticker.C:
		}
	}
}
