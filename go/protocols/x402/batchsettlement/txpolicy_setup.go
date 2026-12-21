package batchsettlement

import (
	"encoding/binary"
	"errors"
	"fmt"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// ValidatedTransaction is a validated client transaction: only the
// fee-payer slot is missing.
type ValidatedTransaction struct {
	Transaction *txv1.Transaction
	Payer       solana.PublicKey
}

func decodeSetup(transaction, label string) (*txv1.Transaction, error) {
	tx, err := txv1.DecodeBase64(transaction)
	if err != nil {
		return nil, setupErr("%s transaction could not be decoded: %v", label, err)
	}
	return tx, nil
}

func openAccountTable(payer solana.PublicKey, expected TransactionExpectations) ([]expectedAccount, error) {
	mint, err := configKey(expected.Config.Token, "channelConfig.token")
	if err != nil {
		return nil, err
	}
	authorizedSigner, err := configKey(expected.Config.PayerAuthorizer, "channelConfig.payerAuthorizer")
	if err != nil {
		return nil, err
	}
	payerToken, err := ata(payer, mint, expected.TokenProgram)
	if err != nil {
		return nil, err
	}
	channelToken, err := ata(expected.ChannelID, mint, expected.TokenProgram)
	if err != nil {
		return nil, err
	}
	eventAuthority, _, err := paymentchannels.FindEventAuthorityPDAForProgram(expected.ProgramID)
	if err != nil {
		return nil, err
	}
	return []expectedAccount{
		{payer, "payer"}, {expected.FeePayer, "rent_payer"}, {expected.FeePayer, "payee"}, {mint, "mint"},
		{authorizedSigner, "authorized_signer"}, {expected.ChannelID, "channel"}, {payerToken, "payer_token_account"},
		{channelToken, "channel_token_account"}, {expected.TokenProgram, "token_program"},
		{solana.SystemProgramID, "system_program"}, {solana.SysVarRentPubkey, "rent"},
		{solana.SPLAssociatedTokenAccountProgramID, "associated_token_program"},
		{eventAuthority, "event_authority"}, {expected.ProgramID, "self_program"},
	}, nil
}

func topUpAccountTable(payer solana.PublicKey, expected TransactionExpectations) ([]expectedAccount, error) {
	mint, err := configKey(expected.Config.Token, "channelConfig.token")
	if err != nil {
		return nil, err
	}
	payerToken, err := ata(payer, mint, expected.TokenProgram)
	if err != nil {
		return nil, err
	}
	channelToken, err := ata(expected.ChannelID, mint, expected.TokenProgram)
	if err != nil {
		return nil, err
	}
	return []expectedAccount{
		{payer, "payer"}, {expected.ChannelID, "channel"}, {payerToken, "payer_token_account"},
		{channelToken, "channel_token_account"}, {mint, "mint"}, {expected.TokenProgram, "token_program"},
	}, nil
}

// openArgs is the decoded open instruction data.
type openArgs struct {
	salt, deposit, openSlot uint64
	gracePeriod             uint32
	recipient               solana.PublicKey
	bps                     uint16
}

func decodeOpenArgs(data []byte) (openArgs, error) {
	want := openArgsPrefixBytes + 4 + distributionEntryBytes
	if len(data) != want {
		return openArgs{}, setupErr("open args must be exactly %d bytes for a single-recipient distribution, got %d", want, len(data))
	}
	args := openArgs{
		salt: binary.LittleEndian.Uint64(data[1:9]), deposit: binary.LittleEndian.Uint64(data[9:17]),
		gracePeriod: binary.LittleEndian.Uint32(data[17:21]), openSlot: binary.LittleEndian.Uint64(data[21:29]),
	}
	if count := binary.LittleEndian.Uint32(data[openArgsPrefixBytes:]); count != 1 {
		return args, setupErr("open distribution must have exactly one recipient, got %d", count)
	}
	entry := data[openArgsPrefixBytes+4:]
	args.recipient = solana.PublicKeyFromBytes(entry[:32])
	args.bps = binary.LittleEndian.Uint16(entry[32:34])
	return args, nil
}

func checkOpenArgs(ix txv1.Instruction, expected TransactionExpectations, depositAmount uint64, recentSlot *uint64) error {
	args, err := decodeOpenArgs(ix.Data)
	if err != nil {
		return err
	}
	wantSalt, err := expected.Config.SaltValue()
	if err != nil {
		return setupErr("channelConfig.salt: %v", err)
	}
	if args.salt != wantSalt {
		return setupErr("open salt %d does not match channelConfig.salt %d", args.salt, wantSalt)
	}
	if args.deposit != depositAmount {
		return setupErr("open deposit %d does not match deposit.amount %d", args.deposit, depositAmount)
	}
	if args.gracePeriod != expected.Config.WithdrawDelay {
		return fail(CodeWithdrawDelayMismatch, fmt.Sprintf("open grace_period %d does not match withdrawDelay %d",
			args.gracePeriod, expected.Config.WithdrawDelay))
	}
	if args.openSlot != expected.Config.OpenSlot {
		return setupErr("open open_slot %d does not match channelConfig.openSlot %d", args.openSlot, expected.Config.OpenSlot)
	}
	if !args.recipient.Equals(expected.Receiver) || args.bps != fullShareBps {
		return setupErr("open distribution must pay 100%% to %s, got %s at %d bps", expected.Receiver, args.recipient, args.bps)
	}
	if err := checkOpenPDA(args, expected); err != nil {
		return err
	}
	return checkOpenSlotWindow(args.openSlot, recentSlot)
}

func checkOpenPDA(args openArgs, expected TransactionExpectations) error {
	payer, err := configKey(expected.Config.Payer, "channelConfig.payer")
	if err != nil {
		return err
	}
	mint, err := configKey(expected.Config.Token, "channelConfig.token")
	if err != nil {
		return err
	}
	authorizedSigner, err := configKey(expected.Config.PayerAuthorizer, "channelConfig.payerAuthorizer")
	if err != nil {
		return err
	}
	derived, _, err := paymentchannels.FindChannelPDAForProgram(payer, expected.FeePayer, mint, authorizedSigner, args.salt, args.openSlot, expected.ProgramID)
	if err != nil {
		return setupErr("derive channel PDA: %v", err)
	}
	if !derived.Equals(expected.ChannelID) {
		return fail(CodeChannelIDMismatch, fmt.Sprintf("open channel %s is not the PDA derived from its own args (%s)", expected.ChannelID, derived))
	}
	return nil
}

// checkOpenSlotWindow bounds an open's open_slot to the program's freshness
// window around the current slot, when the current slot is known.
func checkOpenSlotWindow(openSlot uint64, recentSlot *uint64) error {
	if recentSlot == nil {
		return nil
	}
	if openSlot > *recentSlot {
		return setupErr("open open_slot %d is ahead of the current slot %d", openSlot, *recentSlot)
	}
	if *recentSlot-openSlot > OpenSlotWindow {
		return setupErr("open open_slot %d is outside the %d-slot window of the current slot %d", openSlot, OpenSlotWindow, *recentSlot)
	}
	return nil
}

func checkReceiverBinding(message *txv1.Message, expected TransactionExpectations) error {
	var bound []solana.PublicKey
	for _, ix := range message.Instructions {
		program, ok := message.ProgramID(ix)
		if !ok || !program.Equals(memoProgram) {
			continue
		}
		key, isBinding, err := parseReceiverBindingMemo(ix.Data)
		if err != nil {
			return err
		}
		if isBinding {
			bound = append(bound, key)
		}
	}
	if len(bound) != 1 {
		return setupErr("open transaction must carry exactly one receiver-binding Memo")
	}
	if !bound[0].Equals(expected.ReceiverAuthorizer) {
		return fail(CodeReceiverAuthorizerMismatch, fmt.Sprintf("open binds receiver authorizer %s, not extra.receiverAuthorizer %s",
			bound[0], expected.ReceiverAuthorizer))
	}
	return nil
}

// ValidateSetupTransaction validates a client-signed open or top_up
// transaction. The decoded instruction must fund exactly depositAmount;
// recentSlot, when known, bounds an open's open_slot to the program's
// freshness window.
func ValidateSetupTransaction(transaction string, form SetupForm, expected TransactionExpectations, depositAmount uint64, recentSlot *uint64) (ValidatedTransaction, error) {
	label := form.label()
	tx, err := decodeSetup(transaction, label)
	if err != nil {
		return ValidatedTransaction{}, err
	}
	payer, err := checkEnvelope(tx, expected, label)
	if err != nil {
		return ValidatedTransaction{}, err
	}
	policy := memoPolicy{kind: memoRequired, memo: expected.Memo}
	if form == SetupOpen {
		policy.kind = memoBinding
	}
	ix, err := scanChannelTxLayout(tx, expected.ProgramID, form.discriminator(), label, policy)
	if err != nil {
		return ValidatedTransaction{}, setupErr("%v", err)
	}
	if form == SetupOpen {
		err = checkOpen(tx, ix, payer, expected, depositAmount, recentSlot)
	} else {
		err = checkTopUp(tx, ix, payer, expected, depositAmount)
	}
	if err != nil {
		return ValidatedTransaction{}, err
	}
	return ValidatedTransaction{Transaction: tx, Payer: payer}, nil
}

func checkOpen(tx *txv1.Transaction, ix txv1.Instruction, payer solana.PublicKey, expected TransactionExpectations, depositAmount uint64, recentSlot *uint64) error {
	message := &tx.Message
	if err := checkReceiverBinding(message, expected); err != nil {
		return err
	}
	if len(ix.Accounts) != openAccountCount {
		return setupErr("open must have exactly %d accounts and no remaining accounts, got %d", openAccountCount, len(ix.Accounts))
	}
	table, err := openAccountTable(payer, expected)
	if err != nil {
		return err
	}
	if err := expectAccounts(message, ix, table, "open"); err != nil {
		return err
	}
	if err := checkOpenArgs(ix, expected, depositAmount, recentSlot); err != nil {
		return err
	}
	// Positions 2 (payee) and 4 (authorized_signer) are deliberately not
	// checked: message compilation unions their privileges with the
	// rent_payer and payer they coincide with.
	for _, entry := range []struct {
		position int
		role     string
	}{{0, "payer"}, {1, "rent_payer"}, {5, "channel"}, {6, "payer_token_account"}, {7, "channel_token_account"}} {
		if err := checkWritable(message, ix, entry.position, entry.role, "open"); err != nil {
			return err
		}
	}
	return nil
}

func checkTopUp(tx *txv1.Transaction, ix txv1.Instruction, payer solana.PublicKey, expected TransactionExpectations, depositAmount uint64) error {
	message := &tx.Message
	if len(ix.Accounts) != topUpAccountCount {
		return setupErr("top_up must have exactly %d accounts and no remaining accounts, got %d", topUpAccountCount, len(ix.Accounts))
	}
	table, err := topUpAccountTable(payer, expected)
	if err != nil {
		return err
	}
	if err := expectAccounts(message, ix, table, "top_up"); err != nil {
		return err
	}
	if len(ix.Data) != 9 {
		return setupErr("top_up args must be exactly 9 bytes, got %d", len(ix.Data))
	}
	if amount := binary.LittleEndian.Uint64(ix.Data[1:9]); amount != depositAmount {
		return setupErr("top_up amount %d does not match deposit.amount %d", amount, depositAmount)
	}
	for _, entry := range []struct {
		position int
		role     string
	}{{0, "payer"}, {1, "channel"}, {2, "payer_token_account"}, {3, "channel_token_account"}} {
		if err := checkWritable(message, ix, entry.position, entry.role, "top_up"); err != nil {
			return err
		}
	}
	return rejectFeePayerAccount(message, ix, expected.FeePayer, "top_up")
}

// asRefundErr re-codes a setup failure as a refund-transaction failure,
// keeping an unsupported-version refusal as it is.
func asRefundErr(err error) error {
	var coded *Error
	if errors.As(err, &coded) {
		if coded.Code == CodeUnsupportedTxVersion {
			return err
		}
		return fail(CodeRefundTransaction, coded.Detail)
	}
	return fail(CodeRefundTransaction, err.Error())
}

// ValidateRequestCloseTransaction validates a client-signed request_close:
// nothing but the close (plus the allowlisted prefix and suffix) may ride along.
func ValidateRequestCloseTransaction(transaction string, expected TransactionExpectations) (ValidatedTransaction, error) {
	const label = "request_close"
	tx, err := decodeSetup(transaction, label)
	if err != nil {
		return ValidatedTransaction{}, asRefundErr(err)
	}
	payer, err := checkEnvelope(tx, expected, label)
	if err != nil {
		return ValidatedTransaction{}, asRefundErr(err)
	}
	ix, err := scanChannelTxLayout(tx, expected.ProgramID, requestCloseDiscriminator, label, memoPolicy{kind: memoRequired, memo: expected.Memo})
	if err != nil {
		return ValidatedTransaction{}, asRefundErr(err)
	}
	message := &tx.Message
	if len(ix.Accounts) != 2 {
		return ValidatedTransaction{}, fail(CodeRefundTransaction, fmt.Sprintf("request_close must have exactly 2 accounts, got %d", len(ix.Accounts)))
	}
	if err := expectAccounts(message, ix, []expectedAccount{{payer, "payer"}, {expected.ChannelID, "channel"}}, label); err != nil {
		return ValidatedTransaction{}, asRefundErr(err)
	}
	if len(ix.Data) != 1 {
		return ValidatedTransaction{}, fail(CodeRefundTransaction, fmt.Sprintf("request_close takes no arguments, got %d data bytes", len(ix.Data)))
	}
	if err := checkWritable(message, ix, 1, "channel", label); err != nil {
		return ValidatedTransaction{}, asRefundErr(err)
	}
	if err := rejectFeePayerAccount(message, ix, expected.FeePayer, label); err != nil {
		return ValidatedTransaction{}, asRefundErr(err)
	}
	return ValidatedTransaction{Transaction: tx, Payer: payer}, nil
}
