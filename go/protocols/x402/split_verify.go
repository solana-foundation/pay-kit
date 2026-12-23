package x402

import (
	"bytes"
	"fmt"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
)

// verifySplitLayout checks the ordered suffix a split payment carries after
// the guards and the version-0 budget (scheme_exact_svm.md §5.3): idempotent
// ATA creations, only for legs flagged ataCreationRequired and funded by the
// sponsor; then one transfer per leg in leg order, all under one authority,
// the primary for at least its remainder and each split for exactly its
// amount; then Memo instructions only. It returns how many instructions of
// the suffix the creations and transfers consumed.
func verifySplitLayout(keys solana.PublicKeySlice, ixs []solana.CompiledInstruction, req TransferRequirements) (int, error) {
	offset := 0
	created := make(map[solana.PublicKey]bool, len(req.Legs))
	for _, ix := range ixs {
		program, err := programIDForIx(ix, keys)
		if err != nil {
			return 0, fail(ReasonSplitATACreationUnauthorized)
		}
		if !program.Equals(solana.SPLAssociatedTokenAccountProgramID) {
			break
		}
		owner, err := verifySplitATA(keys, ix, req)
		if err != nil {
			return 0, err
		}
		if created[owner] {
			return 0, VerifyFail(ReasonSplitATACreationUnauthorized, "an ATA is created twice")
		}
		created[owner] = true
		offset++
	}
	var authority *solana.PublicKey
	for index, leg := range req.Legs {
		if offset >= len(ixs) {
			return 0, VerifyFail(ReasonSplitLegUnmatched, fmt.Sprintf("no transfer for leg %d", index))
		}
		transfer, err := verifyLeg(keys, ixs[offset], req, leg, index == 0)
		if err != nil {
			return 0, err
		}
		if authority != nil && !authority.Equals(transfer.authority) {
			return 0, VerifyFail(ReasonSplitAuthorityMismatch, "payment transfers must share one funding authority")
		}
		authority = &transfer.authority
		offset++
	}
	for _, ix := range ixs[offset:] {
		program, err := programIDForIx(ix, keys)
		if err != nil || program.String() != paycore.MemoProgram {
			return 0, VerifyFail(ReasonSplitUnexpectedTransfer, "only Memo instructions may follow the payment legs")
		}
		if err := verifyFeePayerIsolation([]solana.CompiledInstruction{ix}, keys, req.FeePayer); err != nil {
			return 0, err
		}
	}
	return offset, nil
}

// verifyLeg checks one leg's transfer. A transfer that pays the wrong
// recipient, mint or program does not match the leg; an underpayment or a
// fee-payer authority keeps its own reason.
func verifyLeg(keys solana.PublicKeySlice, ix solana.CompiledInstruction, req TransferRequirements, leg PaymentLeg, primary bool) (verifiedTransfer, error) {
	expected := req
	expected.PayTo, expected.Amount, expected.Legs = leg.Owner, leg.Amount, nil
	transfer, err := verifyTransfer(ix, keys, expected)
	if err != nil {
		if errIsVerify(err, reasonAmountMismatch, reasonFeePayerTransferring, reasonFeePayerInAccounts) {
			return verifiedTransfer{}, err
		}
		return verifiedTransfer{}, VerifyFail(ReasonSplitLegUnmatched, fmt.Sprintf("%s: %v", ReasonSplitLegUnmatched, err))
	}
	if !primary && transfer.amount != leg.Amount {
		return verifiedTransfer{}, VerifyFail(reasonAmountMismatch,
			fmt.Sprintf("amount mismatch: split pays %d, its leg is %d", transfer.amount, leg.Amount))
	}
	if err := verifyFeePayerIsolation([]solana.CompiledInstruction{ix}, keys, req.FeePayer); err != nil {
		return verifiedTransfer{}, err
	}
	return transfer, nil
}

// verifySplitATA accepts only a CreateIdempotent of ATA(owner, mint,
// program) paid by the sponsor (account zero, the route's fee payer) for an
// owner whose leg is flagged ataCreationRequired.
func verifySplitATA(keys solana.PublicKeySlice, ix solana.CompiledInstruction, req TransferRequirements) (solana.PublicKey, error) {
	unauthorized := func(detail string) error {
		return VerifyFail(ReasonSplitATACreationUnauthorized, ReasonSplitATACreationUnauthorized+": "+detail)
	}
	if !bytes.Equal(ix.Data, []byte{1}) || len(ix.Accounts) != 6 {
		return solana.PublicKey{}, unauthorized("only an idempotent ATA creation is allowed")
	}
	accounts := make([]solana.PublicKey, len(ix.Accounts))
	for i, index := range ix.Accounts {
		key, err := keyForIndex(index, keys)
		if err != nil {
			return solana.PublicKey{}, unauthorized("account index out of range")
		}
		accounts[i] = key
	}
	owner, program := accounts[2], accounts[5]
	if !program.Equals(req.TokenProgram) {
		return solana.PublicKey{}, unauthorized("ATA creation under another token program")
	}
	destination, err := solanatx.FindAssociatedTokenAddressWithProgram(owner, req.Mint, program)
	if err != nil {
		return solana.PublicKey{}, err
	}
	expected := []solana.PublicKey{keys[0], destination, owner, req.Mint, solana.SystemProgramID, program}
	for i := range expected {
		if !accounts[i].Equals(expected[i]) {
			return solana.PublicKey{}, unauthorized(fmt.Sprintf("ATA creation account %d is %s, want %s", i, accounts[i], expected[i]))
		}
	}
	if !keys[0].Equals(req.FeePayer) {
		return solana.PublicKey{}, unauthorized("only the sponsor funds ATA creation")
	}
	for _, leg := range req.Legs {
		if leg.Owner.Equals(owner) && leg.AtaCreationRequired {
			return owner, nil
		}
	}
	return solana.PublicKey{}, unauthorized(fmt.Sprintf("no leg for %s asks for ATA creation", owner))
}
