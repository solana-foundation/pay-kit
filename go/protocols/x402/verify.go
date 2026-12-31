package x402

import (
	"encoding/binary"
	"errors"
	"fmt"

	solana "github.com/gagliardetto/solana-go"
	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// Program IDs the structural verifier recognises. Mirror the Rust
// reference (rust/crates/kit/src/x402/protocol/schemes/exact/types.rs).
const (
	ComputeBudgetProgram = "ComputeBudget111111111111111111111111111111"
	LighthouseProgram    = "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95"
)

// MaxComputeUnitPriceMicroLamports caps the compute unit price a submitted
// transaction may carry. Matches the Rust verifier's bound.
const MaxComputeUnitPriceMicroLamports uint64 = 5_000_000

// MaxComputeUnitLimit caps the compute unit limit the sponsor pays for
// (scheme_exact_svm.md §2.2.1). Matches the Rust MAX_COMPUTE_UNIT_LIMIT.
const MaxComputeUnitLimit uint32 = 400_000

// Lighthouse assertion instructions are discriminators 2 through 17; any
// other Lighthouse instruction (memory write, memory close, ...) mutates
// state and is refused.
const (
	lighthouseFirstAssertion = 2
	lighthouseLastAssertion  = 17
)

// Structural reasons (scheme_exact_svm.md §2, §3.1).
const (
	reasonTransaction          = "invalid_exact_svm_payload_transaction"
	reasonInstructionsLength   = "invalid_exact_svm_payload_transaction_instructions_length"
	reasonComputeLimit         = "invalid_exact_svm_payload_transaction_instructions_compute_limit_instruction"
	reasonComputeLimitTooHigh  = "invalid_exact_svm_payload_transaction_instructions_compute_limit_instruction_too_high"
	reasonComputePrice         = "invalid_exact_svm_payload_transaction_instructions_compute_price_instruction"
	reasonComputePriceTooHigh  = "invalid_exact_svm_payload_transaction_instructions_compute_price_instruction_too_high"
	reasonV1BudgetInstruction  = "invalid_exact_svm_payload_transaction_v1_compute_budget_instruction"
	reasonV1HeapSize           = "invalid_exact_svm_payload_transaction_v1_heap_size"
	reasonLoadedDataMissing    = "invalid_exact_svm_payload_transaction_loaded_accounts_data_size_limit_missing"
	reasonInvalidLighthouse    = "invalid_exact_svm_payload_invalid_lighthouse_instruction"
	reasonNoTransfer           = "invalid_exact_svm_payload_no_transfer_instruction"
	reasonFeePayerTransferring = "invalid_exact_svm_payload_transaction_fee_payer_transferring_funds"
	reasonFeePayerInAccounts   = "invalid_exact_svm_payload_transaction_fee_payer_included_in_instruction_accounts"
	reasonMintMismatch         = "invalid_exact_svm_payload_mint_mismatch"
	reasonRecipientMismatch    = "invalid_exact_svm_payload_recipient_mismatch"
	reasonAmountMismatch       = "invalid_exact_svm_payload_amount_mismatch"
	reasonDecimalsMismatch     = "invalid_exact_svm_payload_decimals_mismatch"
	reasonUnexpectedSigner     = "invalid_exact_svm_payload_transaction_unexpected_signer"
	reasonMemoCount            = "invalid_exact_svm_payload_memo_count"
	reasonMemoMismatch         = "invalid_exact_svm_payload_memo_mismatch"
)

// optionalReasonBySlot names an unexpected instruction after the transfer
// by its position, matching the Rust invalid_reason_by_index.
var optionalReasonBySlot = []string{
	"invalid_exact_svm_payload_unknown_fourth_instruction",
	"invalid_exact_svm_payload_unknown_fifth_instruction",
	"invalid_exact_svm_payload_unknown_sixth_instruction",
	"invalid_exact_svm_payload_unknown_seventh_instruction",
}

// VerifyError carries a canonical x402 reason code plus a human
// message. The settle path surfaces Code verbatim as the
// PaymentError.Code, matching the Rust verifier's specific
// invalid_exact_svm_payload_* reasons instead of collapsing every
// structural failure to charge_request_mismatch.
type VerifyError struct {
	Code string
	Msg  string
}

func (e *VerifyError) Error() string {
	if e.Msg != "" {
		return "x402: " + e.Msg
	}
	return "x402: " + e.Code
}

// VerifyFail builds a VerifyError with a canonical code and message.
func VerifyFail(code, msg string) error { return &VerifyError{Code: code, Msg: msg} }

func fail(code string) error { return &VerifyError{Code: code} }

// TransferRequirements is the subset of the advertised accept entry the
// structural verifier checks the on-wire transaction against.
type TransferRequirements struct {
	PayTo        solana.PublicKey
	Mint         solana.PublicKey
	TokenProgram solana.PublicKey
	Amount       uint64
	// Decimals is the mint's precision; transferChecked fails unless its
	// decimals byte equals it, so the byte proves the advertised price.
	Decimals uint8
	FeePayer solana.PublicKey // the operator; must not be the transfer authority
	// ExpectedMemo, when non-empty, is the advertised extra.memo. The x402
	// SVM spec requires the verifier to confirm exactly one Memo instruction
	// whose data equals it.
	ExpectedMemo string
	// Legs, when non-nil, are the route's validated split legs (primary
	// first); the transaction is then held to the split layout of
	// scheme_exact_svm.md §5. Nil is a single transfer to PayTo.
	Legs []PaymentLeg
}

// VerifyExactTransaction verifies a legacy or version-0 solana-go
// transaction; see VerifyExactVersionedTransaction.
func VerifyExactTransaction(tx *solana.Transaction, req TransferRequirements) error {
	wire, err := tx.MarshalBinary()
	if err != nil {
		return VerifyFail(reasonTransaction, err.Error())
	}
	decoded, err := txv1.Decode(wire)
	if err != nil {
		return VerifyFail(reasonTransaction, err.Error())
	}
	return VerifyExactVersionedTransaction(decoded, req)
}

// VerifyExactVersionedTransaction runs the x402 "exact" SVM checks against
// a decoded transaction BEFORE the sponsor cosigns or broadcasts it. The
// caller has admitted its version (solanatx.CheckEnvelope). Mirrors the
// Rust verify_exact_versioned_transaction_with_policy:
//
//  1. version 1: no ComputeBudget instruction, no heap request, a unit
//     limit and a loaded-data budget set, both within the caps
//  2. Lighthouse guards anywhere: assertion discriminators only, never
//     touching the fee payer; they are then set aside
//  3. version 0: ix[0] SetComputeUnitLimit <= cap, ix[1]
//     SetComputeUnitPrice <= cap
//  4. the transfer (or the split layout): mint, ATA(payTo, mint, program),
//     at least the amount, the mint's decimals, an authority other than
//     the fee payer, and the fee payer in no instruction's accounts
//  5. only Memo instructions after it; with extra.memo exactly one, equal
//  6. the priority fee (limit x price) at most the sponsored maximum
//  7. no required signer but the fee payer and the transfer authority
//
// It returns a *VerifyError carrying a canonical reason code on the first
// rule it fails.
func VerifyExactVersionedTransaction(tx *txv1.Transaction, req TransferRequirements) error {
	_, err := verifyExactPayer(tx, req)
	return err
}

// verifyExactPayer runs the checks of VerifyExactVersionedTransaction and
// returns the authority of the verified transfer: the wallet that pays,
// which is never the fee payer (the sponsor).
func verifyExactPayer(tx *txv1.Transaction, req TransferRequirements) (solana.PublicKey, error) {
	headerBudget := tx.Message.Format == txv1.FormatV1
	if headerBudget {
		if err := verifyV1Config(&tx.Message); err != nil {
			return solana.PublicKey{}, err
		}
	}
	view := tx.SolanaView()
	keys := view.Message.AccountKeys
	protocol, err := withoutLighthouseGuards(view.Message.Instructions, keys, req.FeePayer)
	if err != nil {
		return solana.PublicKey{}, err
	}
	prefix := 2
	if headerBudget {
		prefix = 0
	}
	if len(protocol) < prefix+1 {
		return solana.PublicKey{}, VerifyFail(reasonInstructionsLength, fmt.Sprintf("%d protocol instructions, at least %d", len(protocol), prefix+1))
	}
	if !headerBudget {
		if err := verifyComputeLimit(protocol[0], keys); err != nil {
			return solana.PublicKey{}, err
		}
		if err := verifyComputePrice(protocol[1], keys); err != nil {
			return solana.PublicKey{}, err
		}
	}
	optionalStart, err := verifyPaymentInstructions(view.Message.Instructions, protocol, prefix, keys, req)
	if err != nil {
		return solana.PublicKey{}, err
	}
	if req.ExpectedMemo != "" {
		if err := verifyExpectedMemo(protocol[optionalStart:], keys, req.ExpectedMemo); err != nil {
			return solana.PublicKey{}, err
		}
	}
	// The sponsor pays whatever priority fee the client's limit and price
	// add up to: bound the product, not each factor (RULINGS S6).
	fee, err := txv1.PriorityFeeOf(&tx.Message)
	if err != nil {
		return solana.PublicKey{}, VerifyFail(reasonTransaction, err.Error())
	}
	if fee > txv1.MaxSponsoredPriorityFeeLamports {
		return solana.PublicKey{}, VerifyFail(reasonComputePriceTooHigh, fmt.Sprintf("priority fee %d lamports exceeds the sponsored maximum %d",
			fee, txv1.MaxSponsoredPriorityFeeLamports))
	}
	return verifyRequiredSigners(&view.Message)
}

// verifyPaymentInstructions checks the transfer (or split layout) and what
// follows it, returning the index in protocol where the trailing optional
// instructions start.
func verifyPaymentInstructions(all, protocol []solana.CompiledInstruction, prefix int,
	keys solana.PublicKeySlice, req TransferRequirements) (int, error) {
	if req.Legs != nil {
		if err := verifyFeePayerIsolation(protocol[:prefix], keys, req.FeePayer); err != nil {
			return 0, err
		}
		consumed, err := verifySplitLayout(keys, protocol[prefix:], req)
		return prefix + consumed, err
	}
	if _, err := verifyTransfer(protocol[prefix], keys, req); err != nil {
		return 0, err
	}
	if err := verifyFeePayerIsolation(all, keys, req.FeePayer); err != nil {
		return 0, err
	}
	// §1.4: exactly one transfer matches; a second is an ambiguous or double
	// payment, named for that rather than as an unknown trailing instruction.
	matching, err := countMatchingTransfers(protocol, keys, req)
	if err != nil {
		return 0, err
	}
	if matching != 1 {
		return 0, VerifyFail("invalid_exact_svm_payload_multiple_matching_transfers",
			fmt.Sprintf("expected exactly one matching transferChecked, found %d", matching))
	}
	for slot, ix := range protocol[prefix+1:] {
		program, err := programIDForIx(ix, keys)
		if err != nil {
			return 0, err
		}
		if program.String() == paycore.MemoProgram {
			continue
		}
		reason := "invalid_exact_svm_payload_unknown_instruction"
		if slot < len(optionalReasonBySlot) {
			reason = optionalReasonBySlot[slot]
		}
		return 0, VerifyFail(reason, fmt.Sprintf("unexpected instruction %d program %s", prefix+1+slot, program))
	}
	return prefix + 1, nil
}

// verifyV1Config holds a version-1 header to scheme_exact_svm.md §1.5 and
// §2.2.1, each rule with its own reason first: no ComputeBudget instruction
// (the runtime ignores them, so bounding one bounds nothing), no heap
// request, the unit limit and the loaded-data budget set, then the limit
// and price caps and the remaining header bounds. The loaded-data budget
// must be set, not the maximum: clients size it.
func verifyV1Config(message *txv1.Message) error {
	for _, ix := range message.Instructions {
		if program, ok := message.ProgramID(ix); ok && program.Equals(txv1.ComputeBudgetProgram) {
			return fail(reasonV1BudgetInstruction)
		}
	}
	config := message.Config
	switch {
	case config.HeapSize != nil:
		return fail(reasonV1HeapSize)
	case config.ComputeUnitLimit == nil:
		return fail(reasonComputeLimit)
	case config.LoadedAccountsDataSizeLimit == nil:
		return fail(reasonLoadedDataMissing)
	}
	declared, err := txv1.Declared(message)
	if err != nil {
		return VerifyFail(reasonTransaction, err.Error())
	}
	if *declared.UnitLimit > MaxComputeUnitLimit {
		return VerifyFail(reasonComputeLimitTooHigh, fmt.Sprintf("compute unit limit %d exceeds cap %d", *declared.UnitLimit, MaxComputeUnitLimit))
	}
	if price := declared.UnitPriceMicroLamports; price != nil && *price > MaxComputeUnitPriceMicroLamports {
		return VerifyFail(reasonComputePriceTooHigh, fmt.Sprintf("compute unit price %d exceeds cap %d", *price, MaxComputeUnitPriceMicroLamports))
	}
	if err := txv1.CheckV1BudgetCaps(message, MaxComputeUnitLimit, MaxComputeUnitPriceMicroLamports, txv1.LoadedPresent); err != nil {
		return VerifyFail(reasonTransaction, err.Error())
	}
	return nil
}

// withoutLighthouseGuards sets aside the Lighthouse instructions wallets
// inject (Phantom up to three, Solflare two) after checking each is an
// assertion (discriminators 2 through 17) that never touches the fee payer.
// The remaining protocol instructions keep their order.
func withoutLighthouseGuards(ixs []solana.CompiledInstruction, keys solana.PublicKeySlice, feePayer solana.PublicKey) ([]solana.CompiledInstruction, error) {
	protocol := make([]solana.CompiledInstruction, 0, len(ixs))
	for _, ix := range ixs {
		program, err := programIDForIx(ix, keys)
		if err != nil {
			return nil, err
		}
		if program.String() != LighthouseProgram {
			protocol = append(protocol, ix)
			continue
		}
		if err := verifyFeePayerIsolation([]solana.CompiledInstruction{ix}, keys, feePayer); err != nil {
			return nil, err
		}
		if len(ix.Data) == 0 || ix.Data[0] < lighthouseFirstAssertion || ix.Data[0] > lighthouseLastAssertion {
			return nil, VerifyFail(reasonInvalidLighthouse, "Lighthouse instruction is not an assertion")
		}
	}
	return protocol, nil
}

// verifyExpectedMemo requires exactly one Memo among the trailing
// instructions, equal to the pinned extra.memo.
func verifyExpectedMemo(optional []solana.CompiledInstruction, keys solana.PublicKeySlice, expected string) error {
	var memos []solana.CompiledInstruction
	for _, ix := range optional {
		program, err := programIDForIx(ix, keys)
		if err != nil {
			return err
		}
		if program.String() == paycore.MemoProgram {
			memos = append(memos, ix)
		}
	}
	if len(memos) != 1 {
		return VerifyFail(reasonMemoCount, fmt.Sprintf("expected exactly one memo matching extra.memo, found %d", len(memos)))
	}
	if string(memos[0].Data) != expected {
		return VerifyFail(reasonMemoMismatch, "memo instruction does not match extra.memo")
	}
	return nil
}

// verifyRequiredSigners allows only the fee payer and the authority of the
// first transferChecked to sign: every extra required signature is a base
// fee the sponsor pays (scheme_exact_svm.md §2.1.4). It returns that
// authority.
func verifyRequiredSigners(message *solana.Message) (solana.PublicKey, error) {
	keys := message.AccountKeys
	var authority *solana.PublicKey
	for _, ix := range message.Instructions {
		program, err := programIDForIx(ix, keys)
		if err != nil {
			return solana.PublicKey{}, err
		}
		isToken := program.String() == paycore.TokenProgram || program.String() == paycore.Token2022Program
		if !isToken || len(ix.Data) == 0 || ix.Data[0] != 12 || len(ix.Accounts) < 4 {
			continue
		}
		key, err := keyForIndex(ix.Accounts[3], keys)
		if err != nil {
			return solana.PublicKey{}, err
		}
		authority = &key
		break
	}
	if authority == nil {
		return solana.PublicKey{}, fail(reasonNoTransfer)
	}
	required := int(message.Header.NumRequiredSignatures)
	if len(keys) == 0 || required > len(keys) {
		return solana.PublicKey{}, fail(reasonTransaction)
	}
	for _, signer := range keys[:required] {
		if !signer.Equals(keys[0]) && !signer.Equals(*authority) {
			return solana.PublicKey{}, VerifyFail(reasonUnexpectedSigner, fmt.Sprintf("unexpected signer %s", signer))
		}
	}
	return *authority, nil
}

// verifyFeePayerIsolation enforces §2.1.1: the fee payer must not be invoked
// as a program and must not appear in any instruction's accounts. The one
// allowance, receiving as payTo when feePayer == payTo, needs no carve-out
// here: a token payment is received by ATA(payTo), never by payTo itself.
func verifyFeePayerIsolation(ixs []solana.CompiledInstruction, keys solana.PublicKeySlice, feePayer solana.PublicKey) error {
	if feePayer.IsZero() {
		return nil
	}
	for i, ix := range ixs {
		prog, err := programIDForIx(ix, keys)
		if err != nil {
			return err
		}
		if prog.Equals(feePayer) {
			return VerifyFail(reasonFeePayerInAccounts, fmt.Sprintf("instruction %d invokes the fee payer as a program", i))
		}
		for _, index := range ix.Accounts {
			account, err := keyForIndex(index, keys)
			if err != nil {
				return err
			}
			if account.Equals(feePayer) {
				return VerifyFail(reasonFeePayerInAccounts, fmt.Sprintf("instruction %d references the fee payer in its accounts", i))
			}
		}
	}
	return nil
}

func verifyComputeLimit(ix solana.CompiledInstruction, keys solana.PublicKeySlice) error {
	prog, err := programIDForIx(ix, keys)
	if err != nil {
		return err
	}
	if prog.String() != ComputeBudgetProgram || len(ix.Data) != 5 || ix.Data[0] != 2 {
		return VerifyFail(reasonComputeLimit, "ix[0] is not a ComputeBudget SetComputeUnitLimit")
	}
	if units := binary.LittleEndian.Uint32(ix.Data[1:5]); units > MaxComputeUnitLimit {
		return VerifyFail(reasonComputeLimitTooHigh, fmt.Sprintf("compute unit limit %d exceeds cap %d", units, MaxComputeUnitLimit))
	}
	return nil
}

func verifyComputePrice(ix solana.CompiledInstruction, keys solana.PublicKeySlice) error {
	prog, err := programIDForIx(ix, keys)
	if err != nil {
		return err
	}
	if prog.String() != ComputeBudgetProgram || len(ix.Data) != 9 || ix.Data[0] != 3 {
		return VerifyFail(reasonComputePrice, "ix[1] is not a ComputeBudget SetComputeUnitPrice")
	}
	microLamports := binary.LittleEndian.Uint64(ix.Data[1:9])
	if microLamports > MaxComputeUnitPriceMicroLamports {
		return VerifyFail(reasonComputePriceTooHigh,
			fmt.Sprintf("compute unit price %d exceeds cap %d", microLamports, MaxComputeUnitPriceMicroLamports))
	}
	return nil
}

// verifiedTransfer is a transferChecked that passed verifyTransfer.
type verifiedTransfer struct {
	amount    uint64
	authority solana.PublicKey
}

// verifyTransfer checks one transferChecked against the route: program,
// layout, an authority other than the fee payer, mint, destination
// ATA(payTo, mint, program), at least the amount (§1.4: overpayment is
// tolerated) and the mint's decimals.
func verifyTransfer(ix solana.CompiledInstruction, keys solana.PublicKeySlice, req TransferRequirements) (verifiedTransfer, error) {
	prog, err := programIDForIx(ix, keys)
	if err != nil {
		return verifiedTransfer{}, err
	}
	progStr := prog.String()
	if progStr != paycore.TokenProgram && progStr != paycore.Token2022Program {
		return verifiedTransfer{}, VerifyFail(reasonNoTransfer, "the payment instruction is not an SPL token transfer")
	}
	// transferChecked: discriminator 12, then u64 amount, then u8 decimals.
	if len(ix.Accounts) < 4 || len(ix.Data) != 10 || ix.Data[0] != 12 {
		return verifiedTransfer{}, VerifyFail(reasonNoTransfer, "the payment instruction is not a transferChecked")
	}
	var accounts [4]solana.PublicKey
	for i := range accounts {
		if accounts[i], err = keyForIndex(ix.Accounts[i], keys); err != nil {
			return verifiedTransfer{}, err
		}
	}
	mint, destination, authority := accounts[1], accounts[2], accounts[3]
	// The fee-payer (operator) must not be the one moving the customer's
	// funds — that would let a malicious server drain the operator.
	if authority.Equals(req.FeePayer) {
		return verifiedTransfer{}, VerifyFail(reasonFeePayerTransferring, "transfer authority is the fee-payer")
	}
	if !mint.Equals(req.Mint) {
		return verifiedTransfer{}, VerifyFail(reasonMintMismatch, fmt.Sprintf("mint mismatch: got %s want %s", mint, req.Mint))
	}
	expectedDest, err := solanatx.FindAssociatedTokenAddressWithProgram(req.PayTo, req.Mint, req.TokenProgram)
	if err != nil {
		return verifiedTransfer{}, fmt.Errorf("x402: derive recipient ATA: %w", err)
	}
	if !destination.Equals(expectedDest) {
		return verifiedTransfer{}, VerifyFail(reasonRecipientMismatch,
			fmt.Sprintf("recipient ATA mismatch: got %s want %s", destination, expectedDest))
	}
	amount := binary.LittleEndian.Uint64(ix.Data[1:9])
	if amount < req.Amount {
		return verifiedTransfer{}, VerifyFail(reasonAmountMismatch,
			fmt.Sprintf("amount mismatch: got %d, want at least %d", amount, req.Amount))
	}
	if ix.Data[9] != req.Decimals {
		return verifiedTransfer{}, VerifyFail(reasonDecimalsMismatch,
			fmt.Sprintf("decimals mismatch: got %d, the mint has %d", ix.Data[9], req.Decimals))
	}
	return verifiedTransfer{amount: amount, authority: authority}, nil
}

// countMatchingTransfers counts the transferChecked instructions that pay
// the route: its mint, ATA(payTo, mint, program) and at least the amount.
func countMatchingTransfers(ixs []solana.CompiledInstruction, keys solana.PublicKeySlice, req TransferRequirements) (int, error) {
	expectedDest, err := solanatx.FindAssociatedTokenAddressWithProgram(req.PayTo, req.Mint, req.TokenProgram)
	if err != nil {
		return 0, fmt.Errorf("x402: derive recipient ATA: %w", err)
	}
	count := 0
	for _, ix := range ixs {
		prog, err := programIDForIx(ix, keys)
		if err != nil {
			return 0, err
		}
		if !prog.Equals(req.TokenProgram) || len(ix.Accounts) < 4 || len(ix.Data) != 10 || ix.Data[0] != 12 {
			continue
		}
		mint, err := keyForIndex(ix.Accounts[1], keys)
		if err != nil {
			return 0, err
		}
		destination, err := keyForIndex(ix.Accounts[2], keys)
		if err != nil {
			return 0, err
		}
		if mint.Equals(req.Mint) && destination.Equals(expectedDest) && binary.LittleEndian.Uint64(ix.Data[1:9]) >= req.Amount {
			count++
		}
	}
	return count, nil
}

func programIDForIx(ix solana.CompiledInstruction, keys solana.PublicKeySlice) (solana.PublicKey, error) {
	return keyForIndex(ix.ProgramIDIndex, keys)
}

func keyForIndex[T ~uint8 | ~uint16](index T, keys solana.PublicKeySlice) (solana.PublicKey, error) {
	i := int(index)
	if i < 0 || i >= len(keys) {
		return solana.PublicKey{}, fmt.Errorf("x402: account index %d out of range (%d keys)", i, len(keys))
	}
	return keys[i], nil
}

// errIsVerify reports whether err carries one of the given reasons.
func errIsVerify(err error, reasons ...string) bool {
	var verifyErr *VerifyError
	if !errors.As(err, &verifyErr) {
		return false
	}
	for _, reason := range reasons {
		if verifyErr.Code == reason {
			return true
		}
	}
	return false
}
