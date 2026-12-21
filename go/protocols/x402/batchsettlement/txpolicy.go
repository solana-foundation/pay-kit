package batchsettlement

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	"github.com/solana-foundation/pay-kit/go/protocols/x402"
)

// Acceptance policy for the client-supplied transactions the sponsor
// co-signs (spec §5). A deposit or refund payload carries a transaction the
// client built and signed; the sponsor adds the fee-payer signature and
// broadcasts it, so its signature authorizes whatever that transaction does.
// Every transaction is therefore validated statically and exactly: an
// advertised message version, no address lookup tables, a fixed signer set,
// a bounded ComputeBudget prefix, exactly one canonical payment-channels
// instruction with a pinned account table and fully decoded arguments, and
// a Memo/Lighthouse suffix that may not name the fee payer.

const (
	openDiscriminator         byte = 1
	topUpDiscriminator        byte = 3
	requestCloseDiscriminator byte = 5
	// distributionEntryBytes is one DistributionEntry: recipient + u16 share.
	distributionEntryBytes = 34
	// openArgsPrefixBytes is discriminator, salt, deposit, grace_period, open_slot.
	openArgsPrefixBytes = 1 + 8 + 8 + 4 + 8
	fullShareBps        = 10_000
	// MinMemoNonceBytes is the minimum random Memo nonce, before hex encoding.
	MinMemoNonceBytes = 16
	// OpenMaxComputeUnitLimit caps the compute unit limit of a sponsored setup.
	OpenMaxComputeUnitLimit uint32 = 400_000
	// OpenMaxLighthouseInstructions caps the Lighthouse assertions after the setup.
	OpenMaxLighthouseInstructions = 3
	// OpenMaxOptionalSuffix caps the instructions after the setup.
	OpenMaxOptionalSuffix = 4
	// OpenMaxMemoBytes caps one Memo's length.
	OpenMaxMemoBytes = 256
	// OpenSlotWindow is the program's openSlot freshness window, in slots.
	OpenSlotWindow uint64 = 1500
)

const (
	openAccountCount  = 14
	topUpAccountCount = 6
)

var (
	memoProgram       = solana.MustPublicKeyFromBase58(paycore.MemoProgram)
	lighthouseProgram = solana.MustPublicKeyFromBase58(x402.LighthouseProgram)
)

// SetupForm is which setup instruction a deposit payload carries.
type SetupForm uint8

const (
	// SetupOpen opens a new channel.
	SetupOpen SetupForm = iota
	// SetupTopUp adds escrow to an existing channel.
	SetupTopUp
)

func (f SetupForm) label() string {
	if f == SetupOpen {
		return "open"
	}
	return "top_up"
}

func (f SetupForm) discriminator() byte {
	if f == SetupOpen {
		return openDiscriminator
	}
	return topUpDiscriminator
}

// memoKind is how scanChannelTxLayout polices the Memo suffix.
type memoKind uint8

const (
	// memoRequired requires exactly one Memo: extra.memo when declared, else a hex nonce.
	memoRequired memoKind = iota
	// memoBinding is memoRequired plus exactly one receiver-binding Memo.
	memoBinding
)

type memoPolicy struct {
	kind memoKind
	memo *string
}

func (p memoPolicy) maxMemos() int {
	if p.kind == memoBinding {
		return 2
	}
	return 1
}

// TransactionExpectations is what a client transaction is checked against
// (never the transaction itself).
type TransactionExpectations struct {
	ProgramID          solana.PublicKey
	FeePayer           solana.PublicKey
	Config             ChannelConfig
	ChannelID          solana.PublicKey
	TokenProgram       solana.PublicKey
	Receiver           solana.PublicKey
	ReceiverAuthorizer solana.PublicKey
	AcceptedVersions   []txv1.Version
	Memo               *string
}

func setupErr(format string, args ...any) error {
	return fail(CodeSetupTransaction, fmt.Sprintf(format, args...))
}

// payerSignature is the channel payer's signature (slot 1), which identifies
// a setup across retries.
func payerSignature(tx *txv1.Transaction) (string, bool) {
	if len(tx.Signatures) < 2 {
		return "", false
	}
	return tx.Signatures[1].String(), true
}

// setupFormOf reads the setup form from the signed transaction.
func setupFormOf(tx *txv1.Transaction, programID solana.PublicKey) (SetupForm, error) {
	var forms []SetupForm
	for _, ix := range tx.Message.Instructions {
		program, ok := tx.Message.ProgramID(ix)
		if !ok || !program.Equals(programID) || len(ix.Data) == 0 {
			continue
		}
		switch ix.Data[0] {
		case openDiscriminator:
			forms = append(forms, SetupOpen)
		case topUpDiscriminator:
			forms = append(forms, SetupTopUp)
		}
	}
	if len(forms) != 1 {
		return 0, setupErr("transaction must contain exactly one open or top_up instruction")
	}
	return forms[0], nil
}

// checkEnvelope checks version, lookup tables, size, budget caps, fee
// payer, signer set and the payer's signature, and returns the channel payer.
func checkEnvelope(tx *txv1.Transaction, expected TransactionExpectations, label string) (solana.PublicKey, error) {
	message := &tx.Message
	version := message.PolicyVersion()
	if !versionAccepted(expected.AcceptedVersions, version) {
		return solana.PublicKey{}, fail(CodeUnsupportedTxVersion,
			fmt.Sprintf("%s transaction is version %d, which this sponsor does not accept", label, version))
	}
	if _, err := txv1.CheckEnvelope(tx, expected.AcceptedVersions); err != nil {
		return solana.PublicKey{}, setupErr("%s transaction: %v", label, err)
	}
	if err := txv1.CheckV1BudgetCaps(message, OpenMaxComputeUnitLimit, x402.MaxComputeUnitPriceMicroLamports, txv1.LoadedPresent); err != nil {
		return solana.PublicKey{}, setupErr("%s transaction: %v", label, err)
	}
	if err := txv1.RejectV1HeapRequest(message); err != nil {
		return solana.PublicKey{}, setupErr("%s transaction: %v", label, err)
	}
	payer, err := ParsePubkey(expected.Config.Payer)
	if err != nil {
		return payer, setupErr("channelConfig.payer: %v", err)
	}
	if payer.Equals(expected.FeePayer) {
		return payer, fail(CodeFeePayerMismatch, "channelConfig.payer must not equal extra.feePayer")
	}
	keys := message.AccountKeys
	if len(keys) == 0 || !keys[0].Equals(expected.FeePayer) {
		return payer, setupErr("%s transaction fee payer must be %s", label, expected.FeePayer)
	}
	if required := message.Header.NumRequiredSignatures; required != 2 {
		return payer, setupErr("%s transaction must require exactly 2 signatures, got %d", label, required)
	}
	if len(keys) < 2 || !keys[1].Equals(payer) {
		return payer, setupErr("%s transaction second signer must be the channel payer %s", label, payer)
	}
	if len(tx.Signatures) != 2 {
		return payer, setupErr("%s transaction has %d signature slots but requires 2", label, len(tx.Signatures))
	}
	if !tx.Signatures[1].Verify(payer, message.SignedBytes()) {
		return payer, setupErr("%s transaction is missing a valid channel-payer signature", label)
	}
	return payer, nil
}

func versionAccepted(accepted []txv1.Version, version txv1.Version) bool {
	for _, v := range accepted {
		if v == version {
			return true
		}
	}
	return false
}

func memoText(data []byte, label string) (string, error) {
	if len(data) > OpenMaxMemoBytes {
		return "", fmt.Errorf("%s transaction memo is %d bytes, over the %d-byte maximum", label, len(data), OpenMaxMemoBytes)
	}
	if !utf8.Valid(data) {
		return "", fmt.Errorf("%s transaction memo is not valid UTF-8", label)
	}
	return string(data), nil
}

func checkMemoData(data []byte, label string, policy memoPolicy) error {
	text, err := memoText(data, label)
	if err != nil {
		return err
	}
	if policy.memo != nil {
		if text != *policy.memo {
			return fmt.Errorf("%s transaction memo does not match the declared extra.memo", label)
		}
		return nil
	}
	if len(text) < MinMemoNonceBytes*2 {
		return fmt.Errorf("%s transaction memo must be a hex nonce of at least %d bytes", label, MinMemoNonceBytes)
	}
	for _, ch := range text {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F') {
			return fmt.Errorf("%s transaction memo must be a hex nonce of at least %d bytes", label, MinMemoNonceBytes)
		}
	}
	return nil
}

// layoutScan walks one transaction's top-level instructions.
type layoutScan struct {
	message *txv1.Message
	label   string
	index   int
}

func (s *layoutScan) program(ix txv1.Instruction) (solana.PublicKey, error) {
	program, ok := s.message.ProgramID(ix)
	if !ok {
		return program, fmt.Errorf("%s instruction program id out of range", s.label)
	}
	return program, nil
}

func (s *layoutScan) rejectFeePayer(ix txv1.Instruction, wrapper string) error {
	keys := s.message.AccountKeys
	for _, index := range ix.Accounts {
		if int(index) < len(keys) && keys[index].Equals(keys[0]) {
			return fmt.Errorf("%s instruction must not reference the fee payer", wrapper)
		}
	}
	return nil
}

// budgetPrefix consumes the optional ComputeBudget prefix: at most one
// limit, then at most one price, each within its cap.
func (s *layoutScan) budgetPrefix() error {
	seenLimit, seenPrice := false, false
	for ; s.index < len(s.message.Instructions); s.index++ {
		ix := s.message.Instructions[s.index]
		program, err := s.program(ix)
		if err != nil {
			return err
		}
		if !program.Equals(txv1.ComputeBudgetProgram) {
			return nil
		}
		if err := s.rejectFeePayer(ix, "ComputeBudget"); err != nil {
			return err
		}
		data := ix.Data
		switch {
		case len(data) == 5 && data[0] == txv1.SetUnitLimitTag:
			if seenLimit {
				return fmt.Errorf("%s transaction has a duplicate SetComputeUnitLimit instruction", s.label)
			}
			if seenPrice {
				return fmt.Errorf("%s transaction SetComputeUnitLimit must precede SetComputeUnitPrice", s.label)
			}
			if units := binary.LittleEndian.Uint32(data[1:5]); units > OpenMaxComputeUnitLimit {
				return fmt.Errorf("%s transaction compute unit limit %d exceeds maximum %d", s.label, units, OpenMaxComputeUnitLimit)
			}
			seenLimit = true
		case len(data) == 9 && data[0] == txv1.SetUnitPriceTag:
			if seenPrice {
				return fmt.Errorf("%s transaction has a duplicate SetComputeUnitPrice instruction", s.label)
			}
			if price := binary.LittleEndian.Uint64(data[1:9]); price > x402.MaxComputeUnitPriceMicroLamports {
				return fmt.Errorf("%s transaction compute unit price %d exceeds maximum %d", s.label, price, x402.MaxComputeUnitPriceMicroLamports)
			}
			seenPrice = true
		default:
			return fmt.Errorf("%s transaction has an unsupported ComputeBudget instruction", s.label)
		}
	}
	return nil
}

// suffixCounts tracks the Memo/Lighthouse suffix.
type suffixCounts struct {
	lighthouse, optional, memos, bindings int
}

func (s *layoutScan) suffixInstruction(ix txv1.Instruction, policy memoPolicy, counts *suffixCounts) error {
	counts.optional++
	maxSuffix := OpenMaxOptionalSuffix + policy.maxMemos() - 1
	if counts.optional > maxSuffix {
		return fmt.Errorf("%s transaction allows at most %d instructions after %s", s.label, maxSuffix, s.label)
	}
	program, err := s.program(ix)
	if err != nil {
		return err
	}
	switch {
	case program.Equals(lighthouseProgram):
		counts.lighthouse++
		if counts.lighthouse > OpenMaxLighthouseInstructions {
			return fmt.Errorf("%s transaction allows at most %d Lighthouse instructions after %s",
				s.label, OpenMaxLighthouseInstructions, s.label)
		}
		return s.rejectFeePayer(ix, "Lighthouse")
	case program.Equals(memoProgram):
		if err := s.rejectFeePayer(ix, "Memo"); err != nil {
			return err
		}
		return s.suffixMemo(ix.Data, policy, counts)
	default:
		return fmt.Errorf("%s transaction instruction after %s must be Lighthouse or Memo, found %s", s.label, s.label, program)
	}
}

func (s *layoutScan) suffixMemo(data []byte, policy memoPolicy, counts *suffixCounts) error {
	isBinding := len(data) >= len(ReceiverBindingMemoPrefix) && string(data[:len(ReceiverBindingMemoPrefix)]) == ReceiverBindingMemoPrefix
	if policy.kind == memoBinding && isBinding {
		counts.bindings++
		if counts.bindings > 1 {
			return fmt.Errorf("%s transaction must carry exactly one binding Memo", s.label)
		}
		_, err := memoText(data, s.label)
		return err
	}
	counts.memos++
	if counts.memos > 1 {
		if policy.kind == memoBinding {
			return fmt.Errorf("%s transaction allows at most one Memo instruction besides the binding Memo", s.label)
		}
		return fmt.Errorf("%s transaction allows at most one Memo instruction", s.label)
	}
	return checkMemoData(data, s.label, policy)
}

// scanChannelTxLayout enforces the sponsor's top-level instruction
// allowlist and returns the single payment-channels instruction it wraps:
// an optional ComputeBudget prefix, exactly one programID instruction
// starting with discriminator, then a bounded Lighthouse/Memo suffix. No
// wrapper instruction may name the fee payer.
func scanChannelTxLayout(tx *txv1.Transaction, programID solana.PublicKey, discriminator byte, label string, policy memoPolicy) (txv1.Instruction, error) {
	message := &tx.Message
	if len(message.AccountKeys) == 0 {
		return txv1.Instruction{}, fmt.Errorf("%s transaction has no fee payer", label)
	}
	scan := &layoutScan{message: message, label: label}
	if err := scan.budgetPrefix(); err != nil {
		return txv1.Instruction{}, err
	}
	if scan.index >= len(message.Instructions) {
		return txv1.Instruction{}, fmt.Errorf("%s transaction contains no payment-channels instruction", label)
	}
	primary := message.Instructions[scan.index]
	program, err := scan.program(primary)
	if err != nil {
		return primary, err
	}
	if !program.Equals(programID) {
		return primary, fmt.Errorf("%s transaction targets an unexpected program", label)
	}
	if len(primary.Data) == 0 || primary.Data[0] != discriminator {
		return primary, fmt.Errorf("%s transaction is not a payment-channels %s instruction", label, label)
	}
	var counts suffixCounts
	for scan.index++; scan.index < len(message.Instructions); scan.index++ {
		if err := scan.suffixInstruction(message.Instructions[scan.index], policy, &counts); err != nil {
			return primary, err
		}
	}
	if counts.memos == 0 {
		return primary, fmt.Errorf("%s transaction must carry exactly one Memo instruction", label)
	}
	if policy.kind == memoBinding && counts.bindings == 0 {
		return primary, fmt.Errorf("%s transaction must carry exactly one binding Memo", label)
	}
	if err := txv1.CheckPriorityFee(message, txv1.MaxSponsoredPriorityFeeLamports); err != nil {
		return primary, fmt.Errorf("%s transaction compute unit price exceeds the sponsored fee maximum: %w", label, err)
	}
	return primary, nil
}

var errMissingAccount = errors.New("<none>")

func accountAt(message *txv1.Message, ix txv1.Instruction, position int) (solana.PublicKey, error) {
	if position >= len(ix.Accounts) || int(ix.Accounts[position]) >= len(message.AccountKeys) {
		return solana.PublicKey{}, errMissingAccount
	}
	return message.AccountKeys[ix.Accounts[position]], nil
}

// expectedAccount is one pinned account-table position.
type expectedAccount struct {
	want solana.PublicKey
	role string
}

func expectAccounts(message *txv1.Message, ix txv1.Instruction, table []expectedAccount, label string) error {
	for position, entry := range table {
		got, err := accountAt(message, ix, position)
		if err != nil {
			return setupErr("%s %s mismatch: expected %s, got <none>", label, entry.role, entry.want)
		}
		if !got.Equals(entry.want) {
			return setupErr("%s %s mismatch: expected %s, got %s", label, entry.role, entry.want, got)
		}
	}
	return nil
}

func checkWritable(message *txv1.Message, ix txv1.Instruction, position int, role, label string) error {
	if position >= len(ix.Accounts) {
		return setupErr("%s %s account position %d is missing", label, role, position)
	}
	if !message.IsWritable(int(ix.Accounts[position])) {
		return setupErr("%s %s must be writable", label, role)
	}
	return nil
}

func rejectFeePayerAccount(message *txv1.Message, ix txv1.Instruction, feePayer solana.PublicKey, label string) error {
	for _, index := range ix.Accounts {
		if int(index) < len(message.AccountKeys) && message.AccountKeys[index].Equals(feePayer) {
			return setupErr("%s instruction must not reference the fee payer", label)
		}
	}
	return nil
}

func configKey(value, field string) (solana.PublicKey, error) {
	key, err := ParsePubkey(value)
	if err != nil {
		return key, setupErr("%s: %v", field, err)
	}
	return key, nil
}

func ata(owner, mint, tokenProgram solana.PublicKey) (solana.PublicKey, error) {
	address, _, err := solana.FindAssociatedTokenAddressWithProgram(owner, mint, tokenProgram)
	if err != nil {
		return address, fmt.Errorf("derive associated token account: %w", err)
	}
	return address, nil
}
