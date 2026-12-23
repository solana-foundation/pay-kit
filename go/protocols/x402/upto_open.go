package x402

import (
	"encoding/binary"
	"unicode/utf8"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// Open acceptance policy limits (scheme_upto_svm.md "Client-supplied
// openTransaction acceptance policy"), shared with the Rust kit.
const (
	// UptoOpenMaxComputeUnitLimit is the absolute compute unit ceiling of an open.
	UptoOpenMaxComputeUnitLimit uint32 = 400_000
	// UptoMaxComputeUnitPriceMicroLamports is the unit price ceiling.
	UptoMaxComputeUnitPriceMicroLamports uint64 = 5_000_000
	// UptoOpenMaxLighthouseInstructions caps Lighthouse assertions after open.
	UptoOpenMaxLighthouseInstructions = 3
	// UptoOpenMaxOptionalSuffix caps the instructions after open.
	UptoOpenMaxOptionalSuffix = 4
	// UptoOpenSlotWindow is the program's openSlot freshness window (slots).
	UptoOpenSlotWindow = 1500

	openInstructionDiscriminator = 1
	openAccountCount             = 14
	openArgsFixedBytes           = 8 + 8 + 4 + 8 + 4
	distributionEntryBytes       = 32 + 2
)

var (
	openWritablePositions = [...]int{0, 1, 5, 6, 7}
	openSignerPositions   = [...]int{0, 1}
	lighthouseProgramKey  = solana.MustPublicKeyFromBase58(LighthouseProgram)
	memoProgramKey        = solana.MustPublicKeyFromBase58(paycore.MemoProgram)
)

// uptoOpenBinding is everything the open must commit to.
type uptoOpenBinding struct {
	acceptedVersions []txv1.Version
	programID        solana.PublicKey
	feePayer         solana.PublicKey // rent payer and zero-share payee
	authorizedSigner solana.PublicKey
	payer            solana.PublicKey
	mint             solana.PublicKey
	tokenProgram     solana.PublicKey
	channelID        solana.PublicKey
	maxAmount        uint64
	withdrawDelay    uint32
	payloadNonce     uint64
	payloadOpenSlot  uint64
	recentSlot       *uint64
	expectedMemo     *string
	recipients       []paymentchannels.Distribution
}

// validateUptoOpen asserts tx carries the expected channel open before
// co-signing: the envelope (an accepted version, static accounts only, the
// version's size limit), the version-1 header budget, the top-level layout,
// the 14 canonical accounts and their privileges, and the fully decoded
// openArgs bound to the payload, the challenge and the derived channel PDA.
func validateUptoOpen(tx *txv1.Transaction, b uptoOpenBinding) error {
	if _, err := txv1.CheckEnvelope(tx, b.acceptedVersions); err != nil {
		return uptoFromPolicy(err)
	}
	if err := txv1.CheckV1BudgetCaps(&tx.Message, UptoOpenMaxComputeUnitLimit, UptoMaxComputeUnitPriceMicroLamports, txv1.LoadedPresent); err != nil {
		return uptoFromPolicy(err)
	}
	if err := txv1.RejectV1HeapRequest(&tx.Message); err != nil {
		return uptoFromPolicy(err)
	}
	ix, err := scanUptoOpenLayout(&tx.Message, b.programID, b.expectedMemo)
	if err != nil {
		return err
	}
	if len(ix.Accounts) != openAccountCount {
		return uptoFail(UptoRejectOpenBindingMismatch,
			"open instruction has %d accounts; it must have exactly %d and no remaining accounts", len(ix.Accounts), openAccountCount)
	}
	if err := checkOpenAccounts(&tx.Message, ix, b); err != nil {
		return err
	}
	if err := checkOpenPrivileges(&tx.Message, ix, b.payer, b.feePayer); err != nil {
		return err
	}
	return checkOpenArgs(ix.Data, b)
}

func checkOpenAccounts(m *txv1.Message, ix txv1.Instruction, b uptoOpenBinding) error {
	payerToken, _, err := solana.FindAssociatedTokenAddressWithProgram(b.payer, b.mint, b.tokenProgram)
	if err != nil {
		return uptoFail(UptoRejectInvalidPayload, "derive payer token account: %v", err)
	}
	channelToken, _, err := solana.FindAssociatedTokenAddressWithProgram(b.channelID, b.mint, b.tokenProgram)
	if err != nil {
		return uptoFail(UptoRejectInvalidPayload, "derive channel token account: %v", err)
	}
	eventAuthority, _, err := paymentchannels.FindEventAuthorityPDAForProgram(b.programID)
	if err != nil {
		return uptoFail(UptoRejectInvalidPayload, "derive event authority: %v", err)
	}
	expected := [openAccountCount]struct {
		key   solana.PublicKey
		label string
	}{
		{b.payer, "payer"}, {b.feePayer, "rent_payer"}, {b.feePayer, "payee"}, {b.mint, "mint"},
		{b.authorizedSigner, "authorized_signer"}, {b.channelID, "channel"},
		{payerToken, "payer_token_account"}, {channelToken, "channel_token_account"},
		{b.tokenProgram, "token_program"}, {solana.SystemProgramID, "system_program"},
		{solana.SysVarRentPubkey, "rent_sysvar"}, {solana.SPLAssociatedTokenAccountProgramID, "associated_token_program"},
		{eventAuthority, "event_authority"}, {b.programID, "self_program"},
	}
	for pos, want := range expected {
		index := int(ix.Accounts[pos])
		if index < len(m.AccountKeys) && m.AccountKeys[index].Equals(want.key) {
			continue
		}
		got := "<none>"
		if index < len(m.AccountKeys) {
			got = m.AccountKeys[index].String()
		}
		reason := UptoRejectOpenBindingMismatch
		if pos == 5 {
			reason = UptoRejectChannelIDMismatch
		}
		return uptoFail(reason, "open transaction %s mismatch: expected %s, got %s", want.label, want.key, got)
	}
	return nil
}

// scanUptoOpenLayout enforces the sponsor's top-level instruction allowlist
// and returns the open: an optional ComputeBudget prefix (at most one
// SetComputeUnitLimit then at most one SetComputeUnitPrice, within the
// ceilings), exactly one payment-channels open, then at most
// UptoOpenMaxOptionalSuffix Lighthouse assertions and Memos, of which at
// most UptoOpenMaxLighthouseInstructions Lighthouse. No wrapper instruction
// may name the fee payer. A declared memo admits exactly one Memo carrying
// it. The priority fee the sponsor pays is bounded last.
func scanUptoOpenLayout(m *txv1.Message, programID solana.PublicKey, expectedMemo *string) (txv1.Instruction, error) {
	if len(m.AccountKeys) == 0 {
		return txv1.Instruction{}, uptoFail(UptoRejectInvalidPayload, "open transaction has no fee payer")
	}
	index, err := scanComputeBudgetPrefix(m)
	if err != nil {
		return txv1.Instruction{}, err
	}
	if index >= len(m.Instructions) {
		return txv1.Instruction{}, uptoFail(UptoRejectUnexpectedInstruction, "open transaction contains no payment-channels instruction")
	}
	open := m.Instructions[index]
	program, err := programOf(m, open)
	if err != nil {
		return txv1.Instruction{}, err
	}
	if !program.Equals(programID) {
		return txv1.Instruction{}, uptoFail(UptoRejectUnexpectedInstruction, "open transaction targets an unexpected program")
	}
	if len(open.Data) == 0 || open.Data[0] != openInstructionDiscriminator {
		return txv1.Instruction{}, uptoFail(UptoRejectUnexpectedInstruction, "open transaction is not a payment-channels open instruction")
	}
	if err := scanOpenSuffix(m, m.Instructions[index+1:], expectedMemo); err != nil {
		return txv1.Instruction{}, err
	}
	if err := txv1.CheckPriorityFee(m, txv1.MaxSponsoredPriorityFeeLamports); err != nil {
		return txv1.Instruction{}, uptoFromPolicy(err)
	}
	return open, nil
}

func programOf(m *txv1.Message, ix txv1.Instruction) (solana.PublicKey, error) {
	program, ok := m.ProgramID(ix)
	if !ok {
		return solana.PublicKey{}, uptoFail(UptoRejectUnexpectedInstruction, "open transaction instruction program id out of range")
	}
	return program, nil
}

func refuseFeePayer(m *txv1.Message, ix txv1.Instruction, wrapper string) error {
	for _, raw := range ix.Accounts {
		if int(raw) < len(m.AccountKeys) && m.AccountKeys[raw].Equals(m.AccountKeys[0]) {
			return uptoFail(UptoRejectFeePayerNotAuthority, "%s instruction must not reference the fee payer", wrapper)
		}
	}
	return nil
}

// scanComputeBudgetPrefix walks the leading ComputeBudget instructions and
// returns the index of the first other instruction.
func scanComputeBudgetPrefix(m *txv1.Message) (int, error) {
	seenLimit, seenPrice := false, false
	index := 0
	for ; index < len(m.Instructions); index++ {
		ix := m.Instructions[index]
		program, err := programOf(m, ix)
		if err != nil {
			return 0, err
		}
		if !program.Equals(txv1.ComputeBudgetProgram) {
			break
		}
		if err := refuseFeePayer(m, ix, "ComputeBudget"); err != nil {
			return 0, err
		}
		switch data := ix.Data; {
		case len(data) == 5 && data[0] == 2:
			if seenLimit {
				return 0, uptoFail(UptoRejectUnexpectedInstruction, "open transaction has a duplicate SetComputeUnitLimit instruction")
			}
			if seenPrice {
				return 0, uptoFail(UptoRejectUnexpectedInstruction, "open transaction SetComputeUnitLimit must precede SetComputeUnitPrice")
			}
			if units := binary.LittleEndian.Uint32(data[1:5]); units > UptoOpenMaxComputeUnitLimit {
				return 0, uptoFail(UptoRejectComputeLimitOverCap,
					"open transaction compute unit limit %d exceeds maximum %d", units, UptoOpenMaxComputeUnitLimit)
			}
			seenLimit = true
		case len(data) == 9 && data[0] == 3:
			if seenPrice {
				return 0, uptoFail(UptoRejectUnexpectedInstruction, "open transaction has a duplicate SetComputeUnitPrice instruction")
			}
			if price := binary.LittleEndian.Uint64(data[1:9]); price > UptoMaxComputeUnitPriceMicroLamports {
				return 0, uptoFail(UptoRejectComputePriceOverCap,
					"open transaction compute unit price %d exceeds maximum %d", price, UptoMaxComputeUnitPriceMicroLamports)
			}
			seenPrice = true
		default:
			// SetLoadedAccountsDataSizeLimit, RequestHeapFrame and malformed
			// data are outside the accepted prefix.
			return 0, uptoFail(UptoRejectUnexpectedInstruction, "open transaction has an unsupported ComputeBudget instruction")
		}
	}
	return index, nil
}

func scanOpenSuffix(m *txv1.Message, suffix []txv1.Instruction, expectedMemo *string) error {
	lighthouse, memos := 0, 0
	for position, ix := range suffix {
		if position >= UptoOpenMaxOptionalSuffix {
			return uptoFail(UptoRejectUnexpectedInstruction,
				"open transaction allows at most %d instructions after open", UptoOpenMaxOptionalSuffix)
		}
		program, err := programOf(m, ix)
		if err != nil {
			return err
		}
		switch {
		case program.Equals(lighthouseProgramKey):
			lighthouse++
			if lighthouse > UptoOpenMaxLighthouseInstructions {
				return uptoFail(UptoRejectUnexpectedInstruction,
					"open transaction allows at most %d Lighthouse instructions after open", UptoOpenMaxLighthouseInstructions)
			}
			if err := refuseFeePayer(m, ix, "Lighthouse"); err != nil {
				return err
			}
		case program.Equals(memoProgramKey):
			if err := refuseFeePayer(m, ix, "Memo"); err != nil {
				return err
			}
			memos++
			// An unbound route may carry several Memos; a declared memo
			// admits exactly one.
			if expectedMemo == nil {
				continue
			}
			if memos > 1 {
				return uptoFail(UptoRejectInvalidPayload, "open transaction allows at most one Memo instruction")
			}
			if err := checkMemo(ix.Data, *expectedMemo); err != nil {
				return err
			}
		default:
			return uptoFail(UptoRejectUnexpectedInstruction,
				"open transaction instruction after open must be Lighthouse or Memo, found %s", program)
		}
	}
	if memos == 0 && expectedMemo != nil {
		return uptoFail(UptoRejectInvalidPayload, "open transaction must carry exactly one Memo instruction")
	}
	return nil
}

func checkMemo(data []byte, expected string) error {
	if len(data) > MaxUptoOpenMemoBytes {
		return uptoFail(UptoRejectInvalidPayload,
			"open transaction memo is %d bytes, over the %d-byte maximum", len(data), MaxUptoOpenMemoBytes)
	}
	if !utf8.Valid(data) {
		return uptoFail(UptoRejectInvalidPayload, "open transaction memo is not valid UTF-8")
	}
	if string(data) != expected {
		return uptoFail(UptoRejectInvalidPayload, "open transaction memo does not match the declared extra.memo")
	}
	return nil
}

// checkOpenPrivileges requires the signers to be exactly {payload.from,
// extra.feePayer}, the open's writable and signer roles to carry their
// privileges, and no key outside the writable roles to be writable. txv1.Decode
// already refused a header whose counts do not fit the static keys.
func checkOpenPrivileges(m *txv1.Message, ix txv1.Instruction, payer, feePayer solana.PublicKey) error {
	for _, key := range m.AccountKeys[:m.Header.NumRequiredSignatures] {
		if !key.Equals(payer) && !key.Equals(feePayer) {
			return uptoFail(UptoRejectUnexpectedInstruction,
				"open requires an unexpected signer %s: the required signers must be exactly payload.from and extra.feePayer", key)
		}
	}
	for _, pos := range openSignerPositions {
		if !m.IsSigner(int(ix.Accounts[pos])) {
			return uptoFail(UptoRejectOpenBindingMismatch, "open instruction account #%d must be a signer", pos)
		}
	}
	roles := map[int]bool{}
	for _, pos := range openWritablePositions {
		index := int(ix.Accounts[pos])
		if !m.IsWritable(index) {
			return uptoFail(UptoRejectOpenBindingMismatch, "open instruction account #%d must be writable", pos)
		}
		roles[index] = true
	}
	for i := range m.AccountKeys {
		if m.IsWritable(i) && !roles[i] {
			return uptoFail(UptoRejectOpenBindingMismatch,
				"open instruction leaves %s writable outside the open's writable roles", m.AccountKeys[i])
		}
	}
	return nil
}

type openArgs struct {
	salt        uint64
	deposit     uint64
	gracePeriod uint32
	openSlot    uint64
	recipients  []paymentchannels.Distribution
}

// decodeOpenArgs decodes [discriminator u8][OpenArgs] whole: truncated or
// trailing bytes are refused. The recipient count is bounded by the bytes
// present before anything is allocated.
func decodeOpenArgs(data []byte) (openArgs, error) {
	body := data[1:]
	if len(body) < openArgsFixedBytes {
		return openArgs{}, uptoFail(UptoRejectOpenBindingMismatch, "open instruction args are malformed: %d bytes", len(body))
	}
	args := openArgs{
		salt:        binary.LittleEndian.Uint64(body[0:8]),
		deposit:     binary.LittleEndian.Uint64(body[8:16]),
		gracePeriod: binary.LittleEndian.Uint32(body[16:20]),
		openSlot:    binary.LittleEndian.Uint64(body[20:28]),
	}
	count := uint64(binary.LittleEndian.Uint32(body[28:32]))
	rest := body[openArgsFixedBytes:]
	if count*distributionEntryBytes != uint64(len(rest)) {
		return openArgs{}, uptoFail(UptoRejectOpenBindingMismatch,
			"open instruction args are malformed: %d recipients in %d bytes", count, len(rest))
	}
	for i := uint64(0); i < count; i++ {
		entry := rest[i*distributionEntryBytes : (i+1)*distributionEntryBytes]
		args.recipients = append(args.recipients, paymentchannels.Distribution{
			Recipient: solana.PublicKeyFromBytes(entry[:32]),
			Bps:       binary.LittleEndian.Uint16(entry[32:]),
		})
	}
	return args, nil
}

func sameDistribution(a, b []paymentchannels.Distribution) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Recipient.Equals(b[i].Recipient) || a[i].Bps != b[i].Bps {
			return false
		}
	}
	return true
}

func checkOpenArgs(data []byte, b uptoOpenBinding) error {
	args, err := decodeOpenArgs(data)
	if err != nil {
		return err
	}
	if !sameDistribution(args.recipients, b.recipients) {
		return uptoFail(UptoRejectOpenBindingMismatch, "open distribution does not match the expected recipient split")
	}
	if args.salt != b.payloadNonce {
		return uptoFail(UptoRejectOpenBindingMismatch, "open salt %d does not match payload nonce %d", args.salt, b.payloadNonce)
	}
	if args.openSlot != b.payloadOpenSlot {
		return uptoFail(UptoRejectOpenBindingMismatch, "open slot %d does not match payload openSlot %d", args.openSlot, b.payloadOpenSlot)
	}
	if args.gracePeriod != b.withdrawDelay {
		return uptoFail(UptoRejectOpenBindingMismatch,
			"open withdraw delay %d must equal the advertised withdrawDelay %d", args.gracePeriod, b.withdrawDelay)
	}
	// Slot-addressed channel invariant: the channel account must be the PDA
	// derived with the args' salt and openSlot.
	derived, _, err := paymentchannels.FindChannelPDAForProgram(
		b.payer, b.feePayer, b.mint, b.authorizedSigner, args.salt, args.openSlot, b.programID)
	if err != nil {
		return uptoFail(UptoRejectInvalidPayload, "derive channel PDA: %v", err)
	}
	if !derived.Equals(b.channelID) {
		return uptoFail(UptoRejectChannelIDMismatch, "open channel PDA %s != derived %s", b.channelID, derived)
	}
	if args.deposit != b.maxAmount {
		return uptoFail(UptoRejectOpenBindingMismatch, "open deposit %d must equal the authorized maximum %d", args.deposit, b.maxAmount)
	}
	if b.recentSlot == nil {
		return nil
	}
	if args.openSlot > *b.recentSlot {
		return uptoFail(UptoRejectOpenBindingMismatch,
			"open slot %d is ahead of the challenged recentSlot %d", args.openSlot, *b.recentSlot)
	}
	if *b.recentSlot-args.openSlot > UptoOpenSlotWindow {
		return uptoFail(UptoRejectOpenBindingMismatch,
			"open slot %d is outside the %d-slot freshness window of the challenged recentSlot %d",
			args.openSlot, UptoOpenSlotWindow, *b.recentSlot)
	}
	return nil
}

// verifyPayerSignature requires the payload.from signature to be present and
// valid before the fee payer co-signs.
func verifyPayerSignature(tx *txv1.Transaction, payer solana.PublicKey) error {
	m := &tx.Message
	for i := 0; i < int(m.Header.NumRequiredSignatures) && i < len(m.AccountKeys); i++ {
		if !m.AccountKeys[i].Equals(payer) {
			continue
		}
		if i >= len(tx.Signatures) || !tx.Signatures[i].Verify(payer, m.SignedBytes()) {
			return uptoFail(UptoRejectInvalidPayload, "invalid payload: the payload.from signature on the open is missing or invalid")
		}
		return nil
	}
	return uptoFail(UptoRejectInvalidPayload, "invalid payload: payload.from does not sign the open")
}
