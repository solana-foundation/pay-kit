// Package txv1 is the version-1 transaction codec (SIMD-0385) and the
// message-version policy shared by the verifiers that accept client
// transactions.
//
// solana-go decodes legacy and version-0 wires but not the 0x81 prefix, so
// this package carries its own version-1 codec and exposes one decoded view
// (Transaction) for every version, so a verifier walks legacy, version 0 and
// version 1 the same way. Mirrors rust/crates/kit/src/core/tx and the Python
// kit's _paycore/txv1.py.
//
// Version-1 wire layout (solana_message::v1):
//
//	0x81
//	header             3 x u8  (required sigs, readonly signed, readonly unsigned)
//	config mask        u32 LE  (0b11 priority fee, 0b100 compute unit limit,
//	                            0b1000 loaded accounts data size, 0b10000 heap)
//	lifetime           32 bytes (recent blockhash)
//	num_instructions   u8
//	num_addresses      u8
//	addresses          32 bytes each
//	config values      u64 priority fee, then u32 each, in mask-bit order
//	instruction heads  (u8 program index, u8 num accounts, u16 LE data len) each
//	instruction bodies (account indexes, data) each
//	signatures         64 bytes x num_required_signatures, no length prefix
package txv1

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	bin "github.com/gagliardetto/binary"
	solana "github.com/gagliardetto/solana-go"
)

// Format is the wire format a message was decoded from.
type Format uint8

const (
	// FormatLegacy is an unprefixed message; policy treats it as version 0.
	FormatLegacy Format = iota
	// FormatV0 is a 0x80-prefixed message.
	FormatV0
	// FormatV1 is a 0x81-prefixed message (SIMD-0385).
	FormatV1
)

// Version is a policy message version: legacy is policed as version 0.
type Version uint8

const (
	// V0 is message version 0 (and legacy, which is policed as version 0).
	V0 Version = 0
	// V1 is message version 1 (SIMD-0385).
	V1 Version = 1
)

const (
	// signatureBytes is one Ed25519 signature; instructionHeadBytes one
	// version-1 instruction head (program index, account count, data len).
	signatureBytes       = 64
	instructionHeadBytes = 4

	// maxSignatures and maxAccountKeys are the most entries a transaction
	// of MaxWireBytes can hold; a count above either cannot be honest, so
	// it is refused before it sizes an allocation.
	maxSignatures  = MaxWireBytes / signatureBytes
	maxAccountKeys = MaxWireBytes / solana.PublicKeyLength

	v1Prefix             byte = 0x81
	messageVersionPrefix byte = 0x80

	maskPriorityFee      uint32 = 0b11
	maskComputeUnitLimit uint32 = 0b100
	maskLoadedAccounts   uint32 = 0b1000
	maskHeapSize         uint32 = 0b10000
	maskKnown                   = maskPriorityFee | maskComputeUnitLimit | maskLoadedAccounts | maskHeapSize
)

// Config is the version-1 header compute budget (v1::TransactionConfig).
// A nil field is absent from the mask.
type Config struct {
	PriorityFeeLamports         *uint64
	ComputeUnitLimit            *uint32
	LoadedAccountsDataSizeLimit *uint32
	HeapSize                    *uint32
}

func (c Config) mask() uint32 {
	var mask uint32
	if c.PriorityFeeLamports != nil {
		mask |= maskPriorityFee
	}
	if c.ComputeUnitLimit != nil {
		mask |= maskComputeUnitLimit
	}
	if c.LoadedAccountsDataSizeLimit != nil {
		mask |= maskLoadedAccounts
	}
	if c.HeapSize != nil {
		mask |= maskHeapSize
	}
	return mask
}

// Instruction is one compiled instruction. Account indexes are u8 on every
// version (legacy and version 0 carry them as compact-u16, but a message
// holds at most 256 keys).
type Instruction struct {
	ProgramIDIndex uint8
	Accounts       []uint8
	Data           []byte
}

// Message is the decoded view every verifier reads, for every version.
type Message struct {
	Format          Format
	Header          solana.MessageHeader
	Config          Config // version 1 only; zero otherwise
	RecentBlockhash solana.Hash
	AccountKeys     []solana.PublicKey
	Instructions    []Instruction
	// LookupTableCount is the number of address-table lookups (version 0
	// only); verifiers that need static accounts refuse any.
	LookupTableCount int
	signed           []byte
}

// PolicyVersion is the version the policy applies: legacy is version 0.
func (m *Message) PolicyVersion() Version {
	if m.Format == FormatV1 {
		return V1
	}
	return V0
}

// SignedBytes are the exact bytes every signature covers.
func (m *Message) SignedBytes() []byte { return m.signed }

// ProgramID returns the program an instruction invokes, or false when its
// program index is out of range.
func (m *Message) ProgramID(ix Instruction) (solana.PublicKey, bool) {
	if int(ix.ProgramIDIndex) >= len(m.AccountKeys) {
		return solana.PublicKey{}, false
	}
	return m.AccountKeys[ix.ProgramIDIndex], true
}

// IsSigner reports whether the account at index is a required signer.
func (m *Message) IsSigner(index int) bool {
	return index >= 0 && index < int(m.Header.NumRequiredSignatures)
}

// checkHeader refuses a header whose counts do not fit the static keys, so
// IsSigner and IsWritable are meaningful on every decoded message.
func (m *Message) checkHeader() error {
	signers := int(m.Header.NumRequiredSignatures)
	if signers > len(m.AccountKeys) || int(m.Header.NumReadonlySignedAccounts) > signers ||
		int(m.Header.NumReadonlyUnsignedAccounts) > len(m.AccountKeys)-signers {
		return errors.New("invalid transaction header: signer counts exceed the account keys")
	}
	return nil
}

// IsWritable reports whether the account at index is writable under the
// message header.
func (m *Message) IsWritable(index int) bool {
	signers := int(m.Header.NumRequiredSignatures)
	if index < signers {
		return index < signers-int(m.Header.NumReadonlySignedAccounts)
	}
	return index < len(m.AccountKeys)-int(m.Header.NumReadonlyUnsignedAccounts)
}

// Transaction is a decoded wire transaction of any version.
type Transaction struct {
	Message    Message
	Signatures []solana.Signature
	wire       []byte
}

// Bytes returns the canonical wire bytes.
func (t *Transaction) Bytes() []byte { return t.wire }

// VerifySignatures checks every required signature against the signed
// message bytes; a zeroed (not yet co-signed) slot fails.
func (t *Transaction) VerifySignatures() error {
	required := int(t.Message.Header.NumRequiredSignatures)
	if len(t.Signatures) != required || len(t.Message.AccountKeys) < required {
		return fmt.Errorf("message requires %d signatures, transaction carries %d", required, len(t.Signatures))
	}
	for i, signature := range t.Signatures {
		if !signature.Verify(t.Message.AccountKeys[i], t.Message.signed) {
			return fmt.Errorf("invalid signature for required signer %s", t.Message.AccountKeys[i])
		}
	}
	return nil
}

// Decode decodes a legacy, version-0 or version-1 wire transaction in
// canonical encoding: re-encoding must reproduce the bytes exactly, so
// trailing bytes and non-canonical lengths are refused. A first byte with
// the high bit set is a version-1 prefix (legacy and version-0 wires open
// with the compact-u16 signature count, always below 0x80). The header's
// signer counts must fit the static keys.
func Decode(raw []byte) (*Transaction, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty transaction")
	}
	if len(raw) > MaxWireBytes {
		return nil, fmt.Errorf("transaction is %d bytes, exceeds the %d-byte maximum of any version", len(raw), MaxWireBytes)
	}
	var tx *Transaction
	var err error
	if raw[0]&messageVersionPrefix != 0 {
		if raw[0] != v1Prefix {
			return nil, fmt.Errorf("unsupported transaction version prefix %#x", raw[0])
		}
		tx, err = decodeV1(raw)
	} else {
		tx, err = decodeSolanaGo(raw)
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Message.checkHeader(); err != nil {
		return nil, err
	}
	return tx, nil
}

// DecodeBase64 decodes a standard-base64 wire transaction through Decode.
func DecodeBase64(encoded string) (*Transaction, error) {
	// Refuse before decoding: the decoded buffer is sized by the input.
	if limit := base64.StdEncoding.EncodedLen(MaxWireBytes); len(encoded) > limit {
		return nil, fmt.Errorf("base64 transaction is %d characters, exceeds the %d of a %d-byte transaction (the maximum of any version)",
			len(encoded), limit, MaxWireBytes)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 transaction: %w", err)
	}
	return Decode(raw)
}

func decodeSolanaGo(raw []byte) (*Transaction, error) {
	tx := new(solana.Transaction)
	if err := tx.UnmarshalWithDecoder(bin.NewBinDecoder(raw)); err != nil {
		return nil, fmt.Errorf("invalid transaction: %w", err)
	}
	reencoded, err := tx.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("invalid transaction: %w", err)
	}
	if !bytes.Equal(reencoded, raw) {
		return nil, errors.New("invalid transaction: non-canonical encoding or trailing bytes")
	}
	signed, err := tx.Message.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("invalid transaction: %w", err)
	}
	format := FormatLegacy
	switch tx.Message.GetVersion() {
	case solana.MessageVersionLegacy:
	case solana.MessageVersionV0:
		format = FormatV0
	default:
		return nil, fmt.Errorf("unsupported transaction message version %d", int(tx.Message.GetVersion())-1)
	}
	instructions := make([]Instruction, 0, len(tx.Message.Instructions))
	for _, ix := range tx.Message.Instructions {
		accounts := make([]uint8, len(ix.Accounts))
		for i, index := range ix.Accounts {
			if index > 0xff {
				return nil, fmt.Errorf("invalid transaction: account index %d out of range", index)
			}
			accounts[i] = uint8(index)
		}
		instructions = append(instructions, Instruction{
			ProgramIDIndex: uint8(ix.ProgramIDIndex), Accounts: accounts, Data: []byte(ix.Data),
		})
	}
	return &Transaction{
		Message: Message{
			Format: format, Header: tx.Message.Header, RecentBlockhash: tx.Message.RecentBlockhash,
			AccountKeys: tx.Message.AccountKeys, Instructions: instructions,
			LookupTableCount: len(tx.Message.AddressTableLookups), signed: signed,
		},
		Signatures: tx.Signatures,
		wire:       raw,
	}, nil
}

// reader is a bounded cursor over a version-1 wire.
type reader struct {
	raw    []byte
	offset int
}

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || r.offset+n > len(r.raw) {
		return nil, errors.New("truncated version-1 message")
	}
	chunk := r.raw[r.offset : r.offset+n]
	r.offset += n
	return chunk, nil
}

// reserve refuses a count of fixed-size items the bytes left cannot hold,
// before anything is allocated from the count.
func (r *reader) reserve(count, itemBytes int, what string) error {
	if count < 0 || itemBytes <= 0 || count > (len(r.raw)-r.offset)/itemBytes {
		return fmt.Errorf("truncated version-1 message: %s %d exceeds the remaining input", what, count)
	}
	return nil
}

func (r *reader) byte() (uint8, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *reader) u16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func (r *reader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *reader) u64() (uint64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

func decodeV1(raw []byte) (*Transaction, error) {
	r := &reader{raw: raw}
	message, err := decodeV1Message(r)
	if err != nil {
		return nil, err
	}
	end := r.offset
	count := int(message.Header.NumRequiredSignatures)
	if count > maxSignatures {
		return nil, fmt.Errorf("version-1 transaction signature count %d exceeds the %d a transaction can hold", count, maxSignatures)
	}
	if len(raw)-end != signatureBytes*count {
		return nil, errors.New("version-1 transaction signature section does not match its required signers")
	}
	signatures := make([]solana.Signature, count)
	for i := range signatures {
		copy(signatures[i][:], raw[end+signatureBytes*i:end+signatureBytes*(i+1)])
	}
	message.signed = raw[:end]
	return &Transaction{Message: *message, Signatures: signatures, wire: raw}, nil
}

func decodeV1Message(r *reader) (*Message, error) {
	if prefix, err := r.byte(); err != nil || prefix != v1Prefix {
		return nil, errors.New("not a version-1 message")
	}
	head, err := r.take(3)
	if err != nil {
		return nil, err
	}
	mask, err := r.u32()
	if err != nil {
		return nil, err
	}
	if mask&^maskKnown != 0 || (mask&maskPriorityFee != 0 && mask&maskPriorityFee != maskPriorityFee) {
		return nil, errors.New("invalid transaction config mask")
	}
	lifetime, err := r.take(32)
	if err != nil {
		return nil, err
	}
	message := &Message{
		Format: FormatV1,
		Header: solana.MessageHeader{
			NumRequiredSignatures: head[0], NumReadonlySignedAccounts: head[1], NumReadonlyUnsignedAccounts: head[2],
		},
	}
	copy(message.RecentBlockhash[:], lifetime)
	numInstructions, err := r.byte()
	if err != nil {
		return nil, err
	}
	numAddresses, err := r.byte()
	if err != nil {
		return nil, err
	}
	addressCount := int(numAddresses)
	if addressCount > maxAccountKeys {
		return nil, fmt.Errorf("version-1 message address count %d exceeds the %d a transaction can hold", addressCount, maxAccountKeys)
	}
	if err := r.reserve(addressCount, solana.PublicKeyLength, "address count"); err != nil {
		return nil, err
	}
	message.AccountKeys = make([]solana.PublicKey, 0, addressCount)
	for i := 0; i < addressCount; i++ {
		key, err := r.take(32)
		if err != nil {
			return nil, err
		}
		message.AccountKeys = append(message.AccountKeys, solana.PublicKeyFromBytes(key))
	}
	if message.Config, err = decodeV1Config(r, mask); err != nil {
		return nil, err
	}
	if message.Instructions, err = decodeV1Instructions(r, int(numInstructions)); err != nil {
		return nil, err
	}
	return message, nil
}

func decodeV1Config(r *reader, mask uint32) (Config, error) {
	var config Config
	if mask&maskPriorityFee != 0 {
		fee, err := r.u64()
		if err != nil {
			return config, err
		}
		config.PriorityFeeLamports = &fee
	}
	for _, field := range []struct {
		bit uint32
		out **uint32
	}{
		{maskComputeUnitLimit, &config.ComputeUnitLimit},
		{maskLoadedAccounts, &config.LoadedAccountsDataSizeLimit},
		{maskHeapSize, &config.HeapSize},
	} {
		if mask&field.bit == 0 {
			continue
		}
		value, err := r.u32()
		if err != nil {
			return config, err
		}
		*field.out = &value
	}
	return config, nil
}

func decodeV1Instructions(r *reader, count int) ([]Instruction, error) {
	type head struct {
		program  uint8
		accounts uint8
		dataLen  uint16
	}
	if err := r.reserve(count, instructionHeadBytes, "instruction count"); err != nil {
		return nil, err
	}
	heads := make([]head, count)
	for i := range heads {
		program, err := r.byte()
		if err != nil {
			return nil, err
		}
		accounts, err := r.byte()
		if err != nil {
			return nil, err
		}
		dataLen, err := r.u16()
		if err != nil {
			return nil, err
		}
		heads[i] = head{program, accounts, dataLen}
	}
	instructions := make([]Instruction, count)
	for i, h := range heads {
		accounts, err := r.take(int(h.accounts))
		if err != nil {
			return nil, err
		}
		data, err := r.take(int(h.dataLen))
		if err != nil {
			return nil, err
		}
		instructions[i] = Instruction{ProgramIDIndex: h.program, Accounts: accounts, Data: data}
	}
	return instructions, nil
}

// encodeV1Message serializes a version-1 message (the bytes signatures cover).
func encodeV1Message(m *Message) []byte {
	var out bytes.Buffer
	out.WriteByte(v1Prefix)
	out.Write([]byte{m.Header.NumRequiredSignatures, m.Header.NumReadonlySignedAccounts, m.Header.NumReadonlyUnsignedAccounts})
	out.Write(binary.LittleEndian.AppendUint32(nil, m.Config.mask()))
	out.Write(m.RecentBlockhash[:])
	out.Write([]byte{uint8(len(m.Instructions)), uint8(len(m.AccountKeys))})
	for _, key := range m.AccountKeys {
		out.Write(key[:])
	}
	if fee := m.Config.PriorityFeeLamports; fee != nil {
		out.Write(binary.LittleEndian.AppendUint64(nil, *fee))
	}
	for _, value := range []*uint32{m.Config.ComputeUnitLimit, m.Config.LoadedAccountsDataSizeLimit, m.Config.HeapSize} {
		if value != nil {
			out.Write(binary.LittleEndian.AppendUint32(nil, *value))
		}
	}
	for _, ix := range m.Instructions {
		out.Write([]byte{ix.ProgramIDIndex, uint8(len(ix.Accounts))})
		out.Write(binary.LittleEndian.AppendUint16(nil, uint16(len(ix.Data))))
	}
	for _, ix := range m.Instructions {
		out.Write(ix.Accounts)
		out.Write(ix.Data)
	}
	return out.Bytes()
}

// WithSignature returns a copy of the transaction with signature placed in
// slot index (a sponsor co-signing its fee-payer slot), re-encoded in the
// transaction's own wire format.
func (t *Transaction) WithSignature(index int, signature solana.Signature) (*Transaction, error) {
	if index < 0 || index >= len(t.Signatures) {
		return nil, fmt.Errorf("signature slot %d is outside the %d required signatures", index, len(t.Signatures))
	}
	signatures := append([]solana.Signature(nil), t.Signatures...)
	signatures[index] = signature
	var wire []byte
	if t.Message.Format == FormatV1 {
		wire = append(wire, t.Message.signed...)
		for _, sig := range signatures {
			wire = append(wire, sig[:]...)
		}
	} else {
		wire = appendCompactU16(wire, len(signatures))
		for _, sig := range signatures {
			wire = append(wire, sig[:]...)
		}
		wire = append(wire, t.Message.signed...)
	}
	return &Transaction{Message: t.Message, Signatures: signatures, wire: wire}, nil
}

// appendCompactU16 appends the Solana short-vec length encoding; n is at
// most the signature limit, far below 2^16.
func appendCompactU16(out []byte, n int) []byte {
	value := uint16(n)
	for {
		b := byte(value & 0x7f)
		value >>= 7
		if value == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}
