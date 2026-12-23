package txv1

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strings"

	solana "github.com/gagliardetto/solana-go"
)

// ErrorKind classifies a policy refusal so each scheme maps it onto its own
// reject vocabulary without parsing messages.
type ErrorKind uint8

const (
	// KindInvalid is a malformed or oversized transaction or advertisement.
	KindInvalid ErrorKind = iota + 1
	// KindUnsupportedVersion is a message version outside the accepted set,
	// or no version both sides can use.
	KindUnsupportedVersion
	// KindUnexpectedInstruction is a ComputeBudget instruction or budget
	// value the policy does not admit.
	KindUnexpectedInstruction
	// KindComputeLimitOverCap is a compute unit limit over the ceiling.
	KindComputeLimitOverCap
	// KindComputePriceOverCap is a unit price or priority fee over the ceiling.
	KindComputePriceOverCap
)

// Error is a policy refusal. Every refusal this package returns is an
// *Error, so errors.As always recovers its Kind.
type Error struct {
	Kind    ErrorKind
	Message string
}

func (e *Error) Error() string { return e.Message }

// IsKind reports whether err is, or wraps, a policy refusal of kind.
func IsKind(err error, kind ErrorKind) bool {
	var policy *Error
	return errors.As(err, &policy) && policy.Kind == kind
}

func fail(kind ErrorKind, format string, args ...any) *Error {
	return &Error{Kind: kind, Message: fmt.Sprintf(format, args...)}
}

// Per-version wire limits.
const (
	// V1MaxTransactionBytes is the version-1 transaction size limit.
	V1MaxTransactionBytes = 4096
	// V1MaxAddresses is the version-1 static address limit.
	V1MaxAddresses = 64
	// V1MaxInstructions is the version-1 instruction limit.
	V1MaxInstructions = 64
	// V1MaxSignatures is the version-1 required-signature limit.
	V1MaxSignatures = 12
	// PacketDataBytes is the legacy / version-0 packet limit.
	PacketDataBytes = 1232
	// MaxWireBytes is the largest transaction of any version (the
	// version-1 limit, over the legacy / version-0 packet). The codec
	// refuses a larger payload before decoding it, so no untrusted length
	// sizes an allocation past it; the per-version limit is CheckLimits'.
	MaxWireBytes = V1MaxTransactionBytes
	// MaxAccountLocks is the legacy / version-0 account limit.
	MaxAccountLocks = 64
	// MaxLoadedAccountsDataSizeBytes is the runtime's loaded-accounts ceiling (64 MiB).
	MaxLoadedAccountsDataSizeBytes uint32 = 64 * 1024 * 1024
	// MaxSponsoredPriorityFeeLamports is the priority fee a sponsor pays at most.
	MaxSponsoredPriorityFeeLamports uint64 = 2_000

	// SetUnitLimitTag is the ComputeBudget SetComputeUnitLimit discriminator.
	SetUnitLimitTag byte = 2
	// SetUnitPriceTag is the ComputeBudget SetComputeUnitPrice discriminator.
	SetUnitPriceTag byte = 3
	// SetLoadedAccountsDataSizeLimitTag is the ComputeBudget
	// SetLoadedAccountsDataSizeLimit discriminator.
	SetLoadedAccountsDataSizeLimitTag byte = 4

	defaultUnitsPerInstruction uint64 = 200_000
	maxDefaultUnitLimit        uint64 = 1_400_000
)

// ComputeBudgetProgram is the ComputeBudget program id.
var ComputeBudgetProgram = solana.MustPublicKeyFromBase58("ComputeBudget111111111111111111111111111111")

// DefaultAcceptedVersions is the accepted set when nothing is advertised.
var DefaultAcceptedVersions = []Version{V0}

// ParseVersion maps an advertised JSON integer onto a Version: only 0 and 1
// exist (mpp-specs-txv1 / x402 §1.5).
func ParseVersion(value int64) (Version, error) {
	switch value {
	case 0:
		return V0, nil
	case 1:
		return V1, nil
	default:
		return 0, fail(KindInvalid, "unsupported transaction version %d", value)
	}
}

// ParseVersions strictly parses an advertised transactionVersions value
// named field. An absent value (empty or null) returns (nil, false);
// otherwise every entry must be the JSON integer 0 or 1 (no 1.0, no
// strings), and a present empty list returns a non-nil empty slice with
// true, which accepts nothing (RULINGS T2).
func ParseVersions(raw json.RawMessage, field string) ([]Version, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, false, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(trimmed, &entries); err != nil {
		return nil, false, fail(KindInvalid, "%s must be an array of transaction versions", field)
	}
	versions := make([]Version, 0, len(entries))
	for _, entry := range entries {
		var value int64
		switch text := string(bytes.TrimSpace(entry)); text {
		case "0":
		case "1":
			value = 1
		default:
			return nil, false, fail(KindInvalid, "%s entries must be the integers 0 or 1, got %s", field, text)
		}
		version, err := ParseVersion(value)
		if err != nil {
			return nil, false, err
		}
		versions = append(versions, version)
	}
	return versions, true, nil
}

// AcceptedVersions is the accepted set: [0] only when the field is absent;
// present and empty accepts nothing.
func AcceptedVersions(advertised []Version, present bool) []Version {
	if !present {
		return DefaultAcceptedVersions
	}
	return advertised
}

// Negotiate returns the highest accepted version the signer can sign
// (policy::negotiate). maxSignable nil means the signer signs every version.
func Negotiate(accepted []Version, maxSignable *Version) (Version, error) {
	if len(accepted) == 0 {
		return 0, fail(KindUnsupportedVersion,
			"the counterparty advertises no transaction version (transactionVersions is empty)")
	}
	best, found := Version(0), false
	for _, version := range accepted {
		if maxSignable != nil && version > *maxSignable {
			continue
		}
		if !found || version > best {
			best, found = version, true
		}
	}
	if !found {
		return 0, fail(KindUnsupportedVersion, "the server accepts transaction versions [%s] but the signer signs up to version %d",
			versionList(accepted), *maxSignable)
	}
	return best, nil
}

func versionList(versions []Version) string {
	sorted := append([]Version{}, versions...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	parts := make([]string, len(sorted))
	for i, v := range sorted {
		parts[i] = fmt.Sprint(v)
	}
	return strings.Join(parts, ", ")
}

func contains(versions []Version, version Version) bool {
	for _, v := range versions {
		if v == version {
			return true
		}
	}
	return false
}

// CheckLimits enforces the per-version size, account, instruction and
// signature limits.
func CheckLimits(tx *Transaction, version Version) error {
	size := len(tx.wire)
	maxBytes, maxAccounts := PacketDataBytes, MaxAccountLocks
	if version == V1 {
		maxBytes, maxAccounts = V1MaxTransactionBytes, V1MaxAddresses
	}
	if size > maxBytes {
		return fail(KindInvalid, "version %d transaction is %d bytes, over the %d-byte limit", version, size, maxBytes)
	}
	if accounts := len(tx.Message.AccountKeys); accounts > maxAccounts {
		return fail(KindInvalid, "version %d transaction has %d accounts, over the limit of %d", version, accounts, maxAccounts)
	}
	if version != V1 {
		return nil
	}
	if count := len(tx.Message.Instructions); count > V1MaxInstructions {
		return fail(KindInvalid, "version 1 transaction has %d instructions, over the limit of %d", count, V1MaxInstructions)
	}
	if signers := int(tx.Message.Header.NumRequiredSignatures); signers > V1MaxSignatures {
		return fail(KindInvalid, "version 1 transaction requires %d signatures, over the limit of %d", signers, V1MaxSignatures)
	}
	return nil
}

// CheckEnvelope admits a decoded transaction against the accepted set
// (policy::check_envelope): legacy is policed as version 0, address lookup
// tables are refused, and the per-version limits apply. A version outside
// the accepted set is KindUnsupportedVersion.
func CheckEnvelope(tx *Transaction, accepted []Version) (Version, error) {
	version := tx.Message.PolicyVersion()
	if !contains(accepted, version) {
		return version, fail(KindUnsupportedVersion, "transaction version %d is not accepted; accepted versions: %s",
			version, versionList(accepted))
	}
	if tx.Message.LookupTableCount > 0 {
		return version, fail(KindInvalid, "transactions with address lookup tables are not supported")
	}
	return version, CheckLimits(tx, version)
}

// DeclaredBudget is the compute budget a message declares.
type DeclaredBudget struct {
	UnitLimit                   *uint32
	UnitPriceMicroLamports      *uint64
	LoadedAccountsDataSizeLimit *uint32
	InstructionIndexes          []int
}

func isComputeBudget(m *Message, ix Instruction) bool {
	program, ok := m.ProgramID(ix)
	return ok && program.Equals(ComputeBudgetProgram)
}

// Declared returns the budget a message declares (DeclaredBudget::of): the
// version-1 header, or the ComputeBudget instructions of a legacy or
// version-0 message.
func Declared(m *Message) (DeclaredBudget, error) {
	if m.Format == FormatV1 {
		return declaredV1(m)
	}
	var budget DeclaredBudget
	for index, ix := range m.Instructions {
		if !isComputeBudget(m, ix) {
			continue
		}
		if err := budget.addInstruction(ix.Data); err != nil {
			return budget, err
		}
		budget.InstructionIndexes = append(budget.InstructionIndexes, index)
	}
	return budget, nil
}

func (b *DeclaredBudget) addInstruction(data []byte) error {
	switch {
	case len(data) == 5 && data[0] == SetUnitLimitTag:
		if b.UnitLimit != nil {
			return fail(KindUnexpectedInstruction, "duplicate SetComputeUnitLimit instruction")
		}
		limit := uint32(data[1]) | uint32(data[2])<<8 | uint32(data[3])<<16 | uint32(data[4])<<24
		b.UnitLimit = &limit
	case len(data) == 9 && data[0] == SetUnitPriceTag:
		if b.UnitPriceMicroLamports != nil {
			return fail(KindUnexpectedInstruction, "duplicate SetComputeUnitPrice instruction")
		}
		var price uint64
		for i := 8; i >= 1; i-- {
			price = price<<8 | uint64(data[i])
		}
		b.UnitPriceMicroLamports = &price
	case len(data) == 5 && data[0] == SetLoadedAccountsDataSizeLimitTag:
		if b.LoadedAccountsDataSizeLimit != nil {
			return fail(KindUnexpectedInstruction, "duplicate SetLoadedAccountsDataSizeLimit instruction")
		}
		limit := uint32(data[1]) | uint32(data[2])<<8 | uint32(data[3])<<16 | uint32(data[4])<<24
		b.LoadedAccountsDataSizeLimit = &limit
	default:
		return fail(KindUnexpectedInstruction, "unsupported ComputeBudget instruction")
	}
	return nil
}

func declaredV1(m *Message) (DeclaredBudget, error) {
	for _, ix := range m.Instructions {
		if isComputeBudget(m, ix) {
			return DeclaredBudget{}, fail(KindUnexpectedInstruction,
				"version 1 transactions must not contain ComputeBudget instructions")
		}
	}
	limit := m.Config.ComputeUnitLimit
	if limit == nil {
		return DeclaredBudget{}, fail(KindInvalid, "version 1 transaction config must set computeUnitLimit")
	}
	budget := DeclaredBudget{UnitLimit: limit, LoadedAccountsDataSizeLimit: m.Config.LoadedAccountsDataSizeLimit}
	if fee := m.Config.PriorityFeeLamports; fee != nil {
		price := uint64(math.MaxUint64)
		if *limit != 0 {
			price = ceilDiv(*fee, 1_000_000, uint64(*limit))
		}
		budget.UnitPriceMicroLamports = &price
	}
	return budget, nil
}

// ceilDiv returns ceil(a*b/c) saturated at MaxUint64; c must be nonzero.
func ceilDiv(a, b, c uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi >= c {
		return math.MaxUint64
	}
	quotient, remainder := bits.Div64(hi, lo, c)
	if remainder != 0 {
		if quotient == math.MaxUint64 {
			return math.MaxUint64
		}
		quotient++
	}
	return quotient
}

// RuntimeDefaultUnitLimit is the runtime's implicit compute unit limit for
// a message with numInstructions non-ComputeBudget instructions.
func RuntimeDefaultUnitLimit(numInstructions int) uint64 {
	limit := defaultUnitsPerInstruction * uint64(numInstructions)
	if limit > maxDefaultUnitLimit {
		return maxDefaultUnitLimit
	}
	return limit
}

// PriorityFeeLamports is ceil(unitLimit * unitPrice / 1e6), saturated.
func PriorityFeeLamports(unitLimit, unitPriceMicroLamports uint64) uint64 {
	return ceilDiv(unitLimit, unitPriceMicroLamports, 1_000_000)
}

// LoadedRule is how CheckV1BudgetCaps polices the version-1
// loaded-accounts data size limit.
type LoadedRule uint8

const (
	// LoadedMaximum requires the limit to be exactly 64 MiB.
	LoadedMaximum LoadedRule = iota
	// LoadedPresent requires the limit to be present, nonzero and at most 64 MiB.
	LoadedPresent
)

// CheckV1BudgetCaps enforces the version-1 header budget caps
// (check_v1_budget_caps_with). It is a no-op for legacy and version 0.
func CheckV1BudgetCaps(m *Message, maxUnitLimit uint32, maxUnitPriceMicroLamports uint64, rule LoadedRule) error {
	if m.Format != FormatV1 {
		return nil
	}
	declared, err := Declared(m)
	if err != nil {
		return err
	}
	if limit := *declared.UnitLimit; limit == 0 {
		return fail(KindUnexpectedInstruction, "compute unit limit must be positive")
	} else if limit > maxUnitLimit {
		return fail(KindComputeLimitOverCap, "compute unit limit %d exceeds maximum %d", limit, maxUnitLimit)
	}
	if price := declared.UnitPriceMicroLamports; price != nil && *price > maxUnitPriceMicroLamports {
		return fail(KindComputePriceOverCap, "compute unit price %d exceeds maximum %d", *price, maxUnitPriceMicroLamports)
	}
	loaded := declared.LoadedAccountsDataSizeLimit
	switch rule {
	case LoadedMaximum:
		if loaded == nil || *loaded != MaxLoadedAccountsDataSizeBytes {
			return fail(KindInvalid, "version 1 loaded accounts data size limit must be %d", MaxLoadedAccountsDataSizeBytes)
		}
	case LoadedPresent:
		if loaded == nil || *loaded == 0 || *loaded > MaxLoadedAccountsDataSizeBytes {
			return fail(KindInvalid, "version 1 loaded accounts data size limit must be present, nonzero and at most %d",
				MaxLoadedAccountsDataSizeBytes)
		}
	}
	return nil
}

// RejectV1HeapRequest refuses a version-1 header that requests a heap size.
func RejectV1HeapRequest(m *Message) error {
	if m.Format == FormatV1 && m.Config.HeapSize != nil {
		return fail(KindInvalid, "version 1 transaction config must not request a heap size")
	}
	return nil
}

// PriorityFeeOf returns the priority fee in lamports a message pays, for
// every version.
func PriorityFeeOf(m *Message) (uint64, error) {
	if m.Format == FormatV1 {
		if fee := m.Config.PriorityFeeLamports; fee != nil {
			return *fee, nil
		}
		return 0, nil
	}
	declared, err := Declared(m)
	if err != nil {
		return 0, err
	}
	var price uint64
	if declared.UnitPriceMicroLamports != nil {
		price = *declared.UnitPriceMicroLamports
	}
	var limit uint64
	if declared.UnitLimit != nil {
		limit = uint64(*declared.UnitLimit)
	} else {
		limit = RuntimeDefaultUnitLimit(len(m.Instructions) - len(declared.InstructionIndexes))
	}
	return PriorityFeeLamports(limit, price), nil
}

// CheckPriorityFee refuses a message paying more than maxLamports in
// priority fees.
func CheckPriorityFee(m *Message, maxLamports uint64) error {
	fee, err := PriorityFeeOf(m)
	if err != nil {
		return err
	}
	if fee > maxLamports {
		return fail(KindComputePriceOverCap, "priority fee %d lamports exceeds the sponsored maximum %d", fee, maxLamports)
	}
	return nil
}

// V1ConfigFor is ComputeBudget::v1_config: the version-1 header budget for
// a version-0-shaped budget.
func V1ConfigFor(unitLimit uint32, unitPriceMicroLamports uint64) Config {
	fee := PriorityFeeLamports(uint64(unitLimit), unitPriceMicroLamports)
	loaded := MaxLoadedAccountsDataSizeBytes
	return Config{PriorityFeeLamports: &fee, ComputeUnitLimit: &unitLimit, LoadedAccountsDataSizeLimit: &loaded}
}
