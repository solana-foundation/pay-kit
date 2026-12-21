package txv1

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strings"

	solana "github.com/gagliardetto/solana-go"
)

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
		return 0, fmt.Errorf("unsupported transaction version %d", value)
	}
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
		return 0, errors.New("the counterparty advertises no transaction version (transactionVersions is empty)")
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
		return 0, fmt.Errorf("the server accepts transaction versions [%s] but the signer signs up to version %d",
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
		return fmt.Errorf("version %d transaction is %d bytes, over the %d-byte limit", version, size, maxBytes)
	}
	if accounts := len(tx.Message.AccountKeys); accounts > maxAccounts {
		return fmt.Errorf("version %d transaction has %d accounts, over the limit of %d", version, accounts, maxAccounts)
	}
	if version != V1 {
		return nil
	}
	if count := len(tx.Message.Instructions); count > V1MaxInstructions {
		return fmt.Errorf("version 1 transaction has %d instructions, over the limit of %d", count, V1MaxInstructions)
	}
	if signers := int(tx.Message.Header.NumRequiredSignatures); signers > V1MaxSignatures {
		return fmt.Errorf("version 1 transaction requires %d signatures, over the limit of %d", signers, V1MaxSignatures)
	}
	return nil
}

// ErrVersionNotAccepted is wrapped when a transaction's version is outside
// the accepted set.
var ErrVersionNotAccepted = errors.New("transaction version is not accepted")

// CheckEnvelope admits a decoded transaction against the accepted set
// (policy::check_envelope): legacy is policed as version 0, address lookup
// tables are refused, and the per-version limits apply.
func CheckEnvelope(tx *Transaction, accepted []Version) (Version, error) {
	version := tx.Message.PolicyVersion()
	if !contains(accepted, version) {
		return version, fmt.Errorf("%w: transaction version %d; accepted versions: %s",
			ErrVersionNotAccepted, version, versionList(accepted))
	}
	if tx.Message.LookupTableCount > 0 {
		return version, errors.New("transactions with address lookup tables are not supported")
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
			return errors.New("duplicate SetComputeUnitLimit instruction")
		}
		limit := uint32(data[1]) | uint32(data[2])<<8 | uint32(data[3])<<16 | uint32(data[4])<<24
		b.UnitLimit = &limit
	case len(data) == 9 && data[0] == SetUnitPriceTag:
		if b.UnitPriceMicroLamports != nil {
			return errors.New("duplicate SetComputeUnitPrice instruction")
		}
		var price uint64
		for i := 8; i >= 1; i-- {
			price = price<<8 | uint64(data[i])
		}
		b.UnitPriceMicroLamports = &price
	case len(data) == 5 && data[0] == SetLoadedAccountsDataSizeLimitTag:
		if b.LoadedAccountsDataSizeLimit != nil {
			return errors.New("duplicate SetLoadedAccountsDataSizeLimit instruction")
		}
		limit := uint32(data[1]) | uint32(data[2])<<8 | uint32(data[3])<<16 | uint32(data[4])<<24
		b.LoadedAccountsDataSizeLimit = &limit
	default:
		return errors.New("unsupported ComputeBudget instruction")
	}
	return nil
}

func declaredV1(m *Message) (DeclaredBudget, error) {
	for _, ix := range m.Instructions {
		if isComputeBudget(m, ix) {
			return DeclaredBudget{}, errors.New("version 1 transactions must not contain ComputeBudget instructions")
		}
	}
	limit := m.Config.ComputeUnitLimit
	if limit == nil {
		return DeclaredBudget{}, errors.New("version 1 transaction config must set computeUnitLimit")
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
		return errors.New("compute unit limit must be positive")
	} else if limit > maxUnitLimit {
		return fmt.Errorf("compute unit limit %d exceeds maximum %d", limit, maxUnitLimit)
	}
	if price := declared.UnitPriceMicroLamports; price != nil && *price > maxUnitPriceMicroLamports {
		return fmt.Errorf("compute unit price %d exceeds maximum %d", *price, maxUnitPriceMicroLamports)
	}
	loaded := declared.LoadedAccountsDataSizeLimit
	switch rule {
	case LoadedMaximum:
		if loaded == nil || *loaded != MaxLoadedAccountsDataSizeBytes {
			return fmt.Errorf("version 1 loaded accounts data size limit must be %d", MaxLoadedAccountsDataSizeBytes)
		}
	case LoadedPresent:
		if loaded == nil || *loaded == 0 || *loaded > MaxLoadedAccountsDataSizeBytes {
			return fmt.Errorf("version 1 loaded accounts data size limit must be present, nonzero and at most %d",
				MaxLoadedAccountsDataSizeBytes)
		}
	}
	return nil
}

// RejectV1HeapRequest refuses a version-1 header that requests a heap size.
func RejectV1HeapRequest(m *Message) error {
	if m.Format == FormatV1 && m.Config.HeapSize != nil {
		return errors.New("version 1 transaction config must not request a heap size")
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
		return fmt.Errorf("priority fee %d lamports exceeds the sponsored maximum %d", fee, maxLamports)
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
