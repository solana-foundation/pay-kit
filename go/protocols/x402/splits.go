package x402

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"

	solana "github.com/gagliardetto/solana-go"
)

// Exact split payments (scheme_exact_svm.md §5): extra.splits carves
// absolute amounts out of the quoted total for additional recipients, and
// extra.ataCreationRequired / splits[].ataCreationRequired ask the sponsor to
// create a recipient's token account. Terms are validated once, before any
// network operation or signing, into at most nine PaymentLegs.

// Protocol limits, not operator defaults.
const (
	// MaxSplits bounds the additional recipients to eight.
	MaxSplits = 8
	// maxSplitMemoBytes bounds an off-chain split label.
	maxSplitMemoBytes = 566
	// maxAmountDigits is the length of the largest u64.
	maxAmountDigits = 20
)

// Split-term reasons (scheme_exact_svm.md §5).
const (
	ReasonSplitsInvalid                = "invalid_exact_svm_splits_invalid"
	ReasonSplitRemainderNotPositive    = "split_remainder_not_positive"
	ReasonSplitCountExceeded           = "split_count_exceeded"
	ReasonSplitATACreationUnauthorized = "split_ata_creation_not_authorized"
	ReasonSplitLegUnmatched            = "split_leg_unmatched"
	ReasonSplitUnexpectedTransfer      = "split_unexpected_transfer"
	ReasonSplitAuthorityMismatch       = "invalid_exact_svm_payload_split_authority_mismatch"
)

// PaymentLeg is the validated primary remainder or one split, in
// transaction order.
type PaymentLeg struct {
	Owner               solana.PublicKey
	Amount              uint64
	AtaCreationRequired bool
}

// SplitPolicy is what a sponsor commits to (advertised through /supported):
// how many splits it pays signature room for and whether it funds ATA rent.
// The zero value disables both.
type SplitPolicy struct {
	MaxSplits            uint8
	AtaCreationSponsored bool
}

// SplitTerms are the payment terms a leg set is derived from: the offer's
// payTo, amount and asset, and its raw extra.splits and
// extra.ataCreationRequired (nil when absent).
type SplitTerms struct {
	PayTo               string
	Amount              string
	Asset               string
	Splits              json.RawMessage
	AtaCreationRequired json.RawMessage
}

// UsesSplitTerms reports whether the extended transfer and ATA layout
// applies: a non-empty splits value or any ataCreationRequired but false.
func (t SplitTerms) UsesSplitTerms() bool {
	splits := bytes.TrimSpace(t.Splits)
	creation := bytes.TrimSpace(t.AtaCreationRequired)
	usesSplits := len(splits) > 0 && string(splits) != "null" && !emptyJSONArray(splits)
	return usesSplits || (len(creation) > 0 && string(creation) != "false")
}

func emptyJSONArray(raw []byte) bool {
	var entries []json.RawMessage
	return json.Unmarshal(raw, &entries) == nil && entries != nil && len(entries) == 0
}

// splitsInvalid is the reason every malformed term fails with.
func splitsInvalid(detail string) error {
	return VerifyFail(ReasonSplitsInvalid, ReasonSplitsInvalid+": "+detail)
}

// PaymentLegs validates the terms into the primary remainder followed by
// each split. It refuses malformed amounts and owners, a repeated owner, a
// split in another asset, an oversized or non-string label, a non-boolean
// ataCreationRequired, more than eight splits, and splits that leave the
// primary nothing.
func (t SplitTerms) PaymentLegs() ([]PaymentLeg, error) {
	primary, err := legOwner(t.PayTo)
	if err != nil {
		return nil, err
	}
	total, err := legAmount(t.Amount)
	if err != nil {
		return nil, err
	}
	var entries []json.RawMessage
	if raw := bytes.TrimSpace(t.Splits); len(raw) > 0 && string(raw) != "null" {
		if json.Unmarshal(raw, &entries) != nil {
			return nil, splitsInvalid("extra.splits must be an array")
		}
	}
	if len(entries) > MaxSplits {
		return nil, splitsInvalid(fmt.Sprintf("%d splits, at most %d", len(entries), MaxSplits))
	}
	legs := make([]PaymentLeg, 1, len(entries)+1)
	seen := map[solana.PublicKey]bool{primary: true}
	remaining := total
	for _, entry := range entries {
		leg, err := parseLeg(entry, t.Asset)
		if err != nil {
			return nil, err
		}
		if seen[leg.Owner] {
			return nil, splitsInvalid("a recipient appears twice")
		}
		seen[leg.Owner] = true
		if leg.Amount >= remaining {
			return nil, VerifyFail(ReasonSplitRemainderNotPositive,
				ReasonSplitRemainderNotPositive+": splits consume the entire amount")
		}
		remaining -= leg.Amount
		legs = append(legs, leg)
	}
	creation, err := optionalBool(t.AtaCreationRequired)
	if err != nil {
		return nil, err
	}
	legs[0] = PaymentLeg{Owner: primary, Amount: remaining, AtaCreationRequired: creation}
	return legs, nil
}

// ValidatePolicy applies the sponsor's commitments to the terms: at most
// policy.MaxSplits splits, and ATA creation only when the sponsor funds it.
func (t SplitTerms) ValidatePolicy(policy SplitPolicy) ([]PaymentLeg, error) {
	if int(policy.MaxSplits) > MaxSplits {
		return nil, VerifyFail(ReasonSplitCountExceeded, fmt.Sprintf("%s: a sponsor cannot advertise %d splits",
			ReasonSplitCountExceeded, policy.MaxSplits))
	}
	legs, err := t.PaymentLegs()
	if err != nil {
		return nil, err
	}
	if len(legs)-1 > int(policy.MaxSplits) {
		return nil, VerifyFail(ReasonSplitCountExceeded, fmt.Sprintf("%s: %d splits, the sponsor allows %d",
			ReasonSplitCountExceeded, len(legs)-1, policy.MaxSplits))
	}
	for _, leg := range legs {
		if leg.AtaCreationRequired && !policy.AtaCreationSponsored {
			return nil, VerifyFail(ReasonSplitATACreationUnauthorized,
				ReasonSplitATACreationUnauthorized+": the sponsor does not fund ATA creation")
		}
	}
	return legs, nil
}

type rawLeg struct {
	PayTo               *string         `json:"payTo"`
	Amount              json.RawMessage `json:"amount"`
	Asset               json.RawMessage `json:"asset"`
	Memo                json.RawMessage `json:"memo"`
	AtaCreationRequired json.RawMessage `json:"ataCreationRequired"`
}

func parseLeg(entry json.RawMessage, asset string) (PaymentLeg, error) {
	trimmed := bytes.TrimSpace(entry)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return PaymentLeg{}, splitsInvalid("a split must be an object")
	}
	var raw rawLeg
	if json.Unmarshal(trimmed, &raw) != nil || raw.PayTo == nil {
		return PaymentLeg{}, splitsInvalid("a split needs a payTo string")
	}
	owner, err := legOwner(*raw.PayTo)
	if err != nil {
		return PaymentLeg{}, err
	}
	if raw.Asset != nil {
		var legAsset string
		if json.Unmarshal(raw.Asset, &legAsset) != nil || legAsset != asset {
			return PaymentLeg{}, splitsInvalid("a split must pay the offer's asset")
		}
	}
	if raw.Memo != nil {
		var memo *string
		if json.Unmarshal(raw.Memo, &memo) != nil || memo == nil || len(*memo) > maxSplitMemoBytes {
			return PaymentLeg{}, splitsInvalid(fmt.Sprintf("a split label must be a string of at most %d bytes", maxSplitMemoBytes))
		}
	}
	var amountText *string
	if json.Unmarshal(raw.Amount, &amountText) != nil || amountText == nil {
		return PaymentLeg{}, splitsInvalid("a split amount must be a decimal string")
	}
	amount, err := legAmount(*amountText)
	if err != nil {
		return PaymentLeg{}, err
	}
	creation, err := optionalBool(raw.AtaCreationRequired)
	if err != nil {
		return PaymentLeg{}, err
	}
	return PaymentLeg{Owner: owner, Amount: amount, AtaCreationRequired: creation}, nil
}

func legOwner(text string) (solana.PublicKey, error) {
	if len(text) < 32 || len(text) > 44 {
		return solana.PublicKey{}, splitsInvalid("payTo is not a base58 address")
	}
	owner, err := solana.PublicKeyFromBase58(text)
	if err != nil {
		return solana.PublicKey{}, splitsInvalid("payTo is not a base58 address")
	}
	return owner, nil
}

// legAmount accepts a positive u64 in canonical decimal: no sign, no
// fraction, no leading zero.
func legAmount(text string) (uint64, error) {
	if len(text) == 0 || len(text) > maxAmountDigits || text[0] == '0' {
		return 0, splitsInvalid(fmt.Sprintf("amount %q is not a positive integer", text))
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, splitsInvalid(fmt.Sprintf("amount %q is not a positive integer", text))
		}
	}
	value, ok := new(big.Int).SetString(text, 10)
	if !ok || !value.IsUint64() {
		return 0, splitsInvalid(fmt.Sprintf("amount %s exceeds u64", text))
	}
	return value.Uint64(), nil
}

func optionalBool(raw json.RawMessage) (bool, error) {
	trimmed := bytes.TrimSpace(raw)
	switch string(trimmed) {
	case "":
		return false, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, splitsInvalid("ataCreationRequired must be a boolean")
	}
}
