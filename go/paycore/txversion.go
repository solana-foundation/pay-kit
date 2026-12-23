package paycore

import (
	"bytes"
	"fmt"
)

// TxVersion is the wire form of a Solana transaction message version the
// SDK builds and advertises: 0 or 1 (SIMD-0385). It serializes as the integer the Wallet
// Standard uses for supportedTransactionVersions. "legacy" is deliberately
// not representable: legacy (unprefixed) messages are never built or
// advertised, and a server that still accepts one from an existing client
// polices it as version 0. The version policy itself lives in
// paycore/txv1 (txv1.Accepted, txv1.NegotiateAdvertised).
type TxVersion uint8

const (
	// TxVersionV0 is the version-0 message: static keys only in this SDK,
	// ComputeBudget instructions in the body, 1232-byte packet limit.
	TxVersionV0 TxVersion = 0
	// TxVersionV1 is the version-1 message: the compute budget lives in the
	// message header, no address lookup tables, 4096-byte limit.
	TxVersionV1 TxVersion = 1
)

// ErrCodeUnsupportedTxVersion marks a transaction or build whose message
// version the counterparty does not accept, or an advertisement no version
// can be built for.
const ErrCodeUnsupportedTxVersion ErrorCode = "unsupported-version"

// UnmarshalJSON accepts only the JSON integers 0 and 1. Strings ("legacy",
// "1"), booleans, fractions and exponents are refused: the field is the
// Wallet Standard integer, nothing else (mpp-specs-txv1, scheme_exact_svm.md
// §1.5).
func (v *TxVersion) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	switch string(trimmed) {
	case "0":
		*v = TxVersionV0
		return nil
	case "1":
		*v = TxVersionV1
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] >= '0' && trimmed[0] <= '9' && !bytes.ContainsAny(trimmed, ".eE") {
		return fmt.Errorf("unsupported transaction version %s", trimmed)
	}
	return fmt.Errorf("transaction version must be the integer 0 or 1, got %s", trimmed)
}

// MarshalJSON writes the Wallet Standard integer.
func (v TxVersion) MarshalJSON() ([]byte, error) {
	if v != TxVersionV0 && v != TxVersionV1 {
		return nil, fmt.Errorf("unsupported transaction version %d", uint8(v))
	}
	return []byte{'0' + byte(v)}, nil
}

// String is the decimal version number.
func (v TxVersion) String() string { return fmt.Sprintf("%d", uint8(v)) }
