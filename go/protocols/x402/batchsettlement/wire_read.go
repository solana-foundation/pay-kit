package batchsettlement

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// ErrWire is wrapped by every wire object that does not parse as the
// scheme's type: a required field missing or null, a field of the wrong
// JSON type, or an integer out of range. Unknown fields are ignored.
var ErrWire = errors.New("invalid batch-settlement wire object")

func wireErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrWire, fmt.Sprintf(format, args...))
}

// decodeValue decodes JSON keeping numbers exact (json.Number), so integer
// fields are refused when fractional or out of range instead of rounded.
func decodeValue(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, wireErr("%v", err)
	}
	if decoder.More() {
		return nil, wireErr("trailing data after the JSON value")
	}
	return value, nil
}

// object is a JSON object read strictly: a key that is absent or null is
// "missing".
type object struct {
	fields map[string]any
	what   string
}

func asObject(value any, what string) (object, error) {
	fields, ok := value.(map[string]any)
	if !ok {
		return object{}, wireErr("%s must be a JSON object", what)
	}
	return object{fields: fields, what: what}, nil
}

func (o object) get(key string) (any, bool) {
	value, ok := o.fields[key]
	return value, ok && value != nil
}

func (o object) required(key string) (any, error) {
	value, ok := o.get(key)
	if !ok {
		return nil, wireErr("%s: missing field `%s`", o.what, key)
	}
	return value, nil
}

func (o object) str(key string) (string, error) {
	value, err := o.required(key)
	if err != nil {
		return "", err
	}
	text, ok := value.(string)
	if !ok {
		return "", wireErr("%s.%s must be a string", o.what, key)
	}
	return text, nil
}

func (o object) optStr(key string) (*string, error) {
	if _, ok := o.get(key); !ok {
		return nil, nil
	}
	text, err := o.str(key)
	return &text, err
}

func (o object) boolean(key string) (bool, error) {
	value, err := o.required(key)
	if err != nil {
		return false, err
	}
	flag, ok := value.(bool)
	if !ok {
		return false, wireErr("%s.%s must be a boolean", o.what, key)
	}
	return flag, nil
}

// integer parses a JSON integer within [low, high]; fractions, exponents and
// non-numbers are refused.
func integer(value any, low, high int64, label string) (int64, error) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, wireErr("%s must be an integer in %d..=%d", label, low, high)
	}
	parsed, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil || parsed < low || parsed > high {
		return 0, wireErr("%s must be an integer in %d..=%d", label, low, high)
	}
	return parsed, nil
}

func unsigned(value any, label string) (uint64, error) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, wireErr("%s must be an integer in 0..=%d", label, uint64(math.MaxUint64))
	}
	parsed, err := strconv.ParseUint(string(number), 10, 64)
	if err != nil {
		return 0, wireErr("%s must be an integer in 0..=%d", label, uint64(math.MaxUint64))
	}
	return parsed, nil
}

func (o object) u64(key string) (uint64, error) {
	value, err := o.required(key)
	if err != nil {
		return 0, err
	}
	return unsigned(value, o.what+"."+key)
}

func (o object) optU64(key string) (*uint64, error) {
	if _, ok := o.get(key); !ok {
		return nil, nil
	}
	value, err := o.u64(key)
	return &value, err
}

func (o object) u32(key string) (uint32, error) {
	value, err := o.required(key)
	if err != nil {
		return 0, err
	}
	label := o.what + "." + key
	number, ok := value.(json.Number)
	if !ok {
		return 0, wireErr("%s must be an integer in 0..=%d", label, uint32(math.MaxUint32))
	}
	// ParseUint with bitSize 32 bounds the value, so the conversion below
	// cannot truncate.
	parsed, err := strconv.ParseUint(string(number), 10, 32)
	if err != nil {
		return 0, wireErr("%s must be an integer in 0..=%d", label, uint32(math.MaxUint32))
	}
	return uint32(parsed), nil
}

func (o object) optU32(key string) (*uint32, error) {
	if _, ok := o.get(key); !ok {
		return nil, nil
	}
	value, err := o.u32(key)
	return &value, err
}

func (o object) i64(key string) (int64, error) {
	value, err := o.required(key)
	if err != nil {
		return 0, err
	}
	return integer(value, math.MinInt64, math.MaxInt64, o.what+"."+key)
}

// optObject parses an optional nested object with parse.
func optObject[T any](o object, key string, parse func(any) (T, error)) (*T, error) {
	value, ok := o.get(key)
	if !ok {
		return nil, nil
	}
	parsed, err := parse(value)
	if err != nil {
		return nil, err
	}
	return &parsed, nil
}

// withdrawDelay reads extra.withdrawDelay: any JSON number parses, so a
// fractional or negative value is refused with the range code rather than
// as malformed.
func withdrawDelay(value any) (uint32, error) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, wireErr("extra.withdrawDelay must be a number")
	}
	parsed, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil || parsed < 0 || parsed > math.MaxUint32 {
		return 0, fail(CodeWithdrawDelayOutOfRange, fmt.Sprintf(
			"withdrawDelay %s is not an integer number of seconds from %d through %d",
			number, MinWithdrawDelaySeconds, MaxWithdrawDelaySeconds))
	}
	return uint32(parsed), nil
}

func transactionVersions(value any) ([]txv1.Version, error) {
	entries, ok := value.([]any)
	if !ok {
		return nil, wireErr("extra.transactionVersions must be an array")
	}
	versions := make([]txv1.Version, 0, len(entries))
	for _, entry := range entries {
		raw, err := integer(entry, math.MinInt64, math.MaxInt64, "extra.transactionVersions entry")
		if err != nil {
			return nil, wireErr("unsupported transaction version %v", entry)
		}
		version, err := txv1.ParseVersion(raw)
		if err != nil {
			return nil, wireErr("%v", err)
		}
		versions = append(versions, version)
	}
	return versions, nil
}

// put sets an optional field, skipping nil (skip_serializing_if).
func put[T any](out map[string]any, key string, value *T) {
	if value != nil {
		out[key] = *value
	}
}

// ParseAmount parses an atomic-unit amount carried on the wire as a decimal
// u64 string.
func ParseAmount(value, label string) (uint64, error) {
	if value == "" {
		return 0, fmt.Errorf("invalid %s: %q", label, value)
	}
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("invalid %s: %q", label, value)
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %q", label, value)
	}
	return parsed, nil
}
