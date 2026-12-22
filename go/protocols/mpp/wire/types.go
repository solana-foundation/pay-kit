package wire

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf16"
)

// MethodName identifies a payment method.
type MethodName string

// NewMethodName normalizes method names to lowercase.
func NewMethodName(name string) MethodName { return MethodName(strings.ToLower(name)) }

// IsValid returns true when the method is lowercase ASCII letters.
func (m MethodName) IsValid() bool {
	if m == "" {
		return false
	}
	for _, ch := range m {
		if ch < 'a' || ch > 'z' {
			return false
		}
	}
	return true
}

// IntentName identifies a payment intent.
type IntentName string

// NewIntentName normalizes intent names to lowercase.
func NewIntentName(name string) IntentName { return IntentName(strings.ToLower(name)) }

// IsCharge returns whether the intent is the charge intent.
func (i IntentName) IsCharge() bool { return strings.EqualFold(string(i), "charge") }

// IsSession returns whether the intent is the session intent.
func (i IntentName) IsSession() bool { return strings.EqualFold(string(i), "session") }

// Base64URLJSON preserves a base64url-encoded JSON blob.
type Base64URLJSON struct {
	// raw is the base64url-encoded JSON kept verbatim as it appeared on
	// the wire (never re-encoded), so the HMAC challenge ID computed over
	// it stays byte-stable; "" means the value is absent.
	raw string
}

// NewBase64URLJSONRaw creates a value from a raw base64url string.
func NewBase64URLJSONRaw(raw string) Base64URLJSON { return Base64URLJSON{raw: raw} }

// NewBase64URLJSONValue encodes a value as RFC 8785 canonical JSON and
// base64url. The canonical form sorts object keys lexicographically, emits no
// insignificant whitespace, and — critically — does NOT escape the
// HTML-sensitive characters < > & that Go's encoding/json escapes by default.
// This matches the canonical mpp-tools golden so the HMAC challenge-ID derived
// from the encoded request is byte-identical across SDKs.
func NewBase64URLJSONValue(value any) (Base64URLJSON, error) {
	canonicalRaw, err := CanonicalJSON(value)
	if err != nil {
		return Base64URLJSON{}, err
	}
	return Base64URLJSON{raw: Base64URLEncode(canonicalRaw)}, nil
}

// CanonicalJSON returns the RFC 8785 (JCS) bytes of value: it is marshalled
// with encoding/json, re-read with json.Number so integers keep their exact
// text, and written with sorted keys, no whitespace and no HTML escaping.
// Byte-level agreement across SDKs (signed messages, challenge requests)
// depends on this one encoder.
func CanonicalJSON(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var generic any
	if err := decoder.Decode(&generic); err != nil {
		return nil, err
	}
	return canonicalJSON(generic)
}

// canonicalJSON serializes a generic JSON value following RFC 8785 (JSON
// Canonicalization Scheme): object members sorted by key, arrays in order, no
// insignificant whitespace, and no HTML escaping of < > & (json.Marshal escapes
// these by default; SetEscapeHTML(false) disables that).
func canonicalJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// utf16Less reports whether a sorts before b under RFC 8785 §3.2.3 — a
// pairwise comparison of the strings interpreted as sequences of UTF-16
// code units. Encoded supplementary-plane characters (U+10000..U+10FFFF)
// are split into surrogate pairs; lone surrogates are forbidden by the
// spec but tolerated here by treating them as their own code unit
// (matching the order they would sort as half-pairs under any sane
// comparison), since the JCS encoder is the boundary that already
// rejects lone surrogates in strings.
func utf16Less(a, b string) bool {
	ar := utf16.Encode([]rune(a))
	br := utf16.Encode([]rune(b))
	n := len(ar)
	if len(br) < n {
		n = len(br)
	}
	for i := 0; i < n; i++ {
		if ar[i] != br[i] {
			return ar[i] < br[i]
		}
	}
	return len(ar) < len(br)
}

func writeCanonical(buf *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		// RFC 8785 §3.2.3: object members are sorted into lexicographic
		// order by their member names, and "comparisons of member names
		// are performed as sequences of UTF-16 code units." Go's default
		// string comparison is byte-wise (which agrees with UTF-16 for
		// ASCII) but diverges for non-ASCII BMP characters (it sorts by
		// Unicode code point) and for supplementary-plane characters
		// (which Go encodes as multi-byte UTF-8 rather than as the UTF-16
		// surrogate pairs the spec mandates). For example, 😂 (U+1F602)
		// must sort BEFORE Hebrew-letter combining sequences (BMP) under
		// UTF-16 because the high surrogate 0xD83D is below any BMP
		// code point; Go's default would put the BMP key first. Walking
		// the strings as UTF-16 code units recovers the spec ordering.
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalScalar(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonical(buf, v[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	default:
		return writeCanonicalScalar(buf, value)
	}
}

// writeCanonicalScalar writes a scalar (string, json.Number, bool, nil) without
// HTML escaping, matching RFC 8785 string serialization.
func writeCanonicalScalar(buf *bytes.Buffer, value any) error {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return err
	}
	// json.Encoder appends a trailing newline; drop it.
	if buf.Len() > 0 && buf.Bytes()[buf.Len()-1] == '\n' {
		buf.Truncate(buf.Len() - 1)
	}
	return nil
}

// Raw returns the raw base64url value.
func (b Base64URLJSON) Raw() string { return b.raw }

// IsEmpty returns whether the raw value is empty.
func (b Base64URLJSON) IsEmpty() bool { return b.raw == "" }

// Decode decodes the JSON into out.
func (b Base64URLJSON) Decode(out any) error {
	payload, err := Base64URLDecode(b.raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, out)
}

// DecodeValue decodes the JSON into a generic map.
func (b Base64URLJSON) DecodeValue() (map[string]any, error) {
	var out map[string]any
	if err := b.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// MarshalJSON emits the embedded base64url-encoded JSON string so the
// outer document keeps the canonical wire form.
func (b Base64URLJSON) MarshalJSON() ([]byte, error) {
	return json.Marshal(b.raw)
}

// UnmarshalJSON reads a base64url-encoded JSON string into the value.
func (b *Base64URLJSON) UnmarshalJSON(data []byte) error {
	return json.Unmarshal(data, &b.raw)
}

// Base64URLEncode encodes bytes with URL-safe base64 and no padding.
func Base64URLEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// Base64URLDecode decodes both URL-safe and standard base64 with or without padding.
func Base64URLDecode(input string) ([]byte, error) {
	normalized := strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(input)
	return base64.RawURLEncoding.DecodeString(normalized)
}

// ReceiptStatus is the status of a payment receipt.
type ReceiptStatus string

const (
	// ReceiptStatusSuccess indicates a completed payment.
	ReceiptStatusSuccess ReceiptStatus = "success"
)
