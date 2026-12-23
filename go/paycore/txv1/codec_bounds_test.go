package txv1

import (
	"encoding/base64"
	"runtime"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
)

// allocatedBytes is the heap the call allocates.
func allocatedBytes(call func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	call()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// TestDecodeRefusesWiresOverTheLargestTransaction: no transaction of any
// version exceeds MaxWireBytes, so a larger payload is refused before its
// bytes are decoded or anything is allocated from them.
func TestDecodeRefusesWiresOverTheLargestTransaction(t *testing.T) {
	huge := strings.Repeat("A", 1<<20) // 768 KiB once decoded
	var err error
	allocated := allocatedBytes(func() { _, err = DecodeBase64(huge) })
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("error = %v, want the size ceiling", err)
	}
	if allocated > 64<<10 {
		t.Fatalf("refusing an oversized payload allocated %d bytes", allocated)
	}
	if _, err := Decode(make([]byte, MaxWireBytes+1)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("raw error = %v, want the size ceiling", err)
	}
	over := base64.StdEncoding.EncodeToString(make([]byte, MaxWireBytes+1))
	if _, err := DecodeBase64(over); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("one byte over: error = %v, want the size ceiling", err)
	}
	// At the ceiling the payload reaches the decoder (and fails there, as
	// zero bytes are no transaction).
	at := base64.StdEncoding.EncodeToString(make([]byte, MaxWireBytes))
	if _, err := DecodeBase64(at); err == nil || strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("at the ceiling: error = %v, want a decode error", err)
	}
}

// v1Head is a version-1 message up to its instruction and address counts.
func v1Head(instructions, addresses byte) []byte {
	head := []byte{v1Prefix, 1, 0, 0, 0, 0, 0, 0}
	head = append(head, make([]byte, 32)...)
	return append(head, instructions, addresses)
}

// TestDecodeV1RefusesCountsTheInputCannotHold: a count prefix is checked
// against the bytes left before anything is sized from it.
func TestDecodeV1RefusesCountsTheInputCannotHold(t *testing.T) {
	cases := []struct {
		name string
		wire []byte
		want string
	}{
		{"255 instruction heads, none present", v1Head(255, 0), "instruction count"},
		{"255 addresses, none present", v1Head(0, 255), "address count"},
		{"one instruction head short", append(v1Head(2, 0), 0, 0, 0, 0), "instruction count"},
	}
	for _, tc := range cases {
		if _, err := Decode(tc.wire); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
	// Positive control: the largest instruction count a real message holds
	// still decodes.
	signer := newSigner(9)
	instructions := make([]solana.Instruction, V1MaxInstructions)
	for i := range instructions {
		instructions[i] = memo("")
	}
	tx, err := BuildPartiallySigned(V1, signer.PublicKey(), instructions, solana.Hash{4}, Config{}, signer)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(tx.Bytes())
	if err != nil || len(decoded.Message.Instructions) != V1MaxInstructions {
		t.Fatalf("decode %d instructions: %v", V1MaxInstructions, err)
	}
}
