package paymentchannels

// V2 payment-channel hook descriptors (payment-channels#102; mpp-specs-v2).
//
// Hooks execute inside the channel instruction; they are never emitted as
// independent transaction instructions. The JSON shape is the challenge's
// methodDetails.channelHooks and is strict: unknown fields, a wrong-length
// entrypoint and a signer flag on a hook account are refused, because a
// field an SDK drops silently changes the hook policy the payer funds.

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/gagliardetto/solana-go"
)

const (
	// MaxHookAccounts bounds the extra accounts one hook may name.
	MaxHookAccounts = 4
	// MaxHookStaticData bounds the static data one hook carries.
	MaxHookStaticData = 32
	// HookEntrypointSize is the fixed entrypoint selector length.
	HookEntrypointSize = 8
	// hookSlotCount is the number of hook slots, in ABI order.
	hookSlotCount = 4
)

// HookAccount is one extra account a hook receives. Callback accounts never
// acquire signer privileges, so the wire carries no signer flag.
type HookAccount struct {
	Address  string `json:"address"`
	Writable bool   `json:"writable"`
}

// HookBytes is a byte string carried on the wire as a JSON array of integers
// (encoding/json would otherwise emit base64 for []byte).
type HookBytes []byte

// MarshalJSON encodes the bytes as a JSON array of integers.
func (b HookBytes) MarshalJSON() ([]byte, error) {
	values := make([]int, len(b))
	for i, v := range b {
		values[i] = int(v)
	}
	return json.Marshal(values)
}

// UnmarshalJSON decodes a JSON array of integers in 0..255.
func (b *HookBytes) UnmarshalJSON(data []byte) error {
	var values []uint8Value
	if err := json.Unmarshal(data, &values); err != nil {
		return fmt.Errorf("hook bytes must be an array of integers 0..255: %w", err)
	}
	out := make([]byte, len(values))
	for i, v := range values {
		out[i] = byte(v)
	}
	*b = out
	return nil
}

// uint8Value decodes one JSON integer in 0..255 (encoding/json decodes a
// []uint8 from base64, never from an array).
type uint8Value uint8

func (v *uint8Value) UnmarshalJSON(data []byte) error {
	var n uint8
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	*v = uint8Value(n)
	return nil
}

// HookDescriptor is one enabled hook slot.
type HookDescriptor struct {
	ProgramID  string
	Entrypoint [HookEntrypointSize]byte
	Accounts   []HookAccount
	StaticData HookBytes
}

type hookDescriptorJSON struct {
	ProgramID  *string        `json:"programId"`
	Entrypoint *HookBytes     `json:"entrypoint"`
	Accounts   []hookAccountJ `json:"accounts"`
	StaticData HookBytes      `json:"staticData"`
}

type hookAccountJ struct {
	Address  *string `json:"address"`
	Writable *bool   `json:"writable"`
}

// MarshalJSON always emits accounts and staticData, as the reference does.
func (h HookDescriptor) MarshalJSON() ([]byte, error) {
	accounts := h.Accounts
	if accounts == nil {
		accounts = []HookAccount{}
	}
	static := h.StaticData
	if static == nil {
		static = HookBytes{}
	}
	return json.Marshal(struct {
		ProgramID  string        `json:"programId"`
		Entrypoint HookBytes     `json:"entrypoint"`
		Accounts   []HookAccount `json:"accounts"`
		StaticData HookBytes     `json:"staticData"`
	}{h.ProgramID, HookBytes(h.Entrypoint[:]), accounts, static})
}

// UnmarshalJSON decodes one descriptor strictly.
func (h *HookDescriptor) UnmarshalJSON(data []byte) error {
	var wire hookDescriptorJSON
	if err := decodeStrictJSON(data, &wire); err != nil {
		return fmt.Errorf("invalid hook descriptor (accounts carry address and writable only): %w", err)
	}
	if wire.ProgramID == nil || wire.Entrypoint == nil {
		return fmt.Errorf("invalid hook descriptor: programId and entrypoint are required")
	}
	if len(*wire.Entrypoint) != HookEntrypointSize {
		return fmt.Errorf("invalid hook descriptor: entrypoint must be exactly %d bytes", HookEntrypointSize)
	}
	out := HookDescriptor{ProgramID: *wire.ProgramID, StaticData: wire.StaticData}
	copy(out.Entrypoint[:], *wire.Entrypoint)
	for _, account := range wire.Accounts {
		if account.Address == nil || account.Writable == nil {
			return fmt.Errorf("invalid hook descriptor: hook accounts require address and writable")
		}
		out.Accounts = append(out.Accounts, HookAccount{Address: *account.Address, Writable: *account.Writable})
	}
	*h = out
	return nil
}

// ChannelHooks is the four-slot hook policy of a V2 channel. Slot order is
// part of the ABI, independent of JSON object key order.
type ChannelHooks struct {
	PreFund        *HookDescriptor `json:"preFund,omitempty"`
	PostFund       *HookDescriptor `json:"postFund,omitempty"`
	PreDistribute  *HookDescriptor `json:"preDistribute,omitempty"`
	PostDistribute *HookDescriptor `json:"postDistribute,omitempty"`
}

// UnmarshalJSON refuses unknown slots.
func (c *ChannelHooks) UnmarshalJSON(data []byte) error {
	type plain ChannelHooks
	var out plain
	if err := decodeStrictJSON(data, &out); err != nil {
		return fmt.Errorf("invalid channelHooks: %w", err)
	}
	*c = ChannelHooks(out)
	return nil
}

// Slots returns the hook slots in ABI order.
func (c ChannelHooks) Slots() [hookSlotCount]*HookDescriptor {
	return [hookSlotCount]*HookDescriptor{c.PreFund, c.PostFund, c.PreDistribute, c.PostDistribute}
}

// IsEmpty reports whether no slot is enabled.
func (c ChannelHooks) IsEmpty() bool {
	for _, slot := range c.Slots() {
		if slot != nil {
			return false
		}
	}
	return true
}

// Validate checks the bounds and aliasing rules of every enabled hook.
func (c ChannelHooks) Validate() error {
	for _, hook := range c.Slots() {
		if hook == nil {
			continue
		}
		program, err := solana.PublicKeyFromBase58(hook.ProgramID)
		if err != nil {
			return fmt.Errorf("payment-channel ABI: invalid hook programId: %w", err)
		}
		if program.IsZero() {
			return fmt.Errorf("payment-channel ABI: enabled hook has zero or self target program")
		}
		if len(hook.Accounts) > MaxHookAccounts || len(hook.StaticData) > MaxHookStaticData {
			return fmt.Errorf("payment-channel ABI: hook exceeds account or static-data bounds")
		}
		seen := make(map[solana.PublicKey]struct{}, len(hook.Accounts))
		for _, account := range hook.Accounts {
			address, err := solana.PublicKeyFromBase58(account.Address)
			if err != nil {
				return fmt.Errorf("payment-channel ABI: invalid hook account: %w", err)
			}
			if _, dup := seen[address]; dup || address == program {
				return fmt.Errorf("payment-channel ABI: duplicate or target-aliasing hook account")
			}
			seen[address] = struct{}{}
		}
	}
	return nil
}

// ValidateForProgram also refuses a hook that targets the channel program.
func (c ChannelHooks) ValidateForProgram(programID solana.PublicKey) error {
	if err := c.Validate(); err != nil {
		return err
	}
	for _, hook := range c.Slots() {
		if hook != nil && hook.ProgramID == programID.String() {
			return fmt.Errorf("payment-channel ABI: enabled hook has zero or self target program")
		}
	}
	return nil
}

// decodeStrictJSON decodes one JSON value, refusing unknown fields and
// trailing data.
func decodeStrictJSON(data []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if decoder.More() {
		return fmt.Errorf("trailing data after JSON value")
	}
	return nil
}
