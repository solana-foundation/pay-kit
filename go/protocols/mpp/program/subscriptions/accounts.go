package subscriptions

import (
	"encoding/binary"
	"fmt"

	solana "github.com/gagliardetto/solana-go"
)

// PlanAccount is a decoded Plan account. It is Borsh-encoded with trailing
// bytes the decoder ignores.
type PlanAccount struct {
	Discriminator uint8
	Owner         solana.PublicKey
	Bump          uint8
	Status        uint8
	PlanID        uint64
	Mint          solana.PublicKey
	Amount        uint64
	PeriodHours   uint64
	CreatedAt     int64
	EndTS         int64
	Destinations  [MaxPlanDestinations]solana.PublicKey
	Pullers       [MaxPlanPullers]solana.PublicKey
}

// DecodePlan decodes a Plan account of at least PlanAccountMinLen bytes.
func DecodePlan(data []byte) (PlanAccount, error) {
	if len(data) < PlanAccountMinLen {
		return PlanAccount{}, fmt.Errorf("plan account is %d bytes, expected at least %d", len(data), PlanAccountMinLen)
	}
	plan := PlanAccount{
		Discriminator: data[0],
		Owner:         solana.PublicKeyFromBytes(data[1:33]),
		Bump:          data[33],
		Status:        data[34],
		PlanID:        binary.LittleEndian.Uint64(data[35:43]),
		Mint:          solana.PublicKeyFromBytes(data[43:75]),
		Amount:        binary.LittleEndian.Uint64(data[75:83]),
		PeriodHours:   binary.LittleEndian.Uint64(data[83:91]),
		CreatedAt:     int64(binary.LittleEndian.Uint64(data[91:99])),
		EndTS:         int64(binary.LittleEndian.Uint64(data[99:107])),
	}
	offset := 107
	for i := range plan.Destinations {
		plan.Destinations[i] = solana.PublicKeyFromBytes(data[offset : offset+32])
		offset += 32
	}
	for i := range plan.Pullers {
		plan.Pullers[i] = solana.PublicKeyFromBytes(data[offset : offset+32])
		offset += 32
	}
	return plan, nil
}

// NonZero returns the set slots of a fixed-size Plan whitelist; the default
// (all-zero) key marks an empty slot.
func NonZero(keys []solana.PublicKey) []solana.PublicKey {
	out := make([]solana.PublicKey, 0, len(keys))
	for _, key := range keys {
		if !key.IsZero() {
			out = append(out, key)
		}
	}
	return out
}

// ParseSubscriptionAuthorityInitID returns init_id of a
// SubscriptionAuthority account, checking only its length.
func ParseSubscriptionAuthorityInitID(data []byte) (int64, error) {
	if len(data) != SubscriptionAuthorityLen {
		return 0, fmt.Errorf("unexpected SubscriptionAuthority length: got %d, expected %d", len(data), SubscriptionAuthorityLen)
	}
	return int64(binary.LittleEndian.Uint64(data[subscriptionAuthorityInitIDOffset:])), nil
}

// DecodeSubscriptionAuthorityInitID returns init_id of a
// SubscriptionAuthority account, also checking its discriminator.
func DecodeSubscriptionAuthorityInitID(data []byte) (int64, error) {
	initID, err := ParseSubscriptionAuthorityInitID(data)
	if err != nil {
		return 0, err
	}
	if data[0] != 0 {
		return 0, fmt.Errorf("invalid SubscriptionAuthority discriminator: %d", data[0])
	}
	return initID, nil
}

// SubscriptionDelegation is the part of an on-chain SubscriptionDelegation
// the server checks.
type SubscriptionDelegation struct {
	Subscriber           solana.PublicKey
	Plan                 solana.PublicKey
	AuthorityInitID      int64
	AmountPerPeriod      uint64
	PeriodHours          uint64
	AmountPulledInPeriod uint64
	CurrentPeriodStartTS int64
	// ExpiresAtTS is when a scheduled cancellation takes effect; 0 means
	// none is scheduled.
	ExpiresAtTS int64
}

// DecodeSubscriptionDelegation decodes a v1 SubscriptionDelegation of
// exactly SubscriptionDelegationLen bytes.
func DecodeSubscriptionDelegation(data []byte) (SubscriptionDelegation, error) {
	if len(data) != SubscriptionDelegationLen {
		return SubscriptionDelegation{}, fmt.Errorf(
			"unexpected SubscriptionDelegation length: %d bytes (expected %d)", len(data), SubscriptionDelegationLen)
	}
	if data[0] != SubscriptionDelegationDiscriminator || data[1] != SubscriptionDelegationVersion {
		return SubscriptionDelegation{}, fmt.Errorf(
			"invalid SubscriptionDelegation discriminator/version: %d/%d", data[0], data[1])
	}
	u64 := func(offset int) uint64 { return binary.LittleEndian.Uint64(data[offset : offset+8]) }
	// Layout after the 99-byte header prefix: init_id, amount, period_hours,
	// created_at, pulled, current_period_start_ts, expires_at_ts.
	return SubscriptionDelegation{
		Subscriber:           solana.PublicKeyFromBytes(data[3:35]),
		Plan:                 solana.PublicKeyFromBytes(data[35:67]),
		AuthorityInitID:      int64(u64(99)),
		AmountPerPeriod:      u64(107),
		PeriodHours:          u64(115),
		AmountPulledInPeriod: u64(131),
		CurrentPeriodStartTS: int64(u64(139)),
		ExpiresAtTS:          int64(u64(147)),
	}, nil
}
