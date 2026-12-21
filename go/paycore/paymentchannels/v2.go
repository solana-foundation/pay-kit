package paymentchannels

// Explicit V2 payment-channel ABI (payment-channels#102; mpp-specs-v2).
//
// Both known programs run the dual-version runtime: V1 and hooked V2 accounts
// load at the same address, so the ABI version is explicit configuration,
// never inferred from the program id. Hooks execute inside the channel
// instruction: a hooked open is openWithHooks (discriminator 10) with the
// compact hook configuration appended to the V1 open data and, per enabled
// fund-phase hook, the target program, its callback authority PDA and the
// hook's extra accounts appended after the V1 accounts.

import (
	"crypto/sha256"
	"fmt"

	"github.com/gagliardetto/solana-go"
)

const (
	// CanaryProgramID is the canary deployment of the payment-channels
	// program (Solex channel "canary").
	CanaryProgramID = "CHNLxBtXw7VPqd5GMcbtVoEbn4ehyaSoiHj56Ao5sWkJ"

	// OpenDiscriminator is the V1 open instruction tag.
	OpenDiscriminator byte = 1
	// TopUpDiscriminator is the V1 topUp instruction tag.
	TopUpDiscriminator byte = 3
	// OpenWithHooksDiscriminator is the V2 hooked open tag.
	OpenWithHooksDiscriminator byte = 10
	// TopUpWithHooksDiscriminator is the V2 hooked topUp tag.
	TopUpWithHooksDiscriminator byte = 11
	// DistributeWithHooksDiscriminator is the V2 hooked distribute tag.
	DistributeWithHooksDiscriminator byte = 12

	// HookDescriptorSize is one slot of the fixed on-account hook layout.
	HookDescriptorSize = 206

	// ChannelVersion1 is the unhooked ABI; ChannelVersion2 the hooked one.
	ChannelVersion1 uint8 = 1
	ChannelVersion2 uint8 = 2

	callbackAuthoritySeed = "channel_hook"
	// fundPhases are the hook slots (preFund, postFund) an open or topUp
	// carries; distributePhases those (preDistribute, postDistribute) a
	// distribute carries.
	fundPhaseFirst       = 0
	distributePhaseFirst = 2
	phasesPerOperation   = 2
)

// Deployment is a known payment-channels program bound to an explicit ABI
// version. Construct it with ResolveDeployment only.
type Deployment struct {
	programID solana.PublicKey
	version   uint8
}

// ProgramID returns the deployment's program.
func (d Deployment) ProgramID() solana.PublicKey { return d.programID }

// Version returns the deployment's ABI version (1 or 2).
func (d Deployment) Version() uint8 { return d.version }

// ResolveDeployment binds a known program to an explicit ABI version: an
// absent version is V1, 2 selects the hooked instruction family. Unknown
// programs and versions fail closed.
func ResolveDeployment(programID solana.PublicKey, version *uint8) (Deployment, error) {
	canary := solana.MustPublicKeyFromBase58(CanaryProgramID)
	if programID != solana.MustPublicKeyFromBase58(ProgramID) && programID != canary {
		return Deployment{}, fmt.Errorf("payment-channel ABI: unknown channel program %s", programID)
	}
	resolved := ChannelVersion1
	if version != nil {
		resolved = *version
	}
	if resolved != ChannelVersion1 && resolved != ChannelVersion2 {
		return Deployment{}, fmt.Errorf("payment-channel ABI: unsupported channel ABI version %d", resolved)
	}
	return Deployment{programID: programID, version: resolved}, nil
}

// EncodeOpenSuffix is the compact hook configuration appended to the open
// data: per slot an enabled byte, then for an enabled slot the target
// program, entrypoint, account count, static-data length, static data and
// each account with its writable flag.
func (c ChannelHooks) EncodeOpenSuffix() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, hookSlotCount*HookDescriptorSize)
	for _, hook := range c.Slots() {
		if hook == nil {
			out = append(out, 0)
			continue
		}
		program := solana.MustPublicKeyFromBase58(hook.ProgramID)
		out = append(out, 1)
		out = append(out, program[:]...)
		out = append(out, hook.Entrypoint[:]...)
		out = append(out, byte(len(hook.Accounts)), byte(len(hook.StaticData)))
		out = append(out, hook.StaticData...)
		for _, account := range hook.Accounts {
			address := solana.MustPublicKeyFromBase58(account.Address)
			out = append(out, address[:]...)
			out = append(out, boolByte(account.Writable))
		}
	}
	return out, nil
}

// EncodeFixed is the canonical fixed on-account representation; unused bytes
// are always zero.
func (c ChannelHooks) EncodeFixed() ([hookSlotCount * HookDescriptorSize]byte, error) {
	var out [hookSlotCount * HookDescriptorSize]byte
	if err := c.Validate(); err != nil {
		return out, err
	}
	for index, hook := range c.Slots() {
		if hook == nil {
			continue
		}
		slot := out[index*HookDescriptorSize : (index+1)*HookDescriptorSize]
		program := solana.MustPublicKeyFromBase58(hook.ProgramID)
		copy(slot[0:32], program[:])
		copy(slot[32:40], hook.Entrypoint[:])
		slot[40] = byte(len(hook.Accounts))
		slot[41] = byte(len(hook.StaticData))
		copy(slot[42:42+len(hook.StaticData)], hook.StaticData)
		for i, account := range hook.Accounts {
			offset := 74 + i*33
			address := solana.MustPublicKeyFromBase58(account.Address)
			copy(slot[offset:offset+32], address[:])
			slot[offset+32] = boolByte(account.Writable)
		}
	}
	return out, nil
}

// ConfigHash is the SHA-256 of the fixed hook layout, a seed of every
// callback authority.
func (c ChannelHooks) ConfigHash() ([32]byte, error) {
	fixed, err := c.EncodeFixed()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(fixed[:]), nil
}

// FindCallbackAuthority derives the capability PDA the program signs for
// one hook phase: ["channel_hook", channel, configHash, phase, target].
func FindCallbackAuthority(channel solana.PublicKey, configHash [32]byte, phase uint8, target solana.PublicKey, programID solana.PublicKey) (solana.PublicKey, error) {
	two := ChannelVersion2
	if _, err := ResolveDeployment(programID, &two); err != nil {
		return solana.PublicKey{}, err
	}
	if phase >= hookSlotCount {
		return solana.PublicKey{}, fmt.Errorf("payment-channel ABI: invalid callback phase %d", phase)
	}
	address, _, err := solana.FindProgramAddress(
		[][]byte{[]byte(callbackAuthoritySeed), channel[:], configHash[:], {phase}, target[:]},
		programID,
	)
	if err != nil {
		return solana.PublicKey{}, fmt.Errorf("derive callback authority: %w", err)
	}
	return address, nil
}

// FundPhaseHookAccounts are the accounts a hooked open or topUp appends after
// the V1 accounts: per enabled fund-phase slot the target program and its
// callback authority (read-only, never signers), then the hook's extras.
func FundPhaseHookAccounts(channel solana.PublicKey, hooks ChannelHooks, programID solana.PublicKey) ([]*solana.AccountMeta, error) {
	return phaseHookAccounts(channel, hooks, programID, fundPhaseFirst)
}

// DistributePhaseHookAccounts are the accounts a hooked distribute appends
// after the recipient accounts: the preDistribute and postDistribute
// bundles, laid out as FundPhaseHookAccounts lays out the fund phases.
func DistributePhaseHookAccounts(channel solana.PublicKey, hooks ChannelHooks, programID solana.PublicKey) ([]*solana.AccountMeta, error) {
	return phaseHookAccounts(channel, hooks, programID, distributePhaseFirst)
}

// phaseHookAccounts is the bundle of the two hook slots starting at first.
func phaseHookAccounts(channel solana.PublicKey, hooks ChannelHooks, programID solana.PublicKey, first int) ([]*solana.AccountMeta, error) {
	if first != fundPhaseFirst && first != distributePhaseFirst {
		return nil, fmt.Errorf("payment-channel ABI: invalid hook phase pair %d", first)
	}
	if err := hooks.ValidateForProgram(programID); err != nil {
		return nil, err
	}
	hash, err := hooks.ConfigHash()
	if err != nil {
		return nil, err
	}
	var out []*solana.AccountMeta
	slots := hooks.Slots()
	for offset, hook := range slots[first : first+phasesPerOperation] {
		if hook == nil {
			continue
		}
		// The callback authority is seeded with the absolute slot index.
		phase := uint8(first + offset)
		target := solana.MustPublicKeyFromBase58(hook.ProgramID)
		authority, err := FindCallbackAuthority(channel, hash, phase, target, programID)
		if err != nil {
			return nil, err
		}
		out = append(out, solana.Meta(target), solana.Meta(authority))
		for _, account := range hook.Accounts {
			address := solana.MustPublicKeyFromBase58(account.Address)
			if address == channel || address == authority {
				return nil, fmt.Errorf("payment-channel ABI: hook extra aliases channel or callback authority")
			}
			meta := solana.Meta(address)
			if account.Writable {
				meta = meta.WRITE()
			}
			out = append(out, meta)
		}
	}
	return out, nil
}

// BuildOpenWithHooksInstruction builds the V2 hooked open: the V1 open with
// discriminator 10, the compact hook configuration appended to its data and
// the fund-phase hook accounts appended to its accounts.
func BuildOpenWithHooksInstruction(params OpenChannelParams, hooks ChannelHooks) (solana.Instruction, error) {
	open, err := BuildOpenInstruction(params)
	if err != nil {
		return nil, err
	}
	programID := resolveProgram(params.ProgramID)
	channel, _, err := FindChannelPDAForProgram(params.Payer, params.Payee, params.Mint, params.AuthorizedSigner, params.Salt, params.OpenSlot, programID)
	if err != nil {
		return nil, err
	}
	return withHooks(open, OpenWithHooksDiscriminator, channel, hooks, programID)
}

// BuildTopUpWithHooksInstruction builds the V2 hooked topUp.
func BuildTopUpWithHooksInstruction(params TopUpParams, hooks ChannelHooks) (solana.Instruction, error) {
	topUp, err := BuildTopUpInstruction(params)
	if err != nil {
		return nil, err
	}
	return withHooks(topUp, TopUpWithHooksDiscriminator, params.Channel, hooks, resolveProgram(params.ProgramID))
}

// BuildDistributeWithHooksInstruction builds the V2 hooked distribute: the
// V1 distribute with discriminator 12 and the distribution-phase hook
// accounts after the recipient accounts. The hooks are mandatory on every
// distribution of a V2 channel, including a zero refund; a plain V1
// distribute never operates on a V2 account.
func BuildDistributeWithHooksInstruction(params DistributeParams, hooks ChannelHooks) (solana.Instruction, error) {
	distribute, err := BuildDistributeInstruction(params)
	if err != nil {
		return nil, err
	}
	return withHooks(distribute, DistributeWithHooksDiscriminator, params.Channel, hooks, resolveProgram(params.ProgramID))
}

// withHooks rewrites a V1 instruction into its hooked V2 form.
func withHooks(base solana.Instruction, discriminator byte, channel solana.PublicKey, hooks ChannelHooks, programID solana.PublicKey) (solana.Instruction, error) {
	data, err := base.Data()
	if err != nil {
		return nil, fmt.Errorf("encode V1 instruction: %w", err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("payment-channel ABI: empty V1 instruction data")
	}
	hooked := append([]byte{discriminator}, data[1:]...)
	if discriminator == OpenWithHooksDiscriminator {
		suffix, err := hooks.EncodeOpenSuffix()
		if err != nil {
			return nil, err
		}
		hooked = append(hooked, suffix...)
	}
	first := fundPhaseFirst
	if discriminator == DistributeWithHooksDiscriminator {
		first = distributePhaseFirst
	}
	extra, err := phaseHookAccounts(channel, hooks, programID, first)
	if err != nil {
		return nil, err
	}
	accounts := append(append([]*solana.AccountMeta{}, base.Accounts()...), extra...)
	return solana.NewInstruction(programID, accounts, hooked), nil
}

func boolByte(value bool) byte {
	if value {
		return 1
	}
	return 0
}
