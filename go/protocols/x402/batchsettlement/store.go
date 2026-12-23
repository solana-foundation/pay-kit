package batchsettlement

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// The store holds the only record of what a client has been charged
// (chargedCumulativeAmount), so production servers must back it durably. A
// record also carries the deployment binding it was written under, the
// confirmed grace period, the newest onchain observation, and the durable
// authorization stages that give one voucher exactly one outcome across
// crashes: a reservation (taken before the handler runs, with a lease),
// handler succeeded (past it a retry only finishes), committed (watermark
// advanced). Mirrors the batch half of the Rust kit's core::store::ChannelState.

// ErrStore is wrapped by every store transition a record refuses.
var ErrStore = errors.New("batch channel store")

func storeErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrStore, fmt.Sprintf(format, args...))
}

// ChannelBinding is the deployment a record was written under. An empty
// field is not recorded (a record that predates it) and binds nothing.
type ChannelBinding struct {
	Scheme    string
	PayTo     string
	Network   string
	ProgramID string
}

// IsComplete reports whether every field is recorded.
func (b ChannelBinding) IsComplete() bool {
	return b.PayTo != "" && b.Network != "" && b.ProgramID != ""
}

func (b ChannelBinding) mismatch(current ChannelBinding) string {
	differs := func(ours, theirs string) bool { return ours != "" && theirs != "" && ours != theirs }
	switch {
	case b.Scheme != current.Scheme:
		return "scheme"
	case differs(b.PayTo, current.PayTo):
		return "payTo"
	case differs(b.Network, current.Network):
		return "network"
	case differs(b.ProgramID, current.ProgramID):
		return "programId"
	}
	return ""
}

func (b ChannelBinding) filledFrom(current ChannelBinding) ChannelBinding {
	fill := func(ours, theirs string) string {
		if ours != "" {
			return ours
		}
		return theirs
	}
	return ChannelBinding{
		Scheme: b.Scheme, PayTo: fill(b.PayTo, current.PayTo),
		Network: fill(b.Network, current.Network), ProgramID: fill(b.ProgramID, current.ProgramID),
	}
}

// PendingSetup is a setup (open or top-up) transaction recorded before it
// is broadcast.
type PendingSetup struct {
	PayerSignature   string
	Deposit          uint64
	OpensChannel     bool
	ExpiresAtSeconds int64
}

// PendingAuthorization is a reserved authorization whose handler has not
// finished committing.
type PendingAuthorization struct {
	AuthorizationID    string
	RequestFingerprint string
	Amount             uint64
	Cumulative         uint64
	Sequence           uint64
	ExpiresAtSeconds   int64
	HandlerSucceeded   bool
}

// ReservationToken proves that a store transition reserved one
// authorization stepping to cumulative. Only the store mints one, so a
// commit cannot run without its reservation.
type ReservationToken struct {
	authorizationID    string
	requestFingerprint string
	cumulative         uint64
	sequence           uint64
}

// Reservation is the outcome of asking to reserve an authorization.
type Reservation uint8

// Reservation outcomes.
const (
	ReservationReserved Reservation = iota
	ReservationInProgress
	ReservationHandlerSucceeded
	ReservationCommitted
	ReservationConflict
	ReservationAbandoned
	ReservationStale
	ReservationClosing
)

// AuthorizationRequest is one request asking to step the watermark by
// Amount to Cumulative.
type AuthorizationRequest struct {
	AuthorizationID    string
	RequestFingerprint string
	Amount             uint64
	Cumulative         uint64
	LeaseSeconds       int64
	NowSeconds         int64
}

// CommittedAuthorization is a committed authorization.
type CommittedAuthorization struct {
	AuthorizationID    string
	RequestFingerprint string
	Amount             uint64
	Cumulative         uint64
	VoucherSignature   string
	// Response is the settlement response that answered it, replayed to a retry.
	Response *SettlementResponse
}

// Lifecycle is the channel lifecycle an onchain observation reports.
type Lifecycle uint8

const (
	// LifecycleOpen is an open channel.
	LifecycleOpen Lifecycle = iota
	// LifecycleClosing is a channel the payer started closing.
	LifecycleClosing
	// LifecycleTerminal is a sealed or distributed channel.
	LifecycleTerminal
)

// ChannelRecord is the server's record of one payment channel.
type ChannelRecord struct {
	ChannelID       string
	PayerAuthorizer string
	Payer           string
	RentPayer       string
	Deposit         uint64
	// Cumulative is the charged watermark (chargedCumulativeAmount).
	Cumulative              uint64
	Sealed                  bool
	CloseRequestedAtSeconds *int64
	HighestVoucherSignature *string
	HighestVoucherExpiresAt *int64
	OpenSlot                *uint64
	SettledOnChain          uint64
	DistributedOnChain      uint64
	LastActivityAtSeconds   int64
	ProcessedTopUpSigs      []string
	PendingSetup            *PendingSetup
	Pending                 []PendingAuthorization
	Committed               []CommittedAuthorization
	NextSequence            uint64
	Binding                 *ChannelBinding
	// GracePeriodSeconds is the confirmed onchain grace period, nil until read.
	GracePeriodSeconds *uint32
	ObservedSlot       uint64
	ObservedAtSeconds  int64
	// ReceiverBinding is the receiver authorizer the channel's open bound (spec §3).
	ReceiverBinding *string
}

// MaxCommittedAuthorizations is the committed authorizations retained per
// channel. Dropping one only costs its cached response: the watermark rule
// still refuses the stale voucher.
const MaxCommittedAuthorizations = 64

func clonePtr[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// Clone returns a deep copy.
func (r *ChannelRecord) Clone() *ChannelRecord {
	if r == nil {
		return nil
	}
	out := *r
	out.CloseRequestedAtSeconds = clonePtr(r.CloseRequestedAtSeconds)
	out.HighestVoucherSignature = clonePtr(r.HighestVoucherSignature)
	out.HighestVoucherExpiresAt = clonePtr(r.HighestVoucherExpiresAt)
	out.OpenSlot = clonePtr(r.OpenSlot)
	out.ProcessedTopUpSigs = append([]string(nil), r.ProcessedTopUpSigs...)
	out.PendingSetup = clonePtr(r.PendingSetup)
	out.Pending = append([]PendingAuthorization(nil), r.Pending...)
	out.Committed = append([]CommittedAuthorization(nil), r.Committed...)
	for i := range out.Committed {
		out.Committed[i].Response = clonePtr(out.Committed[i].Response)
	}
	out.Binding = clonePtr(r.Binding)
	out.GracePeriodSeconds = clonePtr(r.GracePeriodSeconds)
	out.ReceiverBinding = clonePtr(r.ReceiverBinding)
	return &out
}

// CheckBinding refuses a record bound to another deployment (an unbound
// record passes).
func (r *ChannelRecord) CheckBinding(current ChannelBinding) error {
	if r.Binding == nil {
		return nil
	}
	if field := r.Binding.mismatch(current); field != "" {
		return storeErr("channel %s belongs to another deployment (%s differs)", r.ChannelID, field)
	}
	return nil
}

func (r *ChannelRecord) checkBindingComplete(current ChannelBinding) error {
	if err := r.CheckBinding(current); err != nil {
		return err
	}
	if r.Binding == nil || *r.Binding != current || !current.IsComplete() {
		return storeErr("channel %s has no complete deployment binding", r.ChannelID)
	}
	return nil
}

func (r *ChannelRecord) adoptBinding(current ChannelBinding) {
	if r.Binding == nil {
		r.Binding = &current
		return
	}
	filled := r.Binding.filledFrom(current)
	r.Binding = &filled
}

func (r *ChannelRecord) checkGracePeriod(withdrawDelay uint32) error {
	if r.GracePeriodSeconds == nil {
		return storeErr("channel %s has no recorded grace period", r.ChannelID)
	}
	if *r.GracePeriodSeconds != withdrawDelay {
		return storeErr("channel %s has a %ds grace period, not the %ds this server requires", r.ChannelID, *r.GracePeriodSeconds, withdrawDelay)
	}
	return nil
}

// isEmptyTombstone is a record left by a released opening deposit: it
// authorizes nothing.
func (r *ChannelRecord) isEmptyTombstone() bool {
	return r.Deposit == 0 && r.Cumulative == 0 && r.PendingSetup == nil && len(r.Pending) == 0 && len(r.Committed) == 0
}

// recordObservation applies an onchain observation; false when the read is
// behind the recorded slot (its close fences still apply, the snapshot is
// not renewed).
func (r *ChannelRecord) recordObservation(lifecycle Lifecycle, startedAt *int64, slot *uint64, now int64) bool {
	switch lifecycle {
	case LifecycleClosing:
		if startedAt != nil && r.CloseRequestedAtSeconds == nil {
			r.CloseRequestedAtSeconds = clonePtr(startedAt)
		}
	case LifecycleTerminal:
		r.Sealed = true
		if startedAt != nil && r.CloseRequestedAtSeconds == nil {
			r.CloseRequestedAtSeconds = clonePtr(startedAt)
		}
	}
	if slot != nil {
		if *slot < r.ObservedSlot {
			return false
		}
		r.ObservedSlot = *slot
	}
	r.ObservedAtSeconds = now
	return true
}

func (r *ChannelRecord) committedAuthorization(id string) *CommittedAuthorization {
	for i := range r.Committed {
		if r.Committed[i].AuthorizationID == id {
			return &r.Committed[i]
		}
	}
	return nil
}

func (r *ChannelRecord) pendingIndex(id string) int {
	for i := range r.Pending {
		if r.Pending[i].AuthorizationID == id {
			return i
		}
	}
	return -1
}

func (r *ChannelRecord) classify(request AuthorizationRequest) (Reservation, bool) {
	if committed := r.committedAuthorization(request.AuthorizationID); committed != nil {
		if committed.RequestFingerprint != request.RequestFingerprint {
			return ReservationConflict, true
		}
		return ReservationCommitted, true
	}
	index := r.pendingIndex(request.AuthorizationID)
	if index < 0 {
		return 0, false
	}
	pending := r.Pending[index]
	switch {
	case pending.RequestFingerprint != request.RequestFingerprint:
		return ReservationConflict, true
	case pending.HandlerSucceeded:
		return ReservationHandlerSucceeded, true
	case pending.ExpiresAtSeconds <= request.NowSeconds:
		return ReservationAbandoned, true
	default:
		return ReservationInProgress, true
	}
}

// refuseReservation returns the outcome when request cannot take a new
// reservation, and false when it can.
func (r *ChannelRecord) refuseReservation(request AuthorizationRequest) (Reservation, bool) {
	if r.Sealed || r.CloseRequestedAtSeconds != nil {
		return ReservationClosing, true
	}
	if classified, ok := r.classify(request); ok {
		return classified, true
	}
	inProgress := false
	for _, pending := range r.Pending {
		if pending.AuthorizationID == request.AuthorizationID {
			continue
		}
		if !pending.HandlerSucceeded && pending.ExpiresAtSeconds <= request.NowSeconds {
			return ReservationAbandoned, true
		}
		inProgress = true
	}
	if inProgress {
		return ReservationInProgress, true
	}
	if r.Cumulative+request.Amount != request.Cumulative {
		return ReservationStale, true
	}
	return 0, false
}

func (r *ChannelRecord) takeReservation(request AuthorizationRequest) ReservationToken {
	r.NextSequence++
	r.Pending = append(r.Pending, PendingAuthorization{
		AuthorizationID: request.AuthorizationID, RequestFingerprint: request.RequestFingerprint,
		Amount: request.Amount, Cumulative: request.Cumulative, Sequence: r.NextSequence,
		ExpiresAtSeconds: request.NowSeconds + request.LeaseSeconds,
	})
	return ReservationToken{
		authorizationID: request.AuthorizationID, requestFingerprint: request.RequestFingerprint,
		cumulative: request.Cumulative, sequence: r.NextSequence,
	}
}

func (r *ChannelRecord) tokenForPending(id string) (ReservationToken, bool) {
	index := r.pendingIndex(id)
	if index < 0 {
		return ReservationToken{}, false
	}
	pending := r.Pending[index]
	return ReservationToken{
		authorizationID: pending.AuthorizationID, requestFingerprint: pending.RequestFingerprint,
		cumulative: pending.Cumulative, sequence: pending.Sequence,
	}, true
}

func (r *ChannelRecord) tokenIndex(token ReservationToken) (int, error) {
	index := r.pendingIndex(token.authorizationID)
	if index < 0 || r.Pending[index].Sequence != token.sequence {
		return -1, storeErr("authorization %s is not reserved by this request", token.authorizationID)
	}
	return index, nil
}

func (r *ChannelRecord) markHandlerSucceeded(token ReservationToken) error {
	if r.committedAuthorization(token.authorizationID) != nil {
		return nil
	}
	index, err := r.tokenIndex(token)
	if err != nil {
		return err
	}
	r.Pending[index].HandlerSucceeded = true
	return nil
}

func (r *ChannelRecord) releaseAuthorization(id, fingerprint string) error {
	index := r.pendingIndex(id)
	if index < 0 {
		return nil
	}
	pending := r.Pending[index]
	if pending.RequestFingerprint != fingerprint {
		return storeErr("authorization %s is held by a different request", id)
	}
	if pending.HandlerSucceeded {
		return storeErr("authorization %s already served its handler", id)
	}
	r.Pending = append(r.Pending[:index], r.Pending[index+1:]...)
	return nil
}

// commitAuthorization advances the watermark in one transition. It is
// idempotent: false when the authorization was already committed.
func (r *ChannelRecord) commitAuthorization(token ReservationToken, voucherSignature string, voucherExpiresAt int64) (bool, error) {
	if committed := r.committedAuthorization(token.authorizationID); committed != nil {
		if committed.RequestFingerprint != token.requestFingerprint || committed.Cumulative != token.cumulative {
			return false, storeErr("authorization %s was committed by a different request", token.authorizationID)
		}
		return false, nil
	}
	index, err := r.tokenIndex(token)
	if err != nil {
		return false, err
	}
	if r.Sealed {
		return false, storeErr("authorization %s cannot be charged: the channel is sealed", token.authorizationID)
	}
	reserved := r.Pending[index].Amount
	if r.Cumulative+reserved != token.cumulative {
		return false, storeErr("authorization %s reserved %d above the watermark, which is now %d and does not step to %d",
			token.authorizationID, reserved, r.Cumulative, token.cumulative)
	}
	charged := token.cumulative - r.Cumulative
	r.Pending = append(r.Pending[:index], r.Pending[index+1:]...)
	r.Cumulative = token.cumulative
	r.HighestVoucherSignature = &voucherSignature
	r.HighestVoucherExpiresAt = &voucherExpiresAt
	r.Committed = append(r.Committed, CommittedAuthorization{
		AuthorizationID: token.authorizationID, RequestFingerprint: token.requestFingerprint,
		Amount: charged, Cumulative: token.cumulative, VoucherSignature: voucherSignature,
	})
	if over := len(r.Committed) - MaxCommittedAuthorizations; over > 0 {
		r.Committed = append([]CommittedAuthorization(nil), r.Committed[over:]...)
	}
	return true, nil
}

// Mutator receives a copy of the current record (nil when absent) and
// returns the record to write, or nil to delete it.
type Mutator func(current *ChannelRecord) (*ChannelRecord, error)

// Store is the channel store. Update must be atomic per channel.
type Store interface {
	// Get returns a copy of the record, or nil when there is none.
	Get(ctx context.Context, channelID string) (*ChannelRecord, error)
	// Update applies mutate atomically and returns a copy of the written record.
	Update(ctx context.Context, channelID string, mutate Mutator) (*ChannelRecord, error)
}

// MemoryStore is a process-local store for tests and single-instance
// development. A restart drops every charged watermark, so it must not back
// production.
type MemoryStore struct {
	mu      sync.Mutex
	records map[string]*ChannelRecord
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{records: map[string]*ChannelRecord{}}
}

// Get implements Store.
func (s *MemoryStore) Get(_ context.Context, channelID string) (*ChannelRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.records[channelID].Clone(), nil
}

// Put writes a record as-is (seeding and migration).
func (s *MemoryStore) Put(_ context.Context, record *ChannelRecord) error {
	if record == nil || record.ChannelID == "" {
		return storeErr("a record needs a channel id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[record.ChannelID] = record.Clone()
	return nil
}

// Update implements Store.
func (s *MemoryStore) Update(_ context.Context, channelID string, mutate Mutator) (*ChannelRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	updated, err := mutate(s.records[channelID].Clone())
	if err != nil {
		return nil, err
	}
	if updated == nil {
		delete(s.records, channelID)
		return nil, nil
	}
	if updated.ChannelID != channelID {
		return nil, storeErr("mutator rewrote channel %s as %s", channelID, updated.ChannelID)
	}
	s.records[channelID] = updated.Clone()
	return updated.Clone(), nil
}
