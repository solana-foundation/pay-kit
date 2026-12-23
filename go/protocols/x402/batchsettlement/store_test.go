package batchsettlement

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestReservationStages(t *testing.T) {
	record := &ChannelRecord{ChannelID: "c", Cumulative: 1000}
	request := AuthorizationRequest{AuthorizationID: "a", RequestFingerprint: "f", Amount: 1000, Cumulative: 2000, LeaseSeconds: 60, NowSeconds: 100}
	if _, refused := record.refuseReservation(request); refused {
		t.Fatal("a fresh step was refused")
	}
	token := record.takeReservation(request)
	if got, _ := record.refuseReservation(request); got != ReservationInProgress {
		t.Fatalf("same request in flight: %d", got)
	}
	other := request
	other.RequestFingerprint = "g"
	if got, _ := record.refuseReservation(other); got != ReservationConflict {
		t.Fatalf("different request on the same authorization: %d", got)
	}
	expired := request
	expired.NowSeconds = 1000
	if got, _ := record.refuseReservation(expired); got != ReservationAbandoned {
		t.Fatalf("lapsed lease: %d", got)
	}
	if err := record.markHandlerSucceeded(token); err != nil {
		t.Fatal(err)
	}
	if err := record.releaseAuthorization("a", "f"); err == nil {
		t.Fatal("released an authorization whose handler already served")
	}
	if committed, err := record.commitAuthorization(token, "sig", 0); err != nil || !committed || record.Cumulative != 2000 {
		t.Fatalf("commit: %v %v %d", committed, err, record.Cumulative)
	}
	if committed, err := record.commitAuthorization(token, "sig", 0); err != nil || committed {
		t.Fatalf("second commit must be a no-op: %v %v", committed, err)
	}
	if got, _ := record.refuseReservation(request); got != ReservationCommitted {
		t.Fatalf("committed authorization: %d", got)
	}
	stale := AuthorizationRequest{AuthorizationID: "b", RequestFingerprint: "f", Amount: 1000, Cumulative: 2000, NowSeconds: 100}
	if got, _ := record.refuseReservation(stale); got != ReservationStale {
		t.Fatalf("stale step: %d", got)
	}
	closing := int64(5)
	record.CloseRequestedAtSeconds = &closing
	if got, _ := record.refuseReservation(stale); got != ReservationClosing {
		t.Fatalf("closing channel: %d", got)
	}
}

func TestChannelBindingRefusesAnotherDeployment(t *testing.T) {
	current := ChannelBinding{Scheme: Scheme, PayTo: "p", Network: "n", ProgramID: "g"}
	for field, binding := range map[string]ChannelBinding{
		"scheme":    {Scheme: "exact", PayTo: "p", Network: "n", ProgramID: "g"},
		"payTo":     {Scheme: Scheme, PayTo: "q", Network: "n", ProgramID: "g"},
		"network":   {Scheme: Scheme, PayTo: "p", Network: "m", ProgramID: "g"},
		"programId": {Scheme: Scheme, PayTo: "p", Network: "n", ProgramID: "h"},
	} {
		record := &ChannelRecord{ChannelID: "c", Binding: &binding}
		if err := record.CheckBinding(current); err == nil || !errors.Is(err, ErrStore) || !strings.Contains(err.Error(), field) {
			t.Errorf("%s: %v", field, err)
		}
	}
	// A record that predates a field binds nothing for it, but a reservation
	// still needs the complete binding.
	partial := ChannelBinding{Scheme: Scheme, PayTo: "p"}
	record := &ChannelRecord{ChannelID: "c", Binding: &partial}
	if err := record.CheckBinding(current); err != nil {
		t.Fatalf("partial binding: %v", err)
	}
	if err := record.checkBindingComplete(current); err == nil {
		t.Fatal("a partial binding allowed a reservation")
	}
	record.adoptBinding(current)
	if err := record.checkBindingComplete(current); err != nil {
		t.Fatalf("after adopting the deployment: %v", err)
	}
	unbound := &ChannelRecord{ChannelID: "c"}
	if err := unbound.checkBindingComplete(current); err == nil {
		t.Fatal("an unbound record allowed a reservation")
	}
	unbound.adoptBinding(current)
	if unbound.Binding == nil || *unbound.Binding != current {
		t.Fatalf("adopted %+v", unbound.Binding)
	}
}

func TestGracePeriodMustMatchTheRoute(t *testing.T) {
	record := &ChannelRecord{ChannelID: "c"}
	if err := record.checkGracePeriod(3600); err == nil {
		t.Fatal("an unrecorded grace period passed")
	}
	other := uint32(900)
	record.GracePeriodSeconds = &other
	if err := record.checkGracePeriod(3600); err == nil {
		t.Fatal("a different grace period passed")
	}
	if err := record.checkGracePeriod(900); err != nil {
		t.Fatalf("matching grace period: %v", err)
	}
}

func TestRecordObservationFencesCloseAndIgnoresStaleReads(t *testing.T) {
	started := int64(50)
	slot := uint64(10)
	record := &ChannelRecord{ChannelID: "c"}
	if !record.recordObservation(LifecycleClosing, &started, &slot, 60) || record.CloseRequestedAtSeconds == nil || *record.CloseRequestedAtSeconds != 50 {
		t.Fatalf("closing observation: %+v", record)
	}
	older := uint64(9)
	if record.recordObservation(LifecycleOpen, nil, &older, 61) {
		t.Fatal("a read behind the recorded slot renewed the snapshot")
	}
	terminal := &ChannelRecord{ChannelID: "c"}
	terminal.recordObservation(LifecycleTerminal, &started, nil, 60)
	if !terminal.Sealed || terminal.CloseRequestedAtSeconds == nil {
		t.Fatalf("terminal observation: %+v", terminal)
	}
}

func TestReservationRefusalsAcrossRequests(t *testing.T) {
	base := AuthorizationRequest{AuthorizationID: "a", RequestFingerprint: "f", Amount: 1000, Cumulative: 2000, LeaseSeconds: 60, NowSeconds: 100}
	record := &ChannelRecord{ChannelID: "c", Cumulative: 1000}
	token := record.takeReservation(base)

	// Another authorization waits while one is in flight, and an abandoned
	// lease on another authorization fences the channel.
	second := AuthorizationRequest{AuthorizationID: "b", RequestFingerprint: "g", Amount: 1000, Cumulative: 2000, LeaseSeconds: 60, NowSeconds: 120}
	if got, _ := record.refuseReservation(second); got != ReservationInProgress {
		t.Fatalf("second authorization while one is in flight: %d", got)
	}
	second.NowSeconds = 1000
	if got, _ := record.refuseReservation(second); got != ReservationAbandoned {
		t.Fatalf("second authorization after a lapsed lease: %d", got)
	}
	if err := record.markHandlerSucceeded(token); err != nil {
		t.Fatal(err)
	}
	if got, _ := record.refuseReservation(base); got != ReservationHandlerSucceeded {
		t.Fatalf("served authorization: %d", got)
	}
	resumed, ok := record.tokenForPending("a")
	if !ok || resumed != token {
		t.Fatalf("resume token %+v, want %+v", resumed, token)
	}
	if _, ok := record.tokenForPending("missing"); ok {
		t.Fatal("a token for an unreserved authorization")
	}

	foreign := token
	foreign.sequence++
	if err := record.markHandlerSucceeded(foreign); err == nil {
		t.Fatal("a stale token marked the handler")
	}
	if _, err := record.commitAuthorization(foreign, "sig", 0); err == nil {
		t.Fatal("a stale token committed")
	}
	if err := record.releaseAuthorization("a", "other"); err == nil {
		t.Fatal("another request released the authorization")
	}
	if err := record.releaseAuthorization("missing", "f"); err != nil {
		t.Fatalf("releasing nothing: %v", err)
	}

	moved := *record
	moved.Pending = append([]PendingAuthorization(nil), record.Pending...)
	moved.Cumulative = 1500
	if _, err := moved.commitAuthorization(token, "sig", 0); err == nil {
		t.Fatal("a commit that no longer steps from the watermark advanced it")
	}
	sealed := *record
	sealed.Pending = append([]PendingAuthorization(nil), record.Pending...)
	sealed.Sealed = true
	if _, err := sealed.commitAuthorization(token, "sig", 0); err == nil {
		t.Fatal("a sealed channel was charged")
	}

	if _, err := record.commitAuthorization(token, "sig", 0); err != nil {
		t.Fatal(err)
	}
	if err := record.markHandlerSucceeded(token); err != nil {
		t.Fatalf("marking a committed authorization is a no-op: %v", err)
	}
	conflicting := token
	conflicting.requestFingerprint = "other"
	if _, err := record.commitAuthorization(conflicting, "sig", 0); err == nil {
		t.Fatal("another request's commit of the same authorization was accepted")
	}
	other := base
	other.RequestFingerprint = "other"
	if got, _ := record.refuseReservation(other); got != ReservationConflict {
		t.Fatalf("committed authorization from another request: %d", got)
	}
}

func TestCommittedAuthorizationsAreBounded(t *testing.T) {
	record := &ChannelRecord{ChannelID: "c"}
	for i := 0; i < MaxCommittedAuthorizations+3; i++ {
		request := AuthorizationRequest{
			AuthorizationID: fmt.Sprintf("a%d", i), RequestFingerprint: "f", Amount: 1,
			Cumulative: record.Cumulative + 1, LeaseSeconds: 60, NowSeconds: 100,
		}
		token := record.takeReservation(request)
		if _, err := record.commitAuthorization(token, "sig", 0); err != nil {
			t.Fatal(err)
		}
	}
	if len(record.Committed) != MaxCommittedAuthorizations || record.Committed[0].AuthorizationID != "a3" {
		t.Fatalf("kept %d, oldest %s", len(record.Committed), record.Committed[0].AuthorizationID)
	}
}

func TestMemoryStoreRefusesUnaddressedWrites(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	if err := store.Put(ctx, nil); err == nil {
		t.Fatal("a nil record was stored")
	}
	if err := store.Put(ctx, &ChannelRecord{}); err == nil {
		t.Fatal("a record without a channel id was stored")
	}
	if _, err := store.Update(ctx, "c", func(*ChannelRecord) (*ChannelRecord, error) {
		return &ChannelRecord{ChannelID: "d"}, nil
	}); err == nil {
		t.Fatal("a mutator rewrote the channel id")
	}
	if err := store.Put(ctx, &ChannelRecord{ChannelID: "c"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(ctx, "c", func(*ChannelRecord) (*ChannelRecord, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if record, _ := store.Get(ctx, "c"); record != nil {
		t.Fatal("a nil mutation did not delete the record")
	}
}
