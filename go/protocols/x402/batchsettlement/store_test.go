package batchsettlement

import "testing"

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
