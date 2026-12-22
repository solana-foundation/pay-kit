package server

// The timers run on testing/synctest's fake clock.

import (
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// idleRecorder collects closeOnIdle invocations.
type idleRecorder struct {
	mu    sync.Mutex
	fired []string
}

func (r *idleRecorder) handler(channelID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fired = append(r.fired, channelID)
}

// after advances the clock and requires exactly want to have fired so far.
func (r *idleRecorder) after(t *testing.T, elapsed time.Duration, want ...string) {
	t.Helper()
	time.Sleep(elapsed)
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Equal(r.fired, want) {
		t.Fatalf("fired %v, want %v", r.fired, want)
	}
}

func TestSessionLifecycleFiresEachChannelAfterItsOwnDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recorder := &idleRecorder{}
		lifecycle := NewSessionLifecycle(recorder.handler)
		lifecycle.Touch("day", 24*time.Hour)
		lifecycle.Touch("minute", time.Minute)
		lifecycle.Touch("overdue", -time.Hour)
		recorder.after(t, 0, "overdue")
		recorder.after(t, time.Minute, "overdue", "minute")
		recorder.after(t, 24*time.Hour-time.Minute-time.Nanosecond, "overdue", "minute")
		recorder.after(t, time.Nanosecond, "overdue", "minute", "day")
	})
}

func TestSessionLifecycleTouchOnlyMovesTheTimerEarlier(t *testing.T) {
	for name, delays := range map[string][2]time.Duration{
		"earlier after later": {time.Hour, time.Minute},
		"later after earlier": {time.Minute, time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recorder := &idleRecorder{}
				lifecycle := NewSessionLifecycle(recorder.handler)
				lifecycle.Touch("c1", delays[0])
				lifecycle.Touch("c1", delays[1])
				recorder.after(t, time.Minute-time.Nanosecond)
				recorder.after(t, time.Nanosecond, "c1")
				recorder.after(t, 2*time.Hour, "c1")
			})
		})
	}
}

func TestSessionLifecycleRearmsAChannelThatFired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recorder := &idleRecorder{}
		lifecycle := NewSessionLifecycle(recorder.handler)
		lifecycle.Touch("c1", time.Minute)
		recorder.after(t, time.Minute, "c1")
		lifecycle.Touch("c1", time.Hour)
		recorder.after(t, time.Hour, "c1", "c1")
	})
}

func TestSessionLifecycleRemoveChannelCancelsTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recorder := &idleRecorder{}
		lifecycle := NewSessionLifecycle(recorder.handler)
		lifecycle.Touch("c1", time.Minute)
		lifecycle.Touch("c2", time.Minute)
		lifecycle.RemoveChannel("c1")
		recorder.after(t, time.Hour, "c2")
	})
}

// The timer fires while its channel is being removed: its callback is
// already waiting for the lock and must not close the channel.
func TestSessionLifecycleIgnoresATimerThatFiredWhileCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recorder := &idleRecorder{}
		lifecycle := NewSessionLifecycle(recorder.handler)
		lifecycle.Touch("c1", time.Minute)
		lifecycle.mu.Lock()
		time.Sleep(time.Minute)
		lifecycle.cancelLocked("c1")
		lifecycle.mu.Unlock()
		recorder.after(t, time.Hour)
	})
}

func TestSessionLifecycleShutdownCancelsAllTimersAndDisablesTouch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recorder := &idleRecorder{}
		lifecycle := NewSessionLifecycle(recorder.handler)
		lifecycle.Touch("c1", time.Minute)
		lifecycle.Shutdown()
		lifecycle.Touch("c2", time.Minute)
		recorder.after(t, time.Hour)
	})
}

func TestIdleDeadline(t *testing.T) {
	const window = 900
	idle := uint32(3_600)
	at := func(seconds int64) *int64 { return &seconds }
	closeAt := uint64(5_000)
	base := ChannelState{IdleTimeoutSeconds: &idle, LastActivityAtMs: 1_000_500}
	cases := map[string]struct {
		mutate func(*ChannelState)
		wantMs int64
		none   bool
	}{
		"negotiated timeout after the last activity": {func(*ChannelState) {}, 4_600_500, false},
		"never-expiring voucher":                     {func(s *ChannelState) { s.HighestVoucherExpiresAt = at(0) }, 4_600_500, false},
		"voucher outlasting the idle close":          {func(s *ChannelState) { s.HighestVoucherExpiresAt = at(1 << 62) }, 4_600_500, false},
		"voucher expiring before the idle close":     {func(s *ChannelState) { s.HighestVoucherExpiresAt = at(2_000) }, 1_100_000, false},
		"close already pending":                      {func(s *ChannelState) { s.CloseRequestedAt = &closeAt }, 8_600_000, false},
		"sealed":                                     {func(s *ChannelState) { s.Sealed = true }, 0, true},
		"record without a negotiated timeout":        {func(s *ChannelState) { s.IdleTimeoutSeconds = nil }, 0, true},
	}
	for name, tc := range cases {
		state := base
		tc.mutate(&state)
		deadline, ok := idleDeadline(&state, window)
		if ok == tc.none || (ok && deadline.UnixMilli() != tc.wantMs) {
			t.Errorf("%s: deadline %d %v, want %d", name, deadline.UnixMilli(), ok, tc.wantMs)
		}
	}
}
