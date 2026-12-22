package server

// Per-channel idle-close lifecycle.
//
// Every channel has a single-shot timer armed for its idle deadline, which
// is derived from the stored channel: its last activity plus the idle
// timeout negotiated at open. The store stays the source of truth, so timers
// can be rebuilt after a restart, and a timer that fires early (the channel
// was active since) is re-armed instead of closing it. Only a late timer
// does harm, so an armed one never moves later.

import (
	"sync"
	"time"
)

// idleRetryDelay is when the watchdog looks at a channel again after the
// store failed to return or update it.
const idleRetryDelay = time.Minute

// SessionLifecycle holds the idle-close timers. Touch arms a channel's timer,
// RemoveChannel cancels it, and Shutdown cancels everything.
type SessionLifecycle struct {
	// mu guards timers and shutdown.
	mu sync.Mutex

	// timers holds the armed single-shot idle timer per channel id.
	timers map[string]*idleTimer

	// closeOnIdle is invoked with the channel id when its idle timer fires.
	closeOnIdle func(channelID string)

	// shutdown, once true, turns every later Touch into a no-op and stops
	// already-fired timers from invoking closeOnIdle.
	shutdown bool
}

type idleTimer struct {
	*time.Timer
	firesAt time.Time
}

// NewSessionLifecycle creates an idle-close watchdog.
//
// closeOnIdle is invoked with the channel id when a timer fires. Errors
// during idle close have no synchronous caller to report to; the handler is
// expected to log internally.
func NewSessionLifecycle(closeOnIdle func(channelID string)) *SessionLifecycle {
	return &SessionLifecycle{
		timers:      map[string]*idleTimer{},
		closeOnIdle: closeOnIdle,
	}
}

// Touch makes channelID's timer fire within delay. A timer already armed for
// an earlier time stays: concurrent callers may hold older snapshots of the
// channel, and closeOnIdle re-checks the store when it fires. A delay that
// already elapsed fires at once. No-op after Shutdown.
func (l *SessionLifecycle) Touch(channelID string, delay time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.shutdown {
		return
	}
	firesAt := time.Now().Add(delay)
	if armed, ok := l.timers[channelID]; ok && !firesAt.Before(armed.firesAt) {
		return
	}
	l.cancelLocked(channelID)
	timer := &idleTimer{firesAt: firesAt}
	timer.Timer = time.AfterFunc(delay, func() {
		l.mu.Lock()
		// A timer that fired while being replaced or cancelled is stale.
		current := l.timers[channelID] == timer
		if current {
			delete(l.timers, channelID)
		}
		l.mu.Unlock()
		if current {
			l.closeOnIdle(channelID)
		}
	})
	l.timers[channelID] = timer
}

// RemoveChannel cancels the idle timer for channelID.
func (l *SessionLifecycle) RemoveChannel(channelID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cancelLocked(channelID)
}

// Shutdown cancels every outstanding timer and disables future touches.
func (l *SessionLifecycle) Shutdown() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.shutdown = true
	for channelID := range l.timers {
		l.cancelLocked(channelID)
	}
}

// cancelLocked stops and forgets the timer for channelID. Callers hold l.mu.
func (l *SessionLifecycle) cancelLocked(channelID string) {
	if timer, ok := l.timers[channelID]; ok {
		timer.Stop()
		delete(l.timers, channelID)
	}
}

// idleDeadline is when the watchdog acts on a channel: its negotiated idle
// timeout after the last activity, but no later than settlementWindow
// seconds before the stored voucher expires, so that voucher can still be
// settled. A close already pending counts from its request, which leaves
// whoever requested it that long to settle. False means there is nothing to
// schedule: the channel is sealed or its record has no negotiated timeout.
func idleDeadline(state *ChannelState, settlementWindow int64) (time.Time, bool) {
	if state.Sealed || state.IdleTimeoutSeconds == nil {
		return time.Time{}, false
	}
	idleSinceMs := state.LastActivityAtMs
	if state.CloseRequestedAt != nil {
		idleSinceMs = max(idleSinceMs, int64(*state.CloseRequestedAt)*1000)
	}
	deadline := time.UnixMilli(idleSinceMs).Add(time.Duration(*state.IdleTimeoutSeconds) * time.Second)
	if expiresAt := state.HighestVoucherExpiresAt; expiresAt != nil && *expiresAt != 0 {
		if settleBy := *expiresAt - settlementWindow; settleBy < deadline.Unix() {
			deadline = time.Unix(settleBy, 0)
		}
	}
	return deadline, true
}
