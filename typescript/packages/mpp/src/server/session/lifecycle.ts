import type { SessionStore } from './store.js';

const MAX_TIMER_DELAY_MS = 2_147_483_647;
/** Delay before a close that did not settle is driven again. Mirrors Python `_SETTLE_RETRY_SECONDS`. */
const CLOSE_RETRY_DELAY_MS = 60_000;

/** Idle-close watchdog backed by persisted channel activity. */
export interface Lifecycle {
    /** Cancel the idle timer for `channelId`. */
    removeChannel(channelId: string): void;
    /** Drive a recorded close again after a delay, because it did not settle. */
    retryClose(channelId: string): void;
    /** Cancel every outstanding timer. */
    shutdown(): void;
    /** Reset the idle timer using the channel's negotiated timeout. */
    touch(channelId: string, idleTimeoutSeconds?: number): void;
}

/**
 * Creates an idle watchdog that restores unsealed channels from the store and
 * atomically rechecks their activity before beginning close. A recorded close
 * is driven until the channel is sealed: `closeOnIdle` rejects when it did not
 * settle, and a close left behind by an earlier process is driven at once.
 */
export function createLifecycle(
    store: SessionStore,
    closeOnIdle: (channelId: string) => Promise<void> | void,
    idleTimeoutMs: number,
): Lifecycle {
    const timers = new Map<string, NodeJS.Timeout>();
    let stopped = false;

    function clear(channelId: string): void {
        const handle = timers.get(channelId);
        if (handle !== undefined) {
            clearTimeout(handle);
            timers.delete(channelId);
        }
    }

    async function closeIfIdle(channelId: string): Promise<void> {
        timers.delete(channelId);
        let shouldClose = false;
        let nextDeadline: number | undefined;
        const updated = store.updateChannel(channelId, current => {
            if (!current) throw new Error(`Channel ${channelId} not found`);
            if (current.sealed) return current;
            if (current.closeRequestedAt !== undefined) {
                shouldClose = true;
                return current;
            }
            const timeoutSeconds = current.idleTimeoutSeconds;
            if (!timeoutSeconds || !current.lastActivityAt) return current;
            const deadline = current.lastActivityAt + timeoutSeconds * 1_000;
            if (Date.now() < deadline) {
                nextDeadline = deadline;
                return current;
            }
            shouldClose = true;
            return { ...current, closeRequestedAt: BigInt(Math.floor(Date.now() / 1_000)) };
        });
        try {
            await updated;
        } catch {
            // A removed channel is done. Otherwise the store failed, and
            // nothing else would look at this channel again.
            const removed = await store.getChannel(channelId).then(
                state => !state,
                () => false,
            );
            // Activity in the meantime has set a timer of its own.
            if (!removed && !timers.has(channelId)) retryClose(channelId);
            return;
        }
        if (nextDeadline !== undefined) {
            schedule(channelId, nextDeadline);
        } else if (shouldClose) {
            try {
                await closeOnIdle(channelId);
            } catch {
                retryClose(channelId);
            }
        }
    }

    function retryClose(channelId: string): void {
        schedule(channelId, Date.now() + CLOSE_RETRY_DELAY_MS);
    }

    function schedule(channelId: string, deadlineMs: number): void {
        clear(channelId);
        if (stopped) return;
        const remainingMs = deadlineMs - Date.now();
        if (remainingMs <= 0) {
            void closeIfIdle(channelId).catch(() => undefined);
            return;
        }
        const handle = setTimeout(
            () => {
                if (Date.now() < deadlineMs) schedule(channelId, deadlineMs);
                else void closeIfIdle(channelId).catch(() => undefined);
            },
            Math.min(remainingMs, MAX_TIMER_DELAY_MS),
        );
        if (typeof handle.unref === 'function') handle.unref();
        timers.set(channelId, handle);
    }

    function scheduleFromStore(channelId: string, fallbackSeconds?: number): void {
        void store
            .getChannel(channelId)
            .then(state => {
                if (!state || state.sealed) return;
                if (state.closeRequestedAt !== undefined) return retryClose(channelId);
                const seconds = state.idleTimeoutSeconds ?? fallbackSeconds;
                if (!seconds || seconds <= 0) return;
                schedule(channelId, (state.lastActivityAt ?? Date.now()) + seconds * 1_000);
            })
            // The retry checks the channel's activity again before it closes.
            .catch(() => retryClose(channelId));
    }

    let restoreTimer: NodeJS.Timeout | undefined;
    function restore(): void {
        void store.listChannels({ sealed: false }).then(
            channels => {
                for (const channel of channels) {
                    if (channel.closeRequestedAt === undefined) scheduleFromStore(channel.channelId);
                    else schedule(channel.channelId, Date.now());
                }
            },
            () => {
                if (stopped) return;
                restoreTimer = setTimeout(restore, CLOSE_RETRY_DELAY_MS);
                if (typeof restoreTimer.unref === 'function') restoreTimer.unref();
            },
        );
    }
    restore();

    return {
        removeChannel(channelId) {
            clear(channelId);
        },
        retryClose,
        shutdown() {
            stopped = true;
            clearTimeout(restoreTimer);
            for (const handle of timers.values()) clearTimeout(handle);
            timers.clear();
        },
        touch(channelId, idleTimeoutSeconds) {
            const fallbackSeconds = idleTimeoutSeconds === undefined ? idleTimeoutMs / 1_000 : idleTimeoutSeconds;
            if (fallbackSeconds <= 0) return;
            clear(channelId);
            scheduleFromStore(channelId, fallbackSeconds);
        },
    };
}
