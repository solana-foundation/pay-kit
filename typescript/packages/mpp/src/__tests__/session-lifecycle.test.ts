import { afterEach, describe, expect, it, vi } from 'vitest';

import { createLifecycle } from '../server/session/lifecycle.js';
import { createMemorySessionStore } from '../server/session/store.js';

async function seedChannel(
    store: ReturnType<typeof createMemorySessionStore>,
    channelId: string,
    idleTimeoutSeconds: number,
) {
    await store.updateChannel(channelId, () => ({
        authorizedSigner: channelId,
        channelId,
        committedDeliveries: [],
        cumulative: 0n,
        deposit: 1n,
        idleTimeoutSeconds,
        lastActivityAt: Date.now(),
        nextDeliverySequence: 0n,
        payer: channelId,
        pendingDeliveries: [],
        processedUses: [],
        rentPayer: channelId,
        sealed: false,
        settledOnChain: 0n,
        spentAmount: 0n,
    }));
}

describe('session lifecycle', () => {
    afterEach(() => vi.useRealTimers());

    it('uses and refreshes the negotiated per-channel timeout', async () => {
        vi.useFakeTimers();
        const closeOnIdle = vi.fn();
        const store = createMemorySessionStore();
        await seedChannel(store, 'channel-1', 2);
        const lifecycle = createLifecycle(store, closeOnIdle, 10_000);

        lifecycle.touch('channel-1', 2);
        await vi.advanceTimersByTimeAsync(1_500);
        await store.updateChannel('channel-1', current => ({ ...current!, lastActivityAt: Date.now() }));
        lifecycle.touch('channel-1', 2);
        await vi.advanceTimersByTimeAsync(1_999);
        expect(closeOnIdle).not.toHaveBeenCalled();

        await vi.advanceTimersByTimeAsync(1);
        expect(closeOnIdle).toHaveBeenCalledOnce();
        expect(closeOnIdle).toHaveBeenCalledWith('channel-1');
    });

    it('chunks negotiated timeouts above the Node timer limit', async () => {
        vi.useFakeTimers();
        const closeOnIdle = vi.fn();
        const store = createMemorySessionStore();
        const timeoutSeconds = 2_147_485;
        await seedChannel(store, 'channel-1', timeoutSeconds);
        const lifecycle = createLifecycle(store, closeOnIdle, 10_000);

        lifecycle.touch('channel-1', timeoutSeconds);
        await vi.advanceTimersByTimeAsync(2_147_483_647);
        expect(closeOnIdle).not.toHaveBeenCalled();

        await vi.advanceTimersByTimeAsync(timeoutSeconds * 1_000 - 2_147_483_647);
        expect(closeOnIdle).toHaveBeenCalledOnce();
    });

    it('drives an idle channel again after the store failed', async () => {
        vi.useFakeTimers();
        const store = createMemorySessionStore();
        const closeOnIdle = vi.fn().mockResolvedValue(undefined);
        await seedChannel(store, 'channel-1', 2);
        createLifecycle(store, closeOnIdle, 10_000);
        vi.spyOn(store, 'updateChannel').mockRejectedValueOnce(new Error('store down'));

        await vi.advanceTimersByTimeAsync(2_000);
        expect(closeOnIdle).not.toHaveBeenCalled();
        await vi.advanceTimersByTimeAsync(60_000);
        expect(closeOnIdle).toHaveBeenCalledTimes(1);
    });

    it.each(['listChannels', 'getChannel'] as const)('watches a channel although %s failed at start', async read => {
        vi.useFakeTimers();
        const store = createMemorySessionStore();
        const closeOnIdle = vi.fn().mockResolvedValue(undefined);
        await seedChannel(store, 'channel-1', 2);
        vi.spyOn(store, read).mockRejectedValueOnce(new Error('store down'));
        createLifecycle(store, closeOnIdle, 10_000);

        await vi.advanceTimersByTimeAsync(59_999);
        expect(closeOnIdle).not.toHaveBeenCalled();
        await vi.advanceTimersByTimeAsync(2_001);
        expect(closeOnIdle).toHaveBeenCalledTimes(1);
    });

    it('forgets a removed channel when the store rejects its update', async () => {
        vi.useFakeTimers();
        const store = createMemorySessionStore();
        await seedChannel(store, 'channel-1', 2);
        createLifecycle(store, vi.fn(), 10_000);
        await vi.advanceTimersByTimeAsync(0);
        const update = vi.spyOn(store, 'updateChannel').mockRejectedValue(new Error('no such row'));
        vi.spyOn(store, 'getChannel').mockResolvedValue(undefined);

        await vi.advanceTimersByTimeAsync(600_000);
        expect(update).toHaveBeenCalledTimes(1);
    });

    it('drives a recorded close until it settles, and stops at shutdown', async () => {
        vi.useFakeTimers();
        const store = createMemorySessionStore();
        const closeOnIdle = vi.fn().mockRejectedValue(new Error('not settled'));
        await seedChannel(store, 'channel-1', 2);
        const lifecycle = createLifecycle(store, closeOnIdle, 10_000);

        await vi.advanceTimersByTimeAsync(2_000);
        expect(closeOnIdle).toHaveBeenCalledTimes(1);
        await vi.advanceTimersByTimeAsync(59_999);
        expect(closeOnIdle).toHaveBeenCalledTimes(1);
        await vi.advanceTimersByTimeAsync(1);
        expect(closeOnIdle).toHaveBeenCalledTimes(2);

        // Late activity must not cancel the next attempt.
        lifecycle.touch('channel-1', 2);
        await vi.advanceTimersByTimeAsync(60_000);
        expect(closeOnIdle).toHaveBeenCalledTimes(3);

        await store.markSealed('channel-1');
        await vi.advanceTimersByTimeAsync(120_000);
        expect(closeOnIdle).toHaveBeenCalledTimes(3);

        await seedChannel(store, 'channel-2', 2);
        lifecycle.retryClose('channel-2');
        lifecycle.shutdown();
        await vi.advanceTimersByTimeAsync(120_000);
        expect(closeOnIdle).toHaveBeenCalledTimes(3);
    });
});
