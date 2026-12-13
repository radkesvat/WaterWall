#include "structure.h"

#include "loggers/network_logger.h"

static void requestSpare(tunnel_t *t, wid_t user_wid, wid_t first);

static void cancelPairingNotification(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard arg1;
    discard arg2;
    discard arg3;
    if (reason == kWorkerMessageCancelEnqueueFailure || reason == kWorkerMessageCancelTargetUnavailable)
    {
        LOGF("ReverseServer: failed to submit a required pairing notification");
        abortProgramNow(1);
    }
}

/* Local and remote spares compete for the same demand. Reserve a count,
 * never a foreign line. The user's worker still picks its oldest live user. */
static bool reserveUser(reverseserver_worker_state_t *target)
{
    w_atomic_uint_value_t incoming = atomicLoad(&target->incoming);
    while (incoming < atomicLoad(&target->users.count))
    {
        if (atomicCompareExchange(&target->incoming, &incoming, incoming + 1))
        {
            // Local pairing or Finish may have consumed the demand in the meantime.
            if (incoming < atomicLoad(&target->users.count))
                return true;
            // A new user could have arrived while this stale claim hid its demand.
            atomicDec(&target->incoming);
            incoming = atomicLoad(&target->incoming);
        }
    }
    return false;
}

static bool tryMatchLocal(tunnel_t *t, reverseserver_worker_state_t *state)
{
    reverseserver_lstate_t *user  = state->users.head;
    reverseserver_lstate_t *spare = state->reverse_links.head;
    if (user == NULL || spare == NULL)
        return false;

    // If all users already have transfers coming, keep new local links movable.
    // Reentrant admission can have put a newer local link ahead of the companion.
    if (! spare->migrated && ! reserveUser(state))
    {
        while (spare != NULL && ! spare->migrated)
            spare = spare->next;
        if (spare == NULL)
            return false;
    }

    reverseserverLeaveWaiting(&state->users, user, kReverseHalfPaired);
    reverseserverLeaveWaiting(&state->reverse_links, spare, kReverseHalfPaired);
    if (! spare->migrated)
        atomicDec(&state->incoming);
    reverseserverPair(t, user->user_line, spare->reverse_line);
    return true;
}

static void matchWaitingUser(tunnel_t *t, wid_t wid)
{
    reverseserver_tstate_t       *ts    = tunnelGetState(t);
    reverseserver_worker_state_t *state = &ts->workers[wid];
    tryMatchLocal(t, state);
    // Reentrant admission may have paired an older user. Resolve the live list again.
    if (state->users.head != NULL)
        requestSpare(t, wid, 0);
}

static void cancelTransfer(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    reverseserver_worker_state_t *target = arg2;
    atomicDec(&target->incoming);
    cancelPairingNotification(arg1, arg2, arg3, reason);
}

static void completeTransfer(void *worker_ptr, void *arg1, void *arg2, void *arg3)
{
    discard                       arg3;
    worker_t                     *worker = worker_ptr;
    reverseserver_worker_state_t *target = arg2;
    atomicDec(&target->incoming);
    // A user could have arrived while this delivery still held its reservation.
    matchWaitingUser(arg1, worker->wid);
}

static bool transferSpare(tunnel_t *t, reverseserver_lstate_t *reverse_state, wid_t user_wid)
{
    reverseserver_tstate_t       *ts     = tunnelGetState(t);
    reverseserver_worker_state_t *target = &ts->workers[user_wid];
    if (! reserveUser(target))
        return false;

    line_t                       *reverse_line = reverse_state->reverse_line;
    reverseserver_worker_state_t *worker_state = &ts->workers[lineGetWID(reverse_line)];
    buffer_pool_t                *pool         = lineGetBufferPool(reverse_line);
    /* The 2 MiB pending budget plus at most 1024 handshake bytes fits padded storage on every target. */
    const uint32_t length = ts->handshake_length + (uint32_t) bufferqueueGetLength(&reverse_state->pending);
    if (! pipeTo(t, reverse_line, user_wid))
    {
        atomicDec(&target->incoming);
        return false;
    }

    sbuf_t  *replay = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    uint8_t *bytes  = sbufGetMutablePtr(replay);
    memoryCopy(bytes, ts->handshake_bytes, ts->handshake_length);
    size_t offset = ts->handshake_length;
    while (bufferqueueGetEntryCount(&reverse_state->pending) != 0)
    {
        sbuf_t        *body  = bufferqueuePopFront(&reverse_state->pending);
        const uint32_t count = sbufGetLength(body);
        sbufReadRangeToMemory(body, bytes + offset, count);
        offset += count;
        bufferpoolReuseBuffer(pool, body);
    }
    sbufSetLength(replay, length);
    reverseserverLeaveWaiting(&worker_state->reverse_links, reverse_state, kReverseHalfClosed);
    reverseserverLinestateDestroy(reverse_state);

    /* Pairing on the target releases the waiting reverse source. */
    discard pipeReplayUpStreamPayload(t, reverse_line, replay);
    /* The worker FIFO puts this release after Init and replay even if replay
     * closed the companion. Cleanup touches only the shared reservation. */
    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueWithCleanup(user_wid, completeTransfer, cancelTransfer, t, target, NULL);
    discard result;
    return true;
}

static void provideSpare(void *worker_ptr, void *arg1, void *arg2, void *arg3)
{
    discard                 arg3;
    worker_t               *worker   = worker_ptr;
    tunnel_t               *t        = arg1;
    const wid_t             user_wid = (wid_t) (uintptr_t) arg2;
    reverseserver_tstate_t *ts       = tunnelGetState(t);
    reverseserver_lstate_t *spare    = ts->workers[worker->wid].reverse_links.head;
    while (spare != NULL && spare->migrated)
        spare = spare->next;
    if (spare != NULL && transferSpare(t, spare, user_wid))
        return;

    // Another user took the advertised spare, or it closed before our turn.
    // Always advance the cursor. A miss can visit each owner at most once.
    requestSpare(t, user_wid, worker->wid + 1);
}

static void requestSpare(tunnel_t *t, wid_t user_wid, wid_t first)
{
    reverseserver_tstate_t       *ts     = tunnelGetState(t);
    reverseserver_worker_state_t *target = &ts->workers[user_wid];
    if (atomicLoad(&target->incoming) >= atomicLoad(&target->users.count))
        return;

    for (wid_t wid = first; wid < getWorkersCount(); ++wid)
    {
        if (wid == user_wid || atomicLoad(&ts->workers[wid].reverse_links.count) == 0)
            continue;
        const worker_message_submit_result_e result = sendWorkerMessageForceQueueWithCleanup(
            wid, provideSpare, cancelPairingNotification, t, (void *) (uintptr_t) user_wid, NULL);
        discard result;
        return;
    }
}

void reverseserverMatchUser(tunnel_t *t, line_t *user_line)
{
    matchWaitingUser(t, lineGetWID(user_line));
}

void reverseserverMatchReverse(tunnel_t *t, line_t *reverse_line)
{
    reverseserver_tstate_t       *ts    = tunnelGetState(t);
    const wid_t                   wid   = lineGetWID(reverse_line);
    reverseserver_worker_state_t *state = &ts->workers[wid];
    if (tryMatchLocal(t, state))
        return;

    reverseserver_lstate_t *spare = lineGetState(reverse_line, t);
    if (spare->migrated)
        return;
    for (wid_t target = 0; target < getWorkersCount(); ++target)
    {
        if (target != wid && transferSpare(t, spare, target))
            return;
    }
}
