#include "structure.h"

#include "loggers/network_logger.h"

static void requestSpare(tunnel_t *t, wid_t user_wid, wid_t first);
static void retryMatching(void *userdata);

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

// Inspect only local slots. A migrated companion also has the
// sending worker's published end, even before its Finish reaches us.
static reverseserver_lstate_t *nextUsable(tunnel_t *t, reverseserver_waitlist_t *list, reverseserver_lstate_t *spare)
{
    while (spare && ! pipeCanReply(t, spare->line))
    {
        reverseserver_lstate_t *next = spare->next;
        // The sealed input's own Finish or Abort still owns cleanup.
        reverseserverLeaveWaiting(list, spare, kReverseHalfClosed);
        spare = next;
    }
    return spare;
}

static reverseserver_lstate_t *oldestUser(tunnel_t *t, reverseserver_worker_state_t *state)
{
    while (state->users.head)
    {
        reverseserver_lstate_t *user = state->users.head;
        line_t                 *line = user->line;
        if (! tunnelDispatchAdmitCallback(line, t))
        {
            reverseserverLeaveWaiting(&state->users, user, kReverseHalfClosed);
            continue;
        }
        // An upload accepted before EOF still needs the spare, even behind a gate.
        if (! lineHasCloseDeadline(line) || bufferqueueGetEntryCount(&user->pending) ||
            tunnelPayloadPending(line, true))
            return user;
        if (tunnelOutputSealed(t, line, false))
        {
            reverseserverLeaveWaiting(&state->users, user, kReverseHalfClosed);
            continue;
        }
        // Finish can still be crossing a relay that owes us its final bytes.
        // Let runnable work decide first. A parked relay may need pairing to resume.
        if (! tunnelDispatchHasRunnableEntries(line))
            return user;
        discard wloopDefer(getCurrentWorkerLoop(), &state->retry_match, retryMatching, t);
        return NULL;
    }
    return NULL;
}

static bool tryMatchLocal(tunnel_t *t, reverseserver_worker_state_t *state)
{
    reverseserver_lstate_t *user  = oldestUser(t, state);
    reverseserver_lstate_t *spare = nextUsable(t, &state->reverse_links, state->reverse_links.head);
    if (user == NULL || spare == NULL)
        return false;

    // If all users already have transfers coming, keep new local links movable.
    // A newer local link can arrive before the queued companion handshake.
    if (! spare->migrated && ! reserveUser(state))
    {
        while (spare != NULL && ! spare->migrated)
            spare = nextUsable(t, &state->reverse_links, spare->next);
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
    // Local matching serves the oldest user.
    if (state->users.head != NULL && ! wloopDeferPending(&state->retry_match))
        requestSpare(t, wid, 0);
}

void reverseserverCompleteTransfer(tunnel_t *t, wid_t wid)
{
    reverseserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && atomicLoad(&ts->workers[wid].incoming) > 0);
    atomicDec(&ts->workers[wid].incoming);
    // A user could have arrived while this delivery still held its reservation.
    if (! wloopIsQuiescing(getWorkerLoop(wid)))
        matchWaitingUser(t, wid);
}

static void cancelBeforeInit(tunnel_t *t, wid_t wid)
{
    // Stop returns any unclaimed grants after worker inboxes quiesce.
    if (! wloopIsQuiescing(getWorkerLoop(wid)))
        reverseserverCompleteTransfer(t, wid);
}

static bool transferSpare(tunnel_t *t, reverseserver_lstate_t *reverse_state, wid_t user_wid)
{
    reverseserver_tstate_t       *ts     = tunnelGetState(t);
    reverseserver_worker_state_t *target = &ts->workers[user_wid];
    if (reverse_state->phase != kReverseHalfWaiting || ! pipeCanReply(t, reverse_state->line) || ! reserveUser(target))
        return false;

    line_t                       *reverse_line = reverse_state->reverse_line;
    reverseserver_worker_state_t *worker_state = &ts->workers[lineGetWID(reverse_line)];
    buffer_pool_t                *pool         = lineGetBufferPool(reverse_line);
    if (! pipeToWithReservation(t, reverse_line, user_wid, cancelBeforeInit))
    {
        atomicDec(&target->incoming);
        return false;
    }

    // Pack the handshake and waiting FIFO directly into at most three handoffs.
    // Detach all bytes before the first post, which can close the source.
    assert(ts->handshake_length > 0 && ts->handshake_length <= kTunnelPayloadHandoffBytes);
    buffer_queue_t *pending = &reverse_state->pending;
    sbuf_t         *pieces[1 + kReverseServerPendingBytes / kTunnelPayloadHandoffBytes];
    size_t          count     = 0;
    size_t          remaining = ts->handshake_length + bufferqueueGetLength(pending);
    sbuf_t         *body      = NULL;
    while (remaining)
    {
        const size_t size  = MIN_SIZE(remaining, kTunnelPayloadHandoffBytes);
        sbuf_t      *piece = tunnelStreamBuffer(pool, size, bufferpoolGetLargeBufferPadding(pool));
        if (! count)
            sbufAppendBytesInPlace(piece, ts->handshake_bytes, ts->handshake_length);
        while (sbufGetLength(piece) < size)
        {
            if (! body)
                body = bufferqueuePopFront(pending);
            sbufMoveTo(piece, body, MIN_SIZE(sbufGetLength(body), size - sbufGetLength(piece)));
            if (! sbufGetLength(body))
            {
                bufferpoolReuseBuffer(pool, body);
                body = NULL;
            }
        }
        assert(count < ARRAY_SIZE(pieces));
        pieces[count++] = piece;
        remaining -= size;
    }
    assert(! body && ! bufferqueueGetEntryCount(pending));
    // The local parser remains a participant until the original wrapper's Finish.
    reverseserverLeaveWaiting(&worker_state->reverse_links, reverse_state, kReverseHalfMoved);

    /* A worker message after replay can still precede its delivery. The
     * companion keeps this reservation through matching or opening failure. */
    for (size_t i = 0; i < count; ++i)
    {
        if (! pipeReplayUpstreamPayload(t, reverse_line, pieces[i]))
        {
            while (++i < count)
                bufferpoolReuseBuffer(pool, pieces[i]);
            break;
        }
    }
    return true;
}

static bool offerSpare(tunnel_t *t, reverseserver_lstate_t *spare, wid_t wid)
{
    for (wid_t target = 0; target < getWorkersCount(); ++target)
    {
        if (target != wid && transferSpare(t, spare, target))
            return true;
    }
    return false;
}

typedef struct
{
    reverseserver_lstate_t *spare;
    wid_t                   target;
    bool                    transferred;
} spare_offer_t;

static void runOffer(void *userdata)
{
    spare_offer_t          *offer = userdata;
    reverseserver_lstate_t *spare = offer->spare;
    offer->transferred = offer->target == kInvalidWID ? offerSpare(spare->tunnel, spare, lineGetWID(spare->line))
                                                      : transferSpare(spare->tunnel, spare, offer->target);
}

/* A worker request or matching retry selects from the live list. Migration
 * and replay of the saved prefix belong to the selected transport. */
static bool offerFromWorker(reverseserver_lstate_t *spare, wid_t target)
{
    spare_offer_t offer = {.spare = spare, .target = target};
    return tunnelRunRoot(spare->tunnel, spare->line, runOffer, &offer) && offer.transferred;
}

static void provideSpare(void *worker_ptr, void *arg1, void *arg2, void *arg3)
{
    discard                   arg3;
    worker_t                 *worker   = worker_ptr;
    tunnel_t                 *t        = arg1;
    const wid_t               user_wid = (wid_t) (uintptr_t) arg2;
    reverseserver_tstate_t   *ts       = tunnelGetState(t);
    reverseserver_waitlist_t *list     = &ts->workers[worker->wid].reverse_links;
    reverseserver_lstate_t   *spare    = nextUsable(t, list, list->head);
    while (spare != NULL && spare->migrated)
        spare = nextUsable(t, list, spare->next);
    if (spare != NULL && offerFromWorker(spare, user_wid))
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
    if (tryMatchLocal(t, state) || wloopDeferPending(&state->retry_match))
        return;

    reverseserver_lstate_t *spare = lineGetState(reverse_line, t);
    if (! spare->migrated)
        discard offerSpare(t, spare, wid);
}

static void retryMatching(void *userdata)
{
    tunnel_t                     *t     = userdata;
    const wid_t                   wid   = getCurrentWorkerWID();
    reverseserver_tstate_t       *ts    = tunnelGetState(t);
    reverseserver_worker_state_t *state = &ts->workers[wid];
    // Several arrivals can share one wake. Always select from the current lists.
    unsigned remaining = 64;
    while (remaining)
    {
        if (tryMatchLocal(t, state))
        {
            --remaining;
            continue;
        }
        if (wloopDeferPending(&state->retry_match))
            return;
        if (! state->deferred_transfers)
            break;
        // Releasing claims can make a local spare eligible again.
        assert(atomicLoad(&state->incoming) >= state->deferred_transfers);
        atomicSub(&state->incoming, state->deferred_transfers);
        state->deferred_transfers = 0;
    }
    // Revisit both sides of the match. The closing user may have left
    // surplus links here while a different worker was waiting for one.
    if (remaining && state->users.head)
        requestSpare(t, wid, 0);
    reverseserver_waitlist_t *list = &state->reverse_links;
    for (reverseserver_lstate_t *spare = nextUsable(t, list, list->head); remaining && spare;)
    {
        reverseserver_lstate_t *next = spare->next;
        if (! spare->migrated)
        {
            if (! offerFromWorker(spare, kInvalidWID))
                return;
            --remaining;
        }
        spare = nextUsable(t, list, next);
    }
    if (! remaining)
        discard wloopDefer(getCurrentWorkerLoop(), &state->retry_match, retryMatching, t);
}
