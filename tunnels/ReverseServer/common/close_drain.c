#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_stream.h"

#include "loggers/network_logger.h"

void reverseserverCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    reverseserver_lstate_t *half = lineGetState(line, t);
    const bool              failed_transfer = half->phase == kReverseHalfOpening && half->migrated;
    if (half->phase == kReverseHalfWaiting)
    {
        reverseserver_tstate_t       *ts     = tunnelGetState(t);
        reverseserver_worker_state_t *worker = &ts->workers[lineGetWID(line)];
        const bool                    retry  = worker->users.head == half && wloopDeferPending(&worker->retry_match);
        reverseserverLeaveWaiting(
            half->user_line == line ? &worker->users : &worker->reverse_links, half, kReverseHalfClosed);
        // The next user can have its own Finish queued before the worker wake.
        // Commit its accepted upload as soon as the older user withdraws.
        if (retry && worker->users.head)
            reverseserverMatchUser(t, worker->users.head->line);
    }
    if (reason == kLineCleanupAbort && half->phase == kReverseHalfPaired)
    {
        line_t                 *other = half->user_line == line ? half->reverse_line : half->user_line;
        reverseserver_lstate_t *peer  = lineGetState(other, t);
        half->phase = peer->phase = kReverseHalfClosed;
        tunnelFailLine(t, other);
    }
    reverseserverLinestateDestroy(half);
    if (failed_transfer)
        reverseserverCompleteTransfer(t, lineGetWID(line));
}

void reverseserverCloseLine(tunnel_t *t, line_t *line)
{
    reverseserver_lstate_t *half = lineGetState(line, t);
    if (half->phase != kReverseHalfPaired)
    {
        tunnelCloseFrom(t, line);
        return;
    }
    // A local failure revokes both halves before calling out. Older
    // callbacks on either line see a closed association until cleanup.
    line_t                 *other = half->user_line == line ? half->reverse_line : half->user_line;
    reverseserver_lstate_t *peer  = lineGetState(other, t);
    half->phase = peer->phase = kReverseHalfClosed;
    lineRef(line);
    tunnelCloseFrom(t, other);
    if (lineCanStartWork(line, t))
        tunnelCloseFrom(t, line);
    lineUnref(line);
}

static void cancelCloseDrain(close_drain_t *drain, const char *reason)
{
    reverseserver_lstate_t *half = container_of(drain, reverseserver_lstate_t, close_drain);
    LOGW("ReverseServer: %s with %zu undelivered application bytes", reason, bufferqueueGetLength(&half->pending));
    tunnelFailLine(half->tunnel, half->line);
}

static void closeDrainExpired(close_drain_t *drain)
{
    cancelCloseDrain(drain, "close drain timed out");
}

void reverseserverQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                 context;
    reverseserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    discard wloopDeferCancel(getWorkerLoop(wid), &ts->workers[wid].retry_match);
    for (reverseserver_lstate_t *ls = ts->workers[wid].active; ls; ls = ls->next_active)
    {
        discard wloopDeferCancel(getWorkerLoop(wid), &ls->wake);
        tunnelCancelFeedback(&ls->delivery);
        closeDrainCancelTimer(&ls->close_drain);
    }
}

void reverseserverStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                 context;
    reverseserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    reverseserver_worker_state_t *worker = &ts->workers[wid];
    while (worker->active != NULL)
        reverseserverCloseLine(t, worker->active->line);
    /* All inboxes have quiesced. The worker owns claims from canceled
     * PipeTunnel Init messages and from the canceled matching wake. */
    worker->deferred_transfers = 0;
    atomicStore(&worker->incoming, 0);
    assert(worker->users.head == NULL && worker->reverse_links.head == NULL && worker->drains == NULL);
}

static void replayClose(void *userdata)
{
    reverseserver_lstate_t *ls   = userdata;
    line_t                 *line = ls->line;
    tunnel_t               *t    = ls->tunnel;
    if (! tunnelDispatchAdmitCallback(line, t) || ls->phase != kReverseHalfDraining)
        return;
    size_t   bytes     = 0;
    unsigned remaining = 64;
    for (;;)
    {
        if (closeDrainTimeRemaining(&ls->close_drain) == 0)
        {
            cancelCloseDrain(&ls->close_drain, "close drain deadline ended");
            break;
        }
        if (remaining-- == 0 || bytes >= kTunnelPayloadHandoffBytes || ! tunnelDispatchCanStartBatch(line))
        {
            reverseserverPumpClose(t, line);
            break;
        }
        if (ls->source_paused)
        {
            // A departed peer no longer holds the survivor's read side.
            ls->source_paused = false;
            tunnelPrevDownstreamResume(t, line);
            continue;
        }
        if (reverseserverOutputPending(ls))
            break;
        if (ls->activation != NULL)
        {
            sbuf_t *activation = ls->activation;
            ls->activation     = NULL;
            bytes += sbufGetLength(activation);
            if (tunnelSubmitPayload(t, line, false, activation, NULL, NULL) == kTunnelPayloadRefused)
            {
                tunnelFailLine(t, line);
                return;
            }
            continue;
        }
        if (bufferqueueGetEntryCount(&ls->pending) == 0)
        {
            reverseserverCloseLine(t, line);
            break;
        }
        if (ls->output_paused)
            break;
        sbuf_t *buf = tunnelPopStreamPiece(line, &ls->pending);
        bytes += sbufGetLength(buf);
        if (tunnelSubmitPayload(t, line, false, buf, NULL, NULL) == kTunnelPayloadRefused)
        {
            tunnelFailLine(t, line);
            return;
        }
    }
}

void reverseserverPumpClose(tunnel_t *t, line_t *line)
{
    reverseserver_lstate_t *ls = lineGetState(line, t);
    if (! wloopDeferPending(&ls->wake) && ! tunnelFeedbackPending(&ls->delivery))
        discard wloopDefer(getCurrentWorkerLoop(), &ls->wake, replayClose, ls);
}

void reverseserverFinishHalf(tunnel_t *t, line_t *line)
{
    reverseserver_lstate_t *source = lineGetState(line, t);
    if (source->phase != kReverseHalfPaired)
        return;
    const bool              from_user = source->user_line == line;
    line_t                 *survivor  = from_user ? source->reverse_line : source->user_line;
    reverseserver_lstate_t *receiver  = lineGetState(survivor, t);
    // Keep only the departing source's output. No future delivery can
    // target that source. The surviving budget has the same empty limits.
    bufferqueueDestroy(&receiver->pending);
    if (UNLIKELY(! bufferqueueTryRebindBudget(&source->pending, &receiver->pending_budget)))
    {
        LOGF("ReverseServer: close drain could not transfer the paired queue budget");
        abortProgramNow(1);
    }
    receiver->pending = source->pending;
    bufferqueueInitEmpty(&source->pending);
    receiver->phase        = kReverseHalfDraining;
    receiver->user_line    = from_user ? NULL : survivor;
    receiver->reverse_line = from_user ? survivor : NULL;
    if (wloopDeferPending(&receiver->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &receiver->wake);
    tunnelCancelFeedback(&receiver->delivery);
    source->phase = kReverseHalfClosed;
    if (receiver->activation == NULL && bufferqueueGetEntryCount(&receiver->pending) == 0 &&
        ! tunnelPayloadPending(survivor, false))
    {
        reverseserverCloseLine(t, survivor);
        return;
    }
    reverseserver_tstate_t *ts = tunnelGetState(t);
    closeDrainBeginAt(&receiver->close_drain,
                      &ts->workers[lineGetWID(survivor)].drains,
                      closeDrainExpired,
                      tunnelFinishTimeMS(t, line) + kCloseDrainTimeoutMs);
    if (! closeDrainArm(&receiver->close_drain, getCurrentWorkerLoop()))
    {
        cancelCloseDrain(&receiver->close_drain, "close drain timer refused");
        return;
    }
    reverseserverPumpClose(t, survivor);
}
