#include "structure.h"

#include "loggers/network_logger.h"

static void closePair(tunnel_t *t, line_t *user_line, line_t *reverse_line)
{
    reverseserverLinestateDestroy(lineGetState(user_line, t));
    reverseserverLinestateDestroy(lineGetState(reverse_line, t));
    lineRef(user_line);
    tunnelPrevDownStreamFinish(t, reverse_line);
    if (lineIsAlive(user_line))
        tunnelNextUpStreamFinish(t, user_line);
    lineUnref(user_line);
}

static void destroyUnpairedHalf(tunnel_t *t, line_t *line, reverseserver_lstate_t *half)
{
    if (half->phase == kReverseHalfWaiting)
    {
        reverseserver_tstate_t       *ts           = tunnelGetState(t);
        reverseserver_worker_state_t *worker_state = &ts->workers[lineGetWID(line)];
        reverseserver_waitlist_t *list = half->user_line == line ? &worker_state->users : &worker_state->reverse_links;
        reverseserverLeaveWaiting(list, half, kReverseHalfClosed);
    }
    reverseserverLinestateDestroy(half);
}

void reverseserverCloseLine(tunnel_t *t, line_t *line)
{
    reverseserver_lstate_t *half = lineGetState(line, t);
    if (half->phase == kReverseHalfPaired)
    {
        closePair(t, half->user_line, half->reverse_line);
        return;
    }

    const bool user = half->user_line == line;
    destroyUnpairedHalf(t, line, half);
    if (user)
        tunnelNextUpStreamFinish(t, line);
    else
        tunnelPrevDownStreamFinish(t, line);
}

static void cancelCloseDrain(close_drain_t *drain, const char *reason)
{
    reverseserver_lstate_t *half = container_of(drain, reverseserver_lstate_t, close_drain);
    LOGW("ReverseServer: %s with %zu undelivered application bytes", reason, bufferqueueGetLength(&half->pending));
    reverseserverCloseLine(half->drain_tunnel, half->user_line != NULL ? half->user_line : half->reverse_line);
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
    for (close_drain_t *drain = ts->workers[wid].drains; drain != NULL; drain = drain->next)
        closeDrainCancelTimer(drain);
}

void reverseserverStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                 context;
    reverseserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    while (ts->workers[wid].drains != NULL)
        cancelCloseDrain(ts->workers[wid].drains, "worker stopped during close drain");
}

void reverseserverPumpClose(tunnel_t *t, line_t *line)
{
    reverseserver_lstate_t *ls = lineGetState(line, t);
    if (ls->phase != kReverseHalfDraining || ls->replaying || ls->handoff_depth != 0)
        return;

    wloop_t   *loop = getWorkerLoop(lineGetWID(line));
    const bool user = ls->user_line == line;
    lineRef(line);
    ++ls->handoff_depth;
    while (lineIsAlive(line) && ls->phase == kReverseHalfDraining)
    {
        if (ls->activation == NULL && bufferqueueGetEntryCount(&ls->pending) == 0)
        {
            reverseserverCloseLine(t, line);
            break;
        }
        if (closeDrainTimeRemaining(&ls->close_drain) == 0)
        {
            cancelCloseDrain(&ls->close_drain, "close drain deadline ended");
            break;
        }
        if (ls->activation != NULL)
        {
            sbuf_t *activation = ls->activation;
            ls->activation     = NULL;
            tunnelPrevDownStreamPayload(t, line, activation);
            continue;
        }
        if (ls->source_paused)
        {
            ls->source_paused = false;
            if (user)
                tunnelNextUpStreamResume(t, line);
            else
                tunnelPrevDownStreamResume(t, line);
            continue;
        }
        if (ls->output_paused)
        {
            --ls->handoff_depth;
            if (! closeDrainArm(&ls->close_drain, loop))
                cancelCloseDrain(&ls->close_drain, "close drain timer refused");
            break;
        }
        sbuf_t *buf = bufferqueuePopFront(&ls->pending);
        if (user)
            tunnelNextUpStreamPayload(t, line, buf);
        else
            tunnelPrevDownStreamPayload(t, line, buf);
    }
    lineUnref(line);
}

void reverseserverFinishHalf(tunnel_t *t, line_t *line)
{
    reverseserver_lstate_t *source = lineGetState(line, t);
    if (source->phase != kReverseHalfPaired)
    {
        destroyUnpairedHalf(t, line, source);
        return;
    }

    const bool              from_user = source->user_line == line;
    line_t                 *survivor  = from_user ? source->reverse_line : source->user_line;
    reverseserver_lstate_t *receiver  = lineGetState(survivor, t);

    /* Each FIFO originally holds bytes from its own source. Discard bytes for
     * the departing source and move its accepted output onto the survivor.
     * The identical budget is empty since pop releases cost before handoff. */
    bufferqueueDestroy(&receiver->pending);
    if (UNLIKELY(! bufferqueueTryRebindBudget(&source->pending, &receiver->pending_budget)))
    {
        LOGF("ReverseServer: close drain could not transfer the paired queue budget");
        abortProgramNow(1);
    }
    receiver->pending = source->pending;
    bufferqueueInitEmpty(&source->pending);

    reverseserver_tstate_t *ts = tunnelGetState(t);
    receiver->phase            = kReverseHalfDraining;
    receiver->user_line        = from_user ? NULL : survivor;
    receiver->reverse_line     = from_user ? survivor : NULL;
    receiver->drain_tunnel     = t;
    closeDrainBegin(&receiver->close_drain, &ts->workers[lineGetWID(survivor)].drains, closeDrainExpired);
    reverseserverLinestateDestroy(source);
    reverseserverPumpClose(t, survivor);
}
