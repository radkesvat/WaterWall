#include "internal.h"
#include "loggers/network_logger.h"

bool hpcQueueUpload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    if (bufferqueueTryPushBack(&ls->uploads, &b))
        return true;
    const buffer_budget_cost_t usage           = bufferbudgetGetUsage(&ls->budgets[0]);
    const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->budgets[0]);
    const size_t               incoming_bytes  = sbufGetLength(b);
    const size_t               incoming_charge = sbufGetQueueCharge(b);
    LOGW("HttpProxyClient: closing connection: ordering queue refused: %s "
         "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, "
         "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
         incoming_bytes > limits.bytes - usage.bytes      ? "byte budget exceeded"
         : incoming_charge > limits.charge - usage.charge ? "storage charge budget exceeded"
                                                          : "queue admission failed",
         usage.bytes,
         incoming_bytes,
         limits.bytes,
         usage.charge,
         incoming_charge,
         limits.charge);
    lineReuseBuffer(l, b);
    hpcClose(t, l);
    return false;
}
static void updatePressure(tunnel_t *t, line_t *l, bool repeat)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    hpc_tstate_t *ts = tunnelGetState(t);
    if ((! ts->connect && ls->accepted && ls->body.kind == kHpsBodyDone) || ! hpcAllowed(t, l))
        return;
    bool local = (ts->connect && ! ls->accepted) || ls->up_busy || ls->replay_hold ||
                 bufferqueueGetEntryCount(&ls->uploads) != 0;
    bool paused = local || ls->next_paused;
    if (paused == ls->source_paused && (! repeat || local))
        return;
    ls->source_paused = paused;
    if (paused)
        tunnelPrevDownStreamPause(t, l);
    else
        tunnelPrevDownStreamResume(t, l);
}
void hpcPressure(tunnel_t *t, line_t *l)
{
    updatePressure(t, l, false);
}
void hpcSetNextPaused(tunnel_t *t, line_t *l, bool paused)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    ls->next_paused = paused;
    updatePressure(t, l, true);
}
static void replayUpload(void *userdata)
{
    hpc_lstate_t *ls = userdata;
    line_t       *l  = ls->line;
    tunnel_t     *t  = ls->t;
    if (! lineCanStartWork(l, t))
        return;
    lineRef(l);
    discard hpcDrainUpload(t, l);
    lineUnref(l);
}

static bool waitForFeedback(tunnel_t *t, line_t *l, hpc_lstate_t *ls)
{
    ls->up_busy     = false;
    ls->replay_hold = true;
    if (! wloopDeferPending(&ls->replay) && ! wloopDefer(getCurrentWorkerLoop(), &ls->replay, replayUpload, ls))
    {
        hpcClose(t, l);
        return false;
    }
    hpcPressure(t, l);
    return true;
}

bool hpcDrainUpload(tunnel_t *t, line_t *l)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    hpc_tstate_t *ts = tunnelGetState(t);
    if (! ts->connect || ls->up_busy || ! ls->accepted || ! hpcAllowed(t, l))
        return true;
    /* CONNECT acceptance reverses direction. Keep the local hold until
     * the admitted backlog has reached the receiver, including feedback
     * from the last write. Transport Pause remains advisory for those
     * bytes and independently holds new production. */
    size_t count = min((size_t) 64, bufferqueueGetEntryCount(&ls->uploads));
    if (count || ls->replay_hold)
    {
        ls->up_busy = true;
        while (count--)
        {
            if (! tunnelDispatchCanStartBatch(l))
                return waitForFeedback(t, l, ls);
            sbuf_t *b = bufferqueuePopFront(&ls->uploads);
            assert(b);
            ls->progress_at = hpcNow(l);
            tunnelNextUpStreamPayload(t, l, b);
            /* The independent writer has no flow frame. Same-direction
             * input can still enter us and overflow the upload budget. */
            if (! lineCanStartWork(l, t))
                return false;
        }
        ls->up_busy = false;
        if (bufferqueueGetEntryCount(&ls->uploads) || ! tunnelDispatchCanStartBatch(l))
            return waitForFeedback(t, l, ls);
        ls->replay_hold = false;
    }
    hpcPressure(t, l);
    return true;
}
