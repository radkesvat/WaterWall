#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_progress.h"

uint64_t hpcNow(line_t *l)
{
    return wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
}
bool hpcAllowed(tunnel_t *t, line_t *l)
{
    hpc_tstate_t *ts = tunnelGetState(t);
    return ! ts->workers[lineGetWID(l)].quiescing;
}
void hpcDetachTimer(hpc_lstate_t *ls)
{
    if (! ls->timer)
        return;
    hpc_tstate_t *ts = tunnelGetState(ls->t);
    hpc_worker_t *w  = &ts->workers[lineGetWID(ls->line)];
    if (ls->timer_prev)
        ls->timer_prev->timer_next = ls->timer_next;
    else
        w->timers = ls->timer_next;
    if (ls->timer_next)
        ls->timer_next->timer_prev = ls->timer_prev;
    ls->timer_prev = ls->timer_next = NULL;
    wtimerDeleteAndClear(&ls->timer);
}
void hpcReleaseResponseStorage(hpc_lstate_t *ls)
{
    char *header                              = ls->saved_header;
    ls->saved_header                          = NULL;
    ls->response                 = (hps_header_t) {0};
    ls->header_scanned                        = 0;
    ls->header_started                        = false;
    ls->header_at                             = 0;
    ls->informational                         = 0;
    memoryFree(header);
}

void hpcDestroyState(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard       reason;
    hpc_lstate_t *ls = lineGetState(l, t);
    hpcDetachTimer(ls);
    if (ls->request)
    {
        memoryZero(sbufGetMutablePtr(ls->request), sbufGetLength(ls->request));
        lineReuseBuffer(l, ls->request);
    }
    hpcReleaseResponseStorage(ls);
    lineZeroState(ls, sizeof(*ls));
}
void hpcClose(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l);
}

/* A parked writer may have only a delivered suffix. Writes already
 * submitted to the next receiver keep their place ahead of Finish. */
static bool owesInput(tunnel_t *t, line_t *l, bool up)
{
    return (tunnelInputBytes(t, l, up) || tunnelReceiverPayloadPending(t, l, up)) && ! tunnelStreamReaderGone(t, l, up);
}

static void timeout(wtimer_t *timer)
{
    hpc_lstate_t *ls  = weventGetUserdata(timer);
    tunnel_t     *t   = ls->t;
    line_t       *l   = ls->line;
    hpc_tstate_t *ts  = tunnelGetState(t);
    if (! tunnelDispatchAdmitCallback(l, t) || ! hpcAllowed(t, l))
        return;
    uint64_t      now = hpcNow(l);
    if ((ls->header_started && ! ls->accepted && now - ls->header_at >= ts->header_timeout) ||
        (ts->connect && ! ls->accepted && now - ls->connect_at >= ts->connect_timeout) ||
        now - ls->progress_at >= ts->idle_timeout)
    {
        const bool header = ls->header_started && ! ls->accepted && now - ls->header_at >= ts->header_timeout;
        const bool connect = ts->connect && ! ls->accepted && now - ls->connect_at >= ts->connect_timeout;
        LOGW("HttpProxyClient: closing connection: %s deadline expired (elapsed_ms=%" PRIu64 ", timeout_ms=%u)",
             header    ? "response header"
             : connect ? "CONNECT response"
                       : "idle",
             now - (header    ? ls->header_at
                    : connect ? ls->connect_at
                              : ls->progress_at),
             header    ? ts->header_timeout
             : connect ? ts->connect_timeout
                       : ts->idle_timeout);
        if (hpcResponseBodyIncomplete(ls) || owesInput(t, l, true) || owesInput(t, l, false))
            tunnelFailLine(t, l);
        else
            hpcClose(t, l);
        return;
    }
}
bool hpcStartTimer(tunnel_t *t, line_t *l)
{
    hpc_tstate_t *ts       = tunnelGetState(t);
    hpc_lstate_t *ls       = lineGetState(l, t);
    uint32_t      interval = min(1000, min(ts->header_timeout, ts->idle_timeout));
    if (ts->connect)
        interval = min(interval, ts->connect_timeout);
    ls->timer = wtimerAdd(getWorkerLoop(lineGetWID(l)), timeout, interval, INFINITE);
    if (! ls->timer)
        return false;
    hpc_worker_t *w = &ts->workers[lineGetWID(l)];
    ls->timer_next  = w->timers;
    if (w->timers)
        w->timers->timer_prev = ls;
    w->timers = ls;
    weventSetUserData(ls->timer, ls);
    return true;
}

/* Only a deferred Finish keeps a parser turn after ordinary retries are
 * revoked. The closing direction owns that turn until completion. */
input_result_t hpcYield(tunnel_t *t, line_t *l, bool up, bool draining)
{
    if (! draining)
        tunnelYieldInput(t, l, up);
    else if (! tunnelRequestTurn(t, l, up, true))
        tunnelFailLine(t, l);
    return kInputBlocked;
}

void hpcDrainTurn(tunnel_t *t, line_t *l)
{
    if (tunnelNotified(t, l, true, kNotifyTurn))
        hpcDrainUpload(t, l);
    else
        hpcDrainResponse(t, l);
}

void hpcRetryUpload(tunnel_t *t, line_t *l)
{
    if (tunnelFinishIsDeferred(t, l))
        hpcDrainUpload(t, l);
    else
        tunnelResumeInput(t, l, true);
}

void hpcRetryResponse(tunnel_t *t, line_t *l)
{
    if (tunnelFinishIsDeferred(t, l))
        hpcDrainResponse(t, l);
    else
        tunnelResumeInput(t, l, false);
}
