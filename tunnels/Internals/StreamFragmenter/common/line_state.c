#include "structure.h"

void streamfragmenterLinestateInitialize(streamfragmenter_lstate_t *ls, tunnel_t *t, line_t *l)
{
    assert(ls != NULL && t != NULL && l != NULL);
    const streamfragmenter_tstate_t *ts                 = tunnelGetState(t);
    const bool                       shaping_enabled    = ts->scope != 0 && ts->cut_count != 0;
    const bool                       start_timed_window = ts->timed && ! ts->wait_for_est;

    *ls           = (streamfragmenter_lstate_t) {0};
    ls->tunnel    = t;
    ls->line      = l;
    ls->remaining = ts->scope;

    ls->deadline_us = start_timed_window ? getHRTimeUs() + (uint64_t) ts->scope * 1000 : 0;
    ls->exhausted   = ! shaping_enabled;
    ls->protocol = shaping_enabled && ts->tls_hello_fragment ? kStreamFragmenterAwaitingData : kStreamFragmenterOpaque;
    ls->waiting_for_est = ts->wait_for_est;
    bufferbudgetInit(&ls->budget, (buffer_budget_cost_t) {kStreamFragmenterHardCharge, kStreamFragmenterHardCharge});
}

void streamfragmenterLinestateDestroy(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    tunnelCancelFeedback(&ls->handoff);
    if (wloopDeferPending(&ls->wake))
        discard wloopDeferCancel(getWorkerLoop(lineGetWID(l)), &ls->wake);
    if (ls->timer != NULL)
    {
        weventSetUserData(ls->timer, NULL);
        wtimerDelete(ls->timer);
        ls->timer = NULL;
    }
    while (ls->head != NULL)
    {
        streamfragmenter_job_t *job = ls->head;
        ls->head                    = job->next;
        assert(ls->job_count != 0);
        --ls->job_count;
        lineReuseBuffer(ls->line, job->buf);
        bufferbudgetReservationRelease(&job->reservation);
        memoryFree(job->mapped_cuts);
        memoryFree(job);
    }
    bufferbudgetAssertEmpty(&ls->budget);
    assert(ls->job_count == 0);
    lineZeroState(ls, sizeof(*ls));
}

void streamfragmenterCloseLine(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l, streamfragmenterLinestateDestroy);
}

void streamfragmenterTryTransparent(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t       *ls = lineGetState(l, t);
    const streamfragmenter_tstate_t *ts = tunnelGetState(t);
    assert(ls->tunnel == t);
    if (ls->waiting_for_est || ls->draining || tunnelFeedbackPending(&ls->handoff) || wloopDeferPending(&ls->wake) ||
        ls->head != NULL || ls->timer != NULL || ls->source_paused || ls->protocol == kStreamFragmenterCollecting)
        return;
    if (ts->timed && getHRTimeUs() >= ls->deadline_us)
        ls->exhausted = true;
    if (! ls->exhausted && ! (ts->tls_hello_fragment && ls->protocol == kStreamFragmenterOpaque))
        return;

    /* The default forwarder still receives the eventual Finish. */
    tunnelMakeTransparent(t, l, streamfragmenterLinestateDestroy);
}
