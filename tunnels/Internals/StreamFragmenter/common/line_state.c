#include "structure.h"
#include "tunnel_flow_advanced.h"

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
}

void streamfragmenterCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                    reason;
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    tunnelCancelDrain(&ls->timer_op);
    tunnelCancelDrain(&ls->wake_op);
    if (wloopDeferPending(&ls->wake))
        discard wloopDeferCancel(getWorkerLoop(lineGetWID(l)), &ls->wake);
    wtimerDeleteAndClear(&ls->timer);
    lineZeroState(ls, sizeof(*ls));
}

void streamfragmenterTryTransparent(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t       *ls = lineGetState(l, t);
    const streamfragmenter_tstate_t *ts = tunnelGetState(t);
    assert(ls->tunnel == t);
    if (ls->waiting_for_est || wloopDeferPending(&ls->wake) || ls->timer ||
        ls->protocol == kStreamFragmenterCollecting || tunnelInputHasItem(t, l, true) ||
        tunnelReceiverPayloadPending(t, l, true) || tunnelRetryPending(t, l, true))
        return;
    // An earlier hop can still hold an eligible arrival. Only the arrival timestamp ends timed scope.
    if (! ls->exhausted && ! (ts->tls_hello_fragment && ls->protocol == kStreamFragmenterOpaque))
        return;

    /* The default forwarder still receives the eventual Finish. */
    tunnelMakeTransparent(t, l);
}
