#include "internal.h"

void hpsDetachTimer(hps_session_t *s)
{
    if (! s->timer)
        return;
    hps_worker_t *w = &hpsSettings(s)->workers[lineGetWID(s->line)];
    if (s->timer_prev)
        s->timer_prev->timer_next = s->timer_next;
    else
        w->timers = s->timer_next;
    if (s->timer_next)
        s->timer_next->timer_prev = s->timer_prev;
    s->timer_prev = s->timer_next = NULL;
    wtimerDeleteAndClear(&s->timer);
}

void hpsCleanupLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard        reason;
    hps_session_t *s = lineGetState(l, t);
    hpsDetachTimer(s);
    hpsClearDirection(s, kHpsUpstream);
    hpsClearDirection(s, kHpsDownstream);
    lineZeroState(s, sizeof(*s));
}
