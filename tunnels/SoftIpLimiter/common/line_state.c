#include "structure.h"

void softiplimiterTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    // An undecided prefix needs more bytes before any successor may start.
    if (tunnelInputBytes(t, l, true))
        tunnelFailLine(t, l);
}

void softiplimiterCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                 reason;
    softiplimiter_lstate_t *ls = lineGetState(l, t);
    softiplimiterReleaseLine(t, ls);
    lineZeroState(ls, sizeof(*ls));
}
