#include "structure.h"

void streamfragmenterTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    if (! ls->waiting_for_est)
    {
        tunnelPrevDownstreamEst(t, l);
        return;
    }

    const streamfragmenter_tstate_t *ts = tunnelGetState(t);
    if (ts->timed)
        ls->deadline_us = getHRTimeUs() + (uint64_t) ts->scope * 1000;

    /* Dispatch delays further input to this slot until Est returns. */
    tunnelPrevDownstreamEst(t, l);
    ls->waiting_for_est = false;
    /* An owner can close during Est. With another transform in between,
     * its queued Finish has not reached our slot yet. */
    if (ls->head != NULL && tunnelDispatchHasRunnableEntries(l))
    {
        ls->settling_est = true;
        streamfragmenterYieldDrain(ls);
        return;
    }
    streamfragmenterDrain(t, l);
}
