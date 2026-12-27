#include "structure.h"

/* Replaying one record can close the gate again before the last write's
 * Pause reaches us. Keep the producer held across all such replays. */
void tlsserverPauseBackend(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    tunnelBlockDownstreamPayload(t, l);
    if (! ls->backend_paused && tunnelCanSend(t, l, true))
    {
        ls->backend_paused = true;
        tunnelNextUpstreamPause(t, l);
    }
}

static void resumeBackend(void *userdata)
{
    tlsserver_lstate_t *ls = userdata;
    tunnel_t           *t  = ls->tunnel;
    line_t             *l  = ls->line;
    if (ls->prev_paused || ls->shaping_producer_paused || tunnelFeedbackPending(&ls->direct_ready) ||
        ! ls->backend_paused || ! tunnelCanSend(t, l, true))
        return;

    const bool pending = tunnelReceiverPayloadPending(t, l, false);
    if (pending || tunnelPressurePending(t, l, false))
    {
        if (! tunnelDecide(t,
                           l,
                           false,
                           pending ? kTunnelDecisionInputDrained : kTunnelDecisionPressure,
                           false,
                           &ls->release,
                           resumeBackend,
                           ls))
            tunnelFailLine(t, l);
        return;
    }
    ls->backend_paused = false;
    tunnelNextUpstreamResume(t, l);
}

void tlsserverResumeBackend(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    if (ls->prev_paused || ls->shaping_producer_paused || tunnelFeedbackPending(&ls->direct_ready))
        return;
    tunnelUnblockDownstreamPayload(t, l);
    if (! lineCanStartWork(l, t))
        return; // An independent release can replay Finish synchronously.
    if (ls->backend_paused && ! tunnelFeedbackPending(&ls->release) && tunnelCanSend(t, l, true) &&
        ! tunnelDecide(t, l, false, kTunnelDecisionInputDrained, false, &ls->release, resumeBackend, ls))
        tunnelFailLine(t, l);
}
