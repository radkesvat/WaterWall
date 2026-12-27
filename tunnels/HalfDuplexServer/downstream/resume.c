#include "structure.h"

void halfduplexserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    if (ls->state != kCsService)
        return;
    ls->next_paused = false;
    if (tunnelFeedbackPending(&ls->startup_feedback))
    {
        /* A second Pause can close the upload gate during replay. The
         * input-drained wake needs that gate open to finish the release. */
        if (ls->startup_feedback.kind == kTunnelDecisionInputDrained)
            tunnelUnblockUpstreamPayload(ls->upload_tunnel, ls->upload_line);
        return;
    }
    if (closeDrainIsActive(&ls->close_drain) || ls->startup_active)
    {
        halfduplexserverScheduleStartup(t, l);
        return;
    }
    tunnelUnblockUpstreamPayload(ls->upload_tunnel, ls->upload_line);
    if (ls->source_paused && tunnelReceiverPayloadPending(ls->upload_tunnel, ls->upload_line, true))
    {
        halfduplexserverScheduleStartup(t, l);
        return;
    }
    ls->source_paused = false;
    tunnelPrevDownstreamResume(ls->upload_tunnel, ls->upload_line);
}
