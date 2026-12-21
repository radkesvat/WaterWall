#include "internal.h"

void vlessserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->line_kind != kVlessServerLineKindUdpRemote);
    if (ls->phase == kVlessServerPhaseClosing)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->phase == kVlessServerPhaseFallback)
    {
        discard vlessserverSendFallbackPayload(t, l, ls, buf);
        return;
    }
    if (ls->phase == kVlessServerPhaseTcp)
    {
        tunnelNextUpStreamPayload(t, l, buf);
        return;
    }
    /* An empty first callback still selects fallback. */
    if (sbufGetLength(buf) == 0)
        lineReuseBuffer(l, buf);
    else if (! bufferreaderTryPush(&ls->reader, &buf, kVlessServerMaxBufferedBytes))
    {
        lineReuseBuffer(l, buf);
        vlessserverCloseLineBidirectional(t, l);
        return;
    }
    if (wloopDeferPending(&ls->input_wake) || tunnelFeedbackPending(&ls->input_ready))
    {
        if (! bufferreaderSettle(&ls->reader, kVlessServerMaxInputCharge))
            vlessserverCloseLineBidirectional(t, l);
        return;
    }
    discard vlessserverDrainInput(t, l, ls);
}
