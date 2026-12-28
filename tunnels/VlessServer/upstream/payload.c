#include "internal.h"

void vlessserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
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
        tunnelNextUpstreamPayload(t, l, buf);
        return;
    }
    /* An empty first callback still selects fallback. */
    if (sbufGetLength(buf) == 0)
        lineReuseBuffer(l, buf);
    else if (! bufferreaderTryPush(&ls->reader, &buf, kVlessServerMaxBufferedBytes))
    {
        lineReuseBuffer(l, buf);
        tunnelCloseFrom(t, l);
        return;
    }
    if (ls->waiting_for_remote || wloopDeferPending(&ls->input_wake) || tunnelNotifyPending(t, l, true, kNotifyTurn))
    {
        if (! bufferreaderSettle(&ls->reader, kVlessServerMaxInputCharge))
            tunnelCloseFrom(t, l);
        return;
    }
    discard vlessserverDrainInput(t, l, ls);
}
