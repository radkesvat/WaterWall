#include "structure.h"

static void wireReady(void *userdata)
{
    httpserver_lstate_t *ls = userdata;
    ls->source_paused       = false;
    if (! httpserverRefreshSource(ls))
        tunnelFailLine(ls->tunnel, ls->line);
}

void httpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        httpserverSplitDownstreamPayload(t, l, buf);
        return;
    }

    assert(ls->service_started);
    if (! httpserverTransportWriteResponse(t, l, ls, buf))
    {
        tunnelFailLine(t, l);
        return;
    }
    /* HTTP/1 hands complete chunks or WebSocket frames to WW. A silent
     * transport gate can hold those frames without an advisory Pause. */
    if (ls->runtime_proto != kHttpServerRuntimeHttp2 && tunnelNeighborPayloadBlocked(t, l, false))
    {
        ls->source_paused = true;
        if (! tunnelDecide(t, l, false, kTunnelDecisionWritable, false, &ls->source_resume, wireReady, ls) ||
            ! httpserverRefreshSource(ls))
            tunnelFailLine(t, l);
    }
}
