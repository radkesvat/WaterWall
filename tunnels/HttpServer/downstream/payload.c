#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

void httpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        httpserverSplitDownstreamPayload(t, l, buf);
        return;
    }

    assert(ls->service_started);
    if (tunnelOutputSealed(t, l, false))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (! httpserverTransportWriteResponse(t, l, ls, buf))
    {
        tunnelFailLine(t, l);
        return;
    }
    /* HTTP/1 hands complete chunks or WebSocket frames to WW. A capacity
     * check can park a frame without applying pressure. */
    if (ls->runtime_proto != kHttpServerRuntimeHttp2 && tunnelNeighborPayloadBlocked(t, l, false) &&
        tunnelWriteDrain(t, l, false) == kTunnelFlowWaiting)
        tunnelHoldDownstreamInput(t, l);
}
