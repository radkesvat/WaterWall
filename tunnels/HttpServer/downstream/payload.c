#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

input_result_t httpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t              *buf = inputTake(input);
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        httpserverSplitDownstreamPayload(t, l, buf);
        return kInputReady;
    }

    assert(ls->service_started);
    if (tunnelOutputSealed(t, l, false))
    {
        lineReuseBuffer(l, buf);
        return kInputReady;
    }
    if (! httpserverTransportWriteResponse(t, l, ls, buf))
    {
        tunnelFailLine(t, l);
        return kInputReady;
    }
    /* HTTP/1 hands complete chunks or WebSocket frames to WW. A capacity
     * check can park a frame without applying pressure. */
    if (ls->runtime_proto != kHttpServerRuntimeHttp2 && tunnelNeighborPayloadBlocked(t, l, false) &&
        tunnelWriteDrain(t, l, false) == kTunnelFlowWaiting)
        tunnelHoldDownstreamInput(t, l);
    return kInputReady;
}
