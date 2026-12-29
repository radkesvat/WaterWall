#include "internal.h"
#include "tunnel_flow_advanced.h"

void httpproxyclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    hpc_tstate_t *ts = tunnelGetState(t);
    hpc_lstate_t *ls = lineGetState(l, t);
    *ls = (hpc_lstate_t) {.t = t, .line = l, .upload_remaining = ts->content_length, .progress_at = hpcNow(l)};
    sbuf_t *request  = hpcBuildRequest(t, l);
    if (! request)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    lineResolveInputTransport(t, l, kAddressContextTransportTcp);
    if (! hpcStartTimer(t, l))
    {
        memoryZero(sbufGetMutablePtr(request), sbufGetLength(request));
        lineReuseBuffer(l, request);
        tunnelCloseFrom(t, l);
        return;
    }
    if (ts->connect)
    {
        /* The response opens the upload gate, even for a paused client. */
        tunnelRequireControlInput(t, l, false, true);
        tunnelStartupHold(t, l);
    }
    tunnelNextUpstreamInit(t, l);

    ls->connect_at = ls->progress_at = hpcNow(l);
    tunnelNextUpstreamPayload(t, l, request);
}
