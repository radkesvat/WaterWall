#include "internal.h"
void httpproxyclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    hpc_tstate_t *ts = tunnelGetState(t);
    hpc_lstate_t *ls = lineGetState(l, t);
    *ls = (hpc_lstate_t) {.t = t, .line = l, .upload_remaining = ts->content_length, .progress_at = hpcNow(l)};
    if (! hpcAllowed(t, l) || ! hpcBuildRequest(t, l))
    {
        hpcClose(t, l);
        return;
    }
    ls->carry = memoryAllocate((size_t) max(ts->max_header, kHpsTrailerLimit) + 1);
    if (! hpcStartTimer(t, l))
    {
        hpcClose(t, l);
        return;
    }
    if (ts->connect)
        tunnelStartupHold(&ls->startup, t, l);
    tunnelNextUpstreamInit(t, l);
    if (! hpcAllowed(t, l))
        return;

    sbuf_t *request = ls->request;
    ls->request     = NULL;
    ls->connect_at = ls->progress_at = hpcNow(l);
    tunnelNextUpstreamPayload(t, l, request);
}
