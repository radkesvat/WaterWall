#include "internal.h"
void hpcFinishUpload(tunnel_t *t, line_t *l)
{
    hpc_lstate_t *ls       = lineGetState(l, t);
    hpc_tstate_t *ts       = tunnelGetState(t);
    if (ts->connect || (ls->accepted && ls->body.kind == kHpsBodyDone) || ! hpcAllowed(t, l))
        return;
    if (ts->upload == kHpcBodyFixed && ls->upload_remaining != 0)
    {
        tunnelFailLine(t, l);
        return;
    }
    if (ts->upload == kHpcBodyChunked)
    {
        sbuf_t *last = hpcBuffer(l, 5);
        memoryCopy(sbufGetMutablePtr(last), "0\r\n\r\n", 5);
        sbufSetLength(last, 5);
        tunnelNextUpstreamPayload(t, l, last);
    }
}

void httpproxyclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (! tunnelInputHasItem(t, l, true))
    {
        hpcFinishUpload(t, l);
        return;
    }
    tunnelDeferFinish(t, l);
    hpcDrainUpload(t, l);
}
