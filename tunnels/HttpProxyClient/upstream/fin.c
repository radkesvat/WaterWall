#include "internal.h"
void httpproxyclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    hpc_lstate_t *ls       = lineGetState(l, t);
    hpc_tstate_t *ts       = tunnelGetState(t);
    bool          terminal = ! (ls->accepted && ls->body.kind == kHpsBodyDone) && ! ts->connect &&
                    ts->upload == kHpcBodyChunked && hpcAllowed(t, l);
    if (terminal)
    {
        sbuf_t *last = hpcBuffer(l, 5);
        memoryCopy(sbufGetMutablePtr(last), "0\r\n\r\n", 5);
        sbufSetLength(last, 5);
        tunnelNextUpstreamPayload(t, l, last);
    }
    hpcDestroyState(t, l);
    tunnelNextUpstreamFinish(t, l);
}
