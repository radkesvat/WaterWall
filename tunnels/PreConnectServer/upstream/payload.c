#include "structure.h"

void preconnectserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    /* Even an empty delivery must honor the deadline before the next timer sweep. */
    if (ls->idle_handle == NULL || getHRTimeUs() / 1000U >= ls->idle_handle->expire_at_ms)
    {
        lineReuseBuffer(l, buf);
        tunnelCloseFrom(t, l, preconnectserverLinestateDestroy);
        return;
    }
    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    preconnectserverDetachIdleItem(ls);
    nextinitgateOpen(&ls->gate, t, l, buf);
    tunnelMakeTransparent(t, l, preconnectserverLinestateDestroy);
}
