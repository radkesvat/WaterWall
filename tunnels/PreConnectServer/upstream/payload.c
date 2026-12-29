#include "structure.h"

input_result_t preconnectserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    /* Even an empty delivery must honor the deadline before the next timer sweep. */
    assert(ls->idle_handle != NULL);
    if (getHRTimeUs() / 1000U >= ls->idle_handle->expire_at_ms)
    {
        inputDrop(input);
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    if (inputLength(input) == 0)
    {
        inputDrop(input);
        return kInputReady;
    }

    preconnectserverDetachIdleItem(ls);
    sbuf_t *first = inputTake(input);
    tunnelNextUpstreamInit(t, l);
    tunnelNextUpstreamPayload(t, l, first);
    tunnelMakeTransparent(t, l);
    return kInputReady;
}
