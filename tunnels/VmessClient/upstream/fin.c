#include "../../Internals/proxy_stream.h"
#include "internal.h"

void vmessclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    /* A large admitted TCP upload can have a suffix following the first
     * batch of records. Its final records precede any termination marker. */
    if (tunnelInputHasItem(t, l, true))
    {
        tunnelDeferFinish(t, l);
        input_t *input = tunnelInput(t, l, true);
        while (inputHasItem(input))
        {
            sbuf_t *piece = proxyTakeTcpPiece(input);
            if (! piece || ! vmessclientTransmit(t, l, piece))
                return;
        }
        vmessclientCloseLine(t, l, kVmessClientCloseFromPrev);
        tunnelCompleteFinish(t, l);
        return;
    }
    vmessclientCloseLine(t, l, kVmessClientCloseFromPrev);
}
