#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    preconnectclient_spare_t *spare = ((preconnectclient_lstate_t *) lineGetState(l, t))->spare;

    if (spare->phase == kPreConnectClientSpareActive && ! spare->handing_off)
    {
        tunnelPrevDownStreamPayload(t, spare->d, buf);
        return;
    }

    /* Bytes from next before any line took this spare (a server that speaks
     * first), or reentrant bytes during the handoff: keep them in order. */
    if (! bufferqueueTryPushBack(&spare->held, &buf))
    {
        LOGW("PreConnectClient: closing a spare line: held downstream bytes passed the limit "
             "(held_bytes=%zu, incoming_bytes=%u, byte_limit=%u)",
             bufferqueueGetLength(&spare->held),
             sbufGetLength(buf),
             (unsigned int) kPreConnectClientHeldBytes);
        lineReuseBuffer(l, buf);
        preconnectclientCloseSpare(spare, kPreConnectClientCloseHeldOverflow);
    }
}
