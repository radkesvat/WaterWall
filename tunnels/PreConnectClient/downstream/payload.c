#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;

    if (spare->phase == kPreConnectClientSpareActive && ! spare->handing_off)
    {
        tunnelPrevDownStreamPayload(t, spare->application, buf);
        return;
    }

    /* Bytes from next before any line took this spare (a server that speaks
     * first), or reentrant bytes during the handoff: keep them in order. */
    if (! bufferqueueTryPushBack(&spare->pending_payloads, &buf))
    {
        LOGW("PreConnectClient: closing a spare line: downstream backlog admission refused "
             "(queued_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, queued_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, charge_limit_bytes=%zu)",
             bufferqueueGetLength(&spare->pending_payloads),
             sbufGetLength(buf),
             spare->pending_budget.limits.bytes,
             bufferqueueGetCharge(&spare->pending_payloads),
             sbufGetQueueCharge(buf),
             spare->pending_budget.limits.charge);
        lineReuseBuffer(l, buf);
        preconnectclientCloseSpare(spare, kPreConnectClientCloseHeldOverflow);
    }
}
