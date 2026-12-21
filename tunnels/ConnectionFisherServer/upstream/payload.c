#include "loggers/network_logger.h"
#include "structure.h"

void connectionfisherserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    connectionfisherserver_lstate_t *ls = lineGetState(l, t);
    if (UNLIKELY(sbufGetLength(buf) == 0))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    const size_t limit =
        kConnectionFisherServerMaxPendingBytes + (ls->probe_received ? 0 : kConnectionFisherServerHandshakeLength);
    const size_t retained_bytes  = bufferstreamGetLength(&ls->in_stream);
    const size_t retained_charge = bufferstreamGetCharge(&ls->in_stream);
    const size_t incoming_bytes  = sbufGetLength(buf);
    const size_t incoming_charge = sbufGetQueueCharge(buf);
    if (UNLIKELY(incoming_bytes > limit - retained_bytes || retained_charge > kConnectionFisherServerMaxPendingCharge ||
                 incoming_charge > kConnectionFisherServerMaxPendingCharge - retained_charge))
    {
        LOGW("ConnectionFisherServer: closing connection: pending input %s "
             "(retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, retained_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, charge_limit_bytes=%u)",
             incoming_bytes > limit - retained_bytes ? "byte limit exceeded" : "storage charge limit exceeded",
             retained_bytes,
             incoming_bytes,
             limit,
             retained_charge,
             incoming_charge,
             (unsigned) kConnectionFisherServerMaxPendingCharge);
        lineReuseBuffer(l, buf);
        tunnelCloseFrom(t, l, connectionfisherserverLinestateDestroy);
        return;
    }

    if (! ls->probe_received)
    {
        buf = connectionfisherserverHandleHandshakePayload(t, l, buf);
        if (buf == NULL)
            return;
    }

    tunnelNextUpstreamInit(t, l);
    if (ls->pending_next_pause)
        tunnelNextUpstreamPause(t, l);
    tunnelNextUpstreamPayload(t, l, buf);
    tunnelMakeTransparent(t, l, connectionfisherserverLinestateDestroy);
}
