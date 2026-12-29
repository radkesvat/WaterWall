#include "structure.h"

#include "loggers/network_logger.h"

bool reverseserverRetainPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    reverseserver_lstate_t *ls     = lineGetState(line, t);
    const uint32_t          length = sbufGetLength(buf);
    if (length == 0)
    {
        lineReuseBuffer(line, buf);
        return true;
    }
    const buffer_budget_cost_t used  = bufferbudgetGetUsage(&ls->pending_budget);
    const char                *limit = NULL;
    if (length > kReverseServerPendingBytes - used.bytes)
        limit = "byte budget";
    else if (ls->replaying && ls->replay_admitted + length > kReverseServerPendingBytes)
        limit = "replay byte";
    else if (ls->replaying && ls->replay_admitted_buffers >= kReverseServerReplayDeliveries)
        limit = "replay delivery";
    if (limit != NULL)
    {
        LOGW("ReverseServer: closing connection: pending application %s limit exceeded "
             "(retained_bytes=%zu, incoming_bytes=%u, limit_bytes=%u, replay_admitted_bytes=%" PRIu64 ", "
             "replay_admitted_buffers=%u, replay_buffer_limit=%u)",
             limit,
             used.bytes,
             length,
             (unsigned) kReverseServerPendingBytes,
             ls->replay_admitted,
             ls->replay_admitted_buffers,
             (unsigned) kReverseServerReplayDeliveries);
        lineReuseBuffer(line, buf);
        tunnelFailLine(t, line);
        return false;
    }
    sbuf_t *ordinary = sbufTryEnsureOrdinary(lineGetBufferPool(line), buf);
    if (ordinary == NULL)
    {
        lineReuseBuffer(line, buf);
        tunnelFailLine(t, line);
        return false;
    }
    buf = ordinary;
    if (! bufferqueueTryPushBack(&ls->pending, &buf))
    {
        const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->pending_budget);
        const size_t               incoming_charge = sbufGetQueueCharge(buf);
        LOGW("ReverseServer: closing connection: application backlog %s "
             "(retained_bytes=%zu, incoming_bytes=%u, limit_bytes=%zu, retained_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
             incoming_charge > limits.charge - used.charge ? "storage charge budget exceeded"
                                                           : "queue admission failed",
             used.bytes,
             length,
             limits.bytes,
             used.charge,
             incoming_charge,
             limits.charge);
        lineReuseBuffer(line, buf);
        tunnelFailLine(t, line);
        return false;
    }
    if (ls->replaying)
    {
        ls->replay_admitted += length;
        ++ls->replay_admitted_buffers;
    }
    return true;
}
