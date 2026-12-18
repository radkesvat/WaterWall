#include "structure.h"

#include "loggers/network_logger.h"

void reverseserverReconcileSource(tunnel_t *t, line_t *line)
{
    reverseserver_lstate_t *ls = lineGetState(line, t);
    if (ls->phase == kReverseHalfDraining)
        return;
    const bool user   = ls->user_line == line;
    bool       paused = ls->phase == kReverseHalfWaiting;
    if (ls->phase == kReverseHalfPaired)
    {
        reverseserver_lstate_t *peer = lineGetState(user ? ls->reverse_line : ls->user_line, t);
        paused = ls->replaying || bufferqueueGetEntryCount(&ls->pending) != 0 || peer->output_paused;
    }
    if (paused == ls->source_paused)
        return;

    /* Publish the combined waiting/FIFO/consumer hold before notification. */
    ls->source_paused = paused;
    if (paused)
        tunnelPrevDownStreamPause(t, line);
    else
        tunnelPrevDownStreamResume(t, line);
}

void reverseserverSetOutputPaused(tunnel_t *t, line_t *line, bool paused)
{
    reverseserver_lstate_t *half = lineGetState(line, t);
    if (half->phase == kReverseHalfClosed || half->phase == kReverseHalfMoved)
        return;
    half->output_paused = paused;
    if (half->phase == kReverseHalfPaired)
    {
        if (paused)
            reverseserverReconcileSource(t, half->user_line == line ? half->reverse_line : half->user_line);
        else
            reverseserverDrainPair(t, half->user_line);
    }
    else if (! paused && half->phase == kReverseHalfDraining)
        reverseserverPumpClose(t, line);
}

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
        reverseserverCloseLine(t, line);
        return false;
    }
    sbuf_t *ordinary = sbufTryEnsureOrdinary(lineGetBufferPool(line), buf);
    if (ordinary == NULL)
    {
        lineReuseBuffer(line, buf);
        reverseserverCloseLine(t, line);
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
        reverseserverCloseLine(t, line);
        return false;
    }
    if (ls->replaying)
    {
        ls->replay_admitted += length;
        ++ls->replay_admitted_buffers;
    }
    return true;
}
