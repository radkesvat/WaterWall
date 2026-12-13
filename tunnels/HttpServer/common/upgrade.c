#include "transport.h"

#include "loggers/network_logger.h"

void httpserverTransportQueueUpgradePayload(tunnel_t *t, line_t *l, sbuf_t *buf, bool upstream)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    /* Raw callbacks can re-enter while 101 and the admitted tails are being sent.
     * The original input suffix stays ahead of this bounded reentry queue. */
    buffer_queue_t *queue  = upstream ? &ls->split_pending_up : &ls->pending_down;
    const size_t    charge = bufferqueueGetCharge(queue);
    if (charge > kHttpServerUpgradeQueueChargeLimit ||
        sbufGetQueueCharge(buf) > kHttpServerUpgradeQueueChargeLimit - charge)
    {
        lineReuseBuffer(l, buf);
        httpserverTransportCloseBothDirections(t, l, ls);
        return;
    }
    if (! bufferqueueTryPushBack(queue, &buf))
    {
        lineReuseBuffer(l, buf);
        httpserverTransportCloseBothDirections(t, l, ls);
    }
}

static bool httpserverTransportDrainRawUp(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    while (! bufferstreamIsEmpty(&ls->in_stream) || bufferqueueGetEntryCount(&ls->split_pending_up) != 0)
    {
        sbuf_t *buf = ! bufferstreamIsEmpty(&ls->in_stream) ? bufferstreamTakeChunk(&ls->in_stream)
                                                            : bufferqueuePopFront(&ls->split_pending_up);

        if (ls->next_finished)
        {
            lineReuseBuffer(l, buf);
            continue;
        }

        line_t *target = httpserverUpstreamTargetLine(ls, l);
        tunnelNextUpStreamPayload(t, target, buf);

        if (! lineIsAlive(l) || ! httpserverLinestateIsActive(ls))
        {
            return false;
        }
    }

    return true;
}

bool httpserverTransportFinishCustomUpgrade(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    assert(ls->runtime_proto == kHttpServerRuntimeUpgradedRaw);
    do
    {
        if (! httpserverTransportDrainRawUp(t, l, ls) || ! httpserverTransportFlushPendingDown(t, l, ls))
            return false;
    } while (bufferqueueGetEntryCount(&ls->split_pending_up) != 0);
    if (ls->receive.draining || ls->line_role == kHttpServerLineWire)
        return true;
    assert(ls->split_role == kHttpServerSplitRoleNone);
    assert(! ls->prev_finished && ! ls->next_finished);
    httpserverLinestateDestroy(ls);
    tunnelBypassLine(t, l);
    return true;
}
