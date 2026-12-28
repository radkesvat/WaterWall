#include "structure.h"
#include "tunnel_flow_advanced.h"

#include "loggers/network_logger.h"

void connectionfisherclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    connectionfisherclient_lstate_t *ls = lineGetState(l, t);

    assert(ls->role == kConnectionFisherClientRoleMain);
    if (ls->open_child_count == 0)
    {
        /* A competing loss has withdrawn the last candidate. */
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->selected_child != NULL && ! tunnelInputReleasing(t, l, true) &&
        ! tunnelConsumerPaused(t, ls->selected_child, true))
    {
        if (tunnelSubmitPayload(t, ls->selected_child, true, buf, NULL, NULL) == kTunnelPayloadRefused)
            tunnelFailLine(t, l);
        return;
    }

    if (UNLIKELY(sbufGetLength(buf) == 0))
    {
        lineReuseBuffer(l, buf);
        if (ls->selected_child != NULL)
            connectionfisherclientScheduleUploadDrain(lineGetState(ls->selected_child, t));
        return;
    }
    if (UNLIKELY(sbufGetLength(buf) > kConnectionFisherMaxPendingUpBytes - bufferqueueGetLength(&ls->pending_up) ||
                 bufferqueueGetCharge(&ls->pending_up) > kConnectionFisherMaxPendingCharge ||
                 sbufGetQueueCharge(buf) > kConnectionFisherMaxPendingCharge - bufferqueueGetCharge(&ls->pending_up) ||
                 ! bufferqueueTryPushBack(&ls->pending_up, &buf)))
    {
        const size_t pending_bytes   = bufferqueueGetLength(&ls->pending_up);
        const size_t pending_charge  = bufferqueueGetCharge(&ls->pending_up);
        const size_t incoming_bytes  = sbufGetLength(buf);
        const size_t incoming_charge = sbufGetQueueCharge(buf);
        LOGW("ConnectionFisherClient: closing connection: pending upstream payload %s "
             "(queued_bytes=%zu, incoming_bytes=%zu, limit_bytes=%u, queued_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, limit_charge_bytes=%u)",
             incoming_bytes > kConnectionFisherMaxPendingUpBytes - pending_bytes ? "byte limit exceeded"
             : pending_charge > kConnectionFisherMaxPendingCharge ||
                     incoming_charge > kConnectionFisherMaxPendingCharge - pending_charge
                 ? "storage charge limit exceeded"
                 : "queue admission failed",
             pending_bytes,
             incoming_bytes,
             (unsigned) kConnectionFisherMaxPendingUpBytes,
             pending_charge,
             incoming_charge,
             (unsigned) kConnectionFisherMaxPendingCharge);
        lineReuseBuffer(l, buf);
        tunnelFailLine(t, l);
        return;
    }
    tunnelHoldUpstreamInput(t, l);
    if (ls->selected_child != NULL)
        connectionfisherclientScheduleUploadDrain(lineGetState(ls->selected_child, t));
}
