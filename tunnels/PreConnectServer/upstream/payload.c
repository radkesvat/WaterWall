#include "structure.h"

#include "loggers/network_logger.h"

static bool preconnectserverStillOpening(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);
    return ls->phase == kPreConnectServerPhaseOpening;
}

static void preconnectserverHandleOpeningPayload(preconnectserver_lstate_t *ls, sbuf_t *buf)
{
    next_init_gate_t            *gate   = &ls->gate;
    const next_init_gate_input_t result = nextinitgateSubmit(gate, &buf);
    if (UNLIKELY(result == kNextInitGateRejected))
    {
        LOGW("PreConnectServer: closing connection: next-Init backlog admission refused "
             "(queued_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, queued_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, charge_limit_bytes=%zu)",
             bufferqueueGetLength(&gate->pending),
             sbufGetLength(buf),
             gate->limits.bytes,
             bufferqueueGetCharge(&gate->pending),
             sbufGetQueueCharge(buf),
             gate->limits.charge);
        lineReuseBuffer(ls->l, buf);
        preconnectserverCloseLineFromRefusal(ls->t, ls->l);
    }
    else if (result == kNextInitGateForward)
    {
        tunnelNextUpStreamPayload(ls->t, ls->l, buf);
    }
}

void preconnectserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (ls->phase == kPreConnectServerPhaseNone)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->phase == kPreConnectServerPhaseOpening)
    {
        preconnectserverHandleOpeningPayload(ls, buf);
        return;
    }

    /* Even an empty delivery must honor the deadline before the next timer sweep. */
    if (ls->idle_handle == NULL || getHRTimeUs() / 1000U >= ls->idle_handle->expire_at_ms)
    {
        lineReuseBuffer(l, buf);
        preconnectserverCloseLineFromRefusal(t, l);
        return;
    }
    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    preconnectserverDetachIdleItem(ls);
    ls->phase = kPreConnectServerPhaseOpening;
    if (nextinitgateOpen(&ls->gate, t, l, buf, preconnectserverStillOpening) == kNextInitGateReady)
    {
        preconnectserverLinestateDestroy(lineGetState(l, t));
        tunnelBypassLine(t, l);
    }
}
