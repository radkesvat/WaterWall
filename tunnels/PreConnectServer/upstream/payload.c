#include "structure.h"

#include "loggers/network_logger.h"

static bool preconnectserverStillOpening(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);
    return ls->phase == kPreConnectServerPhaseOpening;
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
        /* Opening state exists only until the initial replay retires it. */
        next_init_gate_input_t result = nextinitgateSubmit(&ls->gate, &buf);
        if (UNLIKELY(result == kNextInitGateRejected))
        {
            LOGW("PreConnectServer: closing connection: next-Init backlog admission refused "
                 "(queued_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, queued_charge_bytes=%zu, "
                 "incoming_charge_bytes=%zu, charge_limit_bytes=%zu)",
                 bufferqueueGetLength(&ls->gate.pending),
                 (size_t) sbufGetLength(buf),
                 ls->gate.limits.bytes,
                 bufferqueueGetCharge(&ls->gate.pending),
                 sbufGetQueueCharge(buf),
                 ls->gate.limits.charge);
            lineReuseBuffer(l, buf);
            preconnectserverCloseLineFromRefusal(t, l);
        }
        else if (result == kNextInitGateForward)
        {
            tunnelNextUpStreamPayload(t, l, buf);
        }
        return;
    }

    /* Waiting state owns its deadline until expiry or worker drain.
     * Check admission first: drain may already have detached that handle.
     * Reject a late first payload even if the expiry timer has not run. */
    if (! wloopNormalDispatchAllowed(getWorkerLoop(lineGetWID(l))) ||
        getHRTimeUs() / 1000U >= ls->idle_handle->expire_at_ms)
    {
        lineReuseBuffer(l, buf);
        preconnectserverCloseLineFromRefusal(t, l);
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
