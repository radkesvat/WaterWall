#include "structure.h"

#include "loggers/network_logger.h"

static void ctpRollbackStart(ctp_tstate_t *ts)
{
    atomicStoreRelaxed(&ts->stopping, true);
    quiescenceGateCloseAndQuiesce(&ts->prev_gate, quiescenceGateYieldThread, NULL);
    quiescenceGateCloseAndQuiesce(&ts->next_gate, quiescenceGateYieldThread, NULL);
    quiescenceGateCloseAndQuiesce(&ts->packet_ingress_gate, quiescenceGateYieldThread, NULL);
}

void ctpTunnelOnStart(tunnel_t *t)
{
    ctp_tstate_t *ts = tunnelGetState(t);

    if (UNLIKELY(! quiescenceGateOpen(&ts->prev_gate) || ! quiescenceGateOpen(&ts->next_gate) ||
                 ! quiescenceGateOpen(&ts->packet_ingress_gate)))
    {
        LOGF("ConnectionToPackets: failed to open callback admission gates");
        ctpRollbackStart(ts);
        startupFailureRecord(1);
        return;
    }
}
