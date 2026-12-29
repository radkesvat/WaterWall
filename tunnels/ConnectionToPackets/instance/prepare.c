#include "structure.h"

#include "loggers/network_logger.h"

static void ctpQueueWorkerPacketInit(void *worker, void *arg1, void *arg2, void *arg3)
{
    const worker_t *owner = worker;
    discard         arg2;
    discard         arg3;

    tunnel_t *t = arg1;

    // Quiescence can close the packet output gate before this message runs.
    if (UNLIKELY(! ctpNextGateEnter(t)))
    {
        return;
    }

    line_t *l = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), owner->wid);

    if (UNLIKELY(! lineCallWithRef(l, tunnelNextUpstreamInit, t)))
    {
        /* Release non-line lifetime references before the Category-D abort. */
        ctpNextGateLeave(t);
        LOGF("ConnectionToPackets: worker packet line died during packet-side init");
        abortProgramNow(1);
        return;
    }
    ctpNextGateLeave(t);
}

void ctpTunnelOnPrepare(tunnel_t *t)
{
    // All workers wait for startup to complete. Queue packet-side Init before
    // any reader's onStart, leaving callback gates closed until our own onStart.
    for (wid_t wi = 0; wi < getWorkersCount(); wi++)
    {
        if (sendWorkerMessageForceQueueWithCleanup(wi, ctpQueueWorkerPacketInit, NULL, t, NULL, NULL) !=
            kWorkerMessageSubmitAccepted)
        {
            LOGF("ConnectionToPackets: required packet-line Init was refused on worker %u", (unsigned int) wi);
            ctp_tstate_t *ts = tunnelGetState(t);
            atomicStoreRelaxed(&ts->stopping, true);
            startupFailureRecord(1);
            return;
        }
    }
}
