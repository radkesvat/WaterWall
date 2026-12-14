#include "structure.h"

#include "loggers/network_logger.h"

void muxserverTunnelUpStreamInit(tunnel_t *t, line_t *parent_l)
{
    address_context_t *destination = lineGetDestinationAddressContext(parent_l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelPrevDownStreamFinish(t, parent_l);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    muxserver_tstate_t *ts = tunnelGetState(t);
    if ((ts->flow_control == kMuxCredit &&
         muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)])) ||
        ! muxMemoryReserveParent(&ts->memory_budget, tunnelGetNode(t)))
    {
        tunnelPrevDownStreamFinish(t, parent_l);
        return;
    }

    muxserver_lstate_t *parent_ls = lineGetState(parent_l, t);
    muxserverLinestateInitialize(t, parent_ls, parent_l, false, 0);
    if (parent_ls->parent_state->credit != NULL)
    {
        /* Arm the handshake deadline before Est can deliver the preface inline. */
        lineRef(parent_l);
        muxCreditStart(parent_ls->parent_state->credit);
        const bool active = lineIsAlive(parent_l) && parent_ls->parent_state != NULL;
        lineUnref(parent_l);
        if (! active)
            return;
    }
    muxserverScheduleParentStatsLog(t, parent_l);
    tunnelPrevDownStreamEst(t, parent_l);
}
