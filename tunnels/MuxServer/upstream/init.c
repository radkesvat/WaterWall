#include "structure.h"
#include "tunnel_startup.h"

void muxserverTunnelUpstreamInit(tunnel_t *t, line_t *parent_l)
{
    if (tunnelSelectAndPublishTransport(t, parent_l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, parent_l);
        return;
    }

    muxserver_tstate_t *ts = tunnelGetState(t);
    if (! muxMemoryReserveParent(&ts->memory_budget, tunnelGetNode(t)))
    {
        tunnelCloseFrom(t, parent_l);
        return;
    }

    muxserver_lstate_t *parent_ls = lineGetState(parent_l, t);
    muxserverLinestateInitialize(t, parent_ls, parent_l, false, 0);
    if (parent_ls->parent_finishing)
    {
        tunnelFailLine(t, parent_l);
        return;
    }
    if (parent_ls->parent_state->credit != NULL)
    {
        /* Arm the handshake deadline before Est can deliver the preface inline. */
        muxCreditStart(parent_ls->parent_state->credit);
        if (! lineCanStartWork(parent_l, t))
            return;
    }
    muxserverScheduleParentStatsLog(t, parent_l);
    tunnelPrevDownstreamEst(t, parent_l);
}
