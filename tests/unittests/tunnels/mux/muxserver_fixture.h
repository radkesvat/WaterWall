#pragma once

#include "MuxServer/structure.h"
#include "mux_fixture.h"

/* The failure and framing fixtures supply state and limits directly.
 * Bind the same flow routines as the node constructor. */
static inline void muxserverTestBind(tunnel_t *t)
{
    static node_t node = {
        .type = (char *) "MuxServer", .flags = kNodeFlagSupportsSplice, .required_padding_left = kMuxFrameLength};
    if (t->node == NULL)
        t->node = &node;
    muxserver_tstate_t *ts = tunnelGetState(t);
    for (uint32_t wid = 0; wid < ts->workers_count; ++wid)
    {
        muxReactiveWorkerInit(&ts->worker_states[wid].reactive);
        muxDetachedInit(&ts->worker_states[wid].credit.detached, &ts->limits, &ts->memory_budget);
    }
    t->onRetryDownstream  = muxReactiveDrain;
    t->onWorkerQuiesce    = muxserverTunnelOnWorkerQuiesce;
    t->onWorkerStop       = muxserverTunnelOnWorkerStop;
    t->onProtocolProgress = muxProtocolProgress;
    t->onLineCleanup      = muxserverCleanup;
    t->fnInitU            = muxserverTunnelUpstreamInit;
    t->fnFinishU          = muxParentFinish;
    t->fnPayloadU         = muxParentPayload;
    t->fnEstD             = muxserverTunnelDownstreamEst;
    t->fnFinishD          = muxChildFinish;
    t->fnPayloadD         = muxChildPayload;
}
