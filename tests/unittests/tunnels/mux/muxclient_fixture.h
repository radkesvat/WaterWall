#pragma once

#include "MuxClient/structure.h"
#include "mux_fixture.h"

/* The failure and framing fixtures supply state and limits directly.
 * Bind the same flow routines as the node constructor. */
static inline void muxclientTestBind(tunnel_t *t)
{
    static node_t node = {
        .type = (char *) "MuxClient", .flags = kNodeFlagSupportsSplice, .required_padding_left = 2 * kMuxFrameLength};
    if (t->node == NULL)
        t->node = &node;
    muxclient_tstate_t *ts = tunnelGetState(t);
    for (uint32_t wid = 0; wid < ts->workers_count; ++wid)
    {
        muxReactiveWorkerInit(&ts->worker_states[wid].reactive);
        muxDetachedInit(&ts->worker_states[wid].credit.detached, &ts->limits, &ts->memory_budget);
    }
    t->onRetryUpstream    = muxReactiveDrain;
    t->onWorkerQuiesce    = muxclientTunnelOnWorkerQuiesce;
    t->onWorkerStop       = muxclientTunnelOnWorkerStop;
    t->onProtocolProgress = muxProtocolProgress;
    t->onLineCleanup      = muxclientCleanup;
    t->fnInitU            = muxclientTunnelUpstreamInit;
    t->fnFinishU          = muxChildFinish;
    t->fnPayloadU         = muxChildPayload;
    t->fnEstD             = muxclientTunnelDownstreamEst;
    t->fnFinishD          = muxParentFinish;
    t->fnPayloadD         = muxParentPayload;
}
