#pragma once

#include "MuxServer/structure.h"
#include "mux_fixture.h"

/* The failure and framing fixtures supply state and limits directly.
 * Bind the same ten flow routines as the node constructor. */
static inline void muxserverTestBind(tunnel_t *t)
{
    static node_t node = {
        .type = (char *) "MuxServer", .flags = kNodeFlagSupportsSplice, .required_padding_left = kMuxFrameLength};
    if (t->node == NULL)
        t->node = &node;
    muxserver_tstate_t *ts = tunnelGetState(t);
    if (ts->flow_control != kMuxCredit)
        t->payloadAdmissionD = &muxReactiveAdmission;
    for (uint32_t wid = 0; wid < ts->workers_count; ++wid)
        muxReactiveWorkerInit(&ts->worker_states[wid].reactive);
    t->onLineCleanup = muxserverCleanup;
    t->fnInitU    = &muxserverTunnelUpstreamInit;
    t->fnFinishU  = &muxserverTunnelUpstreamFinish;
    t->fnPayloadU = &muxserverTunnelUpstreamPayload;
    t->fnPauseU   = &muxserverTunnelUpstreamPause;
    t->fnResumeU  = &muxserverTunnelUpstreamResume;
    t->fnEstD     = &muxserverTunnelDownstreamEst;
    t->fnFinishD  = &muxserverTunnelDownstreamFinish;
    t->fnPayloadD = &muxserverTunnelDownstreamPayload;
    t->fnPauseD   = &muxserverTunnelDownstreamPause;
    t->fnResumeD  = &muxserverTunnelDownstreamResume;
}
