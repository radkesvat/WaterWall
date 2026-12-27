#pragma once

#include "MuxClient/structure.h"
#include "mux_fixture.h"

/* The failure and framing fixtures supply state and limits directly.
 * Bind the same ten flow routines as the node constructor. */
static inline void muxclientTestBind(tunnel_t *t)
{
    static node_t node = {
        .type = (char *) "MuxClient", .flags = kNodeFlagSupportsSplice, .required_padding_left = 2 * kMuxFrameLength};
    if (t->node == NULL)
        t->node = &node;
    muxclient_tstate_t *ts = tunnelGetState(t);
    if (ts->flow_control != kMuxCredit)
        t->payloadAdmissionU = &muxReactiveAdmission;
    for (uint32_t wid = 0; wid < ts->workers_count; ++wid)
        muxReactiveWorkerInit(&ts->worker_states[wid].reactive);
    t->onLineCleanup = muxclientCleanup;
    t->fnInitU    = &muxclientTunnelUpstreamInit;
    t->fnFinishU  = &muxclientTunnelUpstreamFinish;
    t->fnPayloadU = &muxclientTunnelUpstreamPayload;
    t->fnPauseU   = &muxclientTunnelUpstreamPause;
    t->fnResumeU  = &muxclientTunnelUpstreamResume;
    t->fnEstD     = &muxclientTunnelDownstreamEst;
    t->fnFinishD  = &muxclientTunnelDownstreamFinish;
    t->fnPayloadD = &muxclientTunnelDownstreamPayload;
    t->fnPauseD   = &muxclientTunnelDownstreamPause;
    t->fnResumeD  = &muxclientTunnelDownstreamResume;
}
