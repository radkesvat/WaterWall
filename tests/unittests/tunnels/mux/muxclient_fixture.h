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
    t->fnInitU    = &muxclientTunnelUpStreamInit;
    t->fnFinU     = &muxclientTunnelUpStreamFinish;
    t->fnPayloadU = &muxclientTunnelUpStreamPayload;
    t->fnPauseU   = &muxclientTunnelUpStreamPause;
    t->fnResumeU  = &muxclientTunnelUpStreamResume;
    t->fnEstD     = &muxclientTunnelDownStreamEst;
    t->fnFinD     = &muxclientTunnelDownStreamFinish;
    t->fnPayloadD = &muxclientTunnelDownStreamPayload;
    t->fnPauseD   = &muxclientTunnelDownStreamPause;
    t->fnResumeD  = &muxclientTunnelDownStreamResume;
}
