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
    t->fnInitU    = &muxserverTunnelUpStreamInit;
    t->fnFinU     = &muxserverTunnelUpStreamFinish;
    t->fnPayloadU = &muxserverTunnelUpStreamPayload;
    t->fnPauseU   = &muxserverTunnelUpStreamPause;
    t->fnResumeU  = &muxserverTunnelUpStreamResume;
    t->fnEstD     = &muxserverTunnelDownStreamEst;
    t->fnFinD     = &muxserverTunnelDownStreamFinish;
    t->fnPayloadD = &muxserverTunnelDownStreamPayload;
    t->fnPauseD   = &muxserverTunnelDownStreamPause;
    t->fnResumeD  = &muxserverTunnelDownStreamResume;
}
