#include "structure.h"

void muxserverTunnelDownstreamFinish(tunnel_t *t, line_t *child_l)
{
    mux_line_t *child = lineGetState(child_l, t);
    assert(child->is_child);
    if (child->binding)
        muxReactiveFinishChild(child);
}
