#include "structure.h"

void muxserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    // The child ends here. Its Est belongs only to that child.
    discard t;
    discard l;
}
