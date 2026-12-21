#include "structure.h"

void packetsplitstreamTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    packetsplitstream_tstate_t *ts = tunnelGetState(t);
    tunnelUpstreamInit(ts->up_tunnel, l);
    tunnelUpstreamInit(ts->down_tunnel, l);
}
