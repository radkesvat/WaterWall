#include "structure.h"

void packetsplitstreamTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    packetsplitstream_tstate_t *ts = tunnelGetState(t);

    tunnelUpstreamPayload(ts->up_tunnel, l, buf);
}
