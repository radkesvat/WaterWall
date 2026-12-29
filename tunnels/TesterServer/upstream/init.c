#include "structure.h"

void testerserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    // A worker packet slot starts zeroed and may receive Init from multiple
    // heads. Keep any earlier requests and Pause on that shared line.
    if (! l->is_packet_line)
        *(testerserver_lstate_t *) lineGetState(l, t) = (testerserver_lstate_t) {0};
    tunnelPrevDownstreamEst(t, l);
}
