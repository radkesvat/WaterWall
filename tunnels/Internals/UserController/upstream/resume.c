#include "structure.h"

void usercontrollerTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    usercontrollerBandwidthSetExternalPause(t, l, false, false);
}
