#include "structure.h"

void usercontrollerTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    usercontrollerBandwidthSetExternalPause(t, l, true, false);
}
