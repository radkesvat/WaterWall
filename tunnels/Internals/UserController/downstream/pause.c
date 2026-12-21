#include "structure.h"

void usercontrollerTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    // The next consumer controls upstream output and its prev-side producer.
    usercontrollerBandwidthSetExternalPause(t, l, true, true);
}
