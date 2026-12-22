#include "structure.h"

void httpserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    httpserverReadPressure(t, l, false);
}
