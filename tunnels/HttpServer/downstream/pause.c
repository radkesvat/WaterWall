#include "structure.h"

void httpserverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    httpserverReadPressure(t, l, true);
}
