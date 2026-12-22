#include "structure.h"

void httpclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    httpclientReadPressure(t, l, true);
}
