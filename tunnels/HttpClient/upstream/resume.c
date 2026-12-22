#include "structure.h"

void httpclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    httpclientReadPressure(t, l, false);
}
