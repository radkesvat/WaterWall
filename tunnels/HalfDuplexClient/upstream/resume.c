#include "structure.h"

void halfduplexclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    halfduplexclientSetPrevPaused(t, l, false);
}
