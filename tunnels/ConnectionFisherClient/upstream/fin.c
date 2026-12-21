#include "structure.h"

void connectionfisherclientTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    connectionfisherclientCloseMainLineFromUpstream(t, line);
}
