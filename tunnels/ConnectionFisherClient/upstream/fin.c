#include "structure.h"

void connectionfisherclientTunnelUpStreamFinish(tunnel_t *t, line_t *line)
{
    connectionfisherclientCloseMainLineFromUpstream(t, line);
}
