#include "structure.h"

void usercontrollerTunnelUpstreamInit(tunnel_t *tunnel, line_t *line)
{
    usercontrollerOpenLine(tunnel, line, false);
}
