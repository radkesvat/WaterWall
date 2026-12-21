#include "structure.h"

void usercontrollerTunnelDownstreamInit(tunnel_t *tunnel, line_t *line)
{
    usercontrollerOpenLine(tunnel, line, true);
}
