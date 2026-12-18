#include "structure.h"

#include "loggers/network_logger.h"

void templateTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    templateLinestateInitialize(lineGetState(l, t));
    tunnelNextUpStreamInit(t, l);
}
