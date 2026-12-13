#include "structure.h"

#include "loggers/network_logger.h"

void reverseserverTunnelDownStreamEst(tunnel_t *t, line_t *user_line)
{
    discard t;
    discard user_line;

    LOGF("ReverseServer: Downstream Est is disabled");
    abortProgramNow(1);
}
