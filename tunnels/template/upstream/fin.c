#include "structure.h"

#include "loggers/network_logger.h"

void templateTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    /* This template borrows l. Retire any local state before forwarding and
     * settle this direction synchronously; never reflect or queue its Finish.
     * Only the actual creator destroys the exact normal line. */
    tunnelNextUpStreamFinish(t, l);
}
