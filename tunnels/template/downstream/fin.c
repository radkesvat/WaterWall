#include "structure.h"

#include "loggers/network_logger.h"

void templateTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    /* A received Finish owns this slot's cleanup. A local error elsewhere
     * would use tunnelCloseFrom(t, l, templateLinestateDestroy) instead. */
    templateLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
