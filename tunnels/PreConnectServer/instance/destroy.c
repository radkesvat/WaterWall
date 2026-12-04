#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                    context;
    preconnectserver_tstate_t *ts = tunnelGetState(t);

    if (ts->waiting_lines != NULL)
    {
        idletableDestroy(ts->waiting_lines);
    }
    tunnelDestroy(t);
}
