#include "structure.h"

#include "loggers/network_logger.h"

void reverseserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                 context;
    reverseserver_tstate_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        assert(ts->workers[wid].active == NULL && ts->workers[wid].users.head == NULL &&
               ts->workers[wid].reverse_links.head == NULL && atomicLoad(&ts->workers[wid].incoming) == 0);
    }
    reverseclientHandshakeDestroy(ts->handshake_bytes);
    tunnelDestroy(t);
}
