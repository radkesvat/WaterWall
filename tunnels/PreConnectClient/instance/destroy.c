#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                    context;
    preconnectclient_tstate_t *ts = tunnelGetState(t);

    for (wid_t wid = 0; wid < getWorkersCount(); wid++)
    {
        if (UNLIKELY(ts->threadlocal_pool[wid].owned_spares != NULL))
        {
            LOGF("PreConnectClient: destroy observed an undrained spare line on worker %d", (int) wid);
            abortProgramNow(1);
        }
    }

    if (ts->unused_spares != NULL)
    {
        idletableDestroy(ts->unused_spares);
    }
    tunnelDestroy(t);
}
