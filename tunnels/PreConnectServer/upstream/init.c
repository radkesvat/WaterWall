#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    preconnectserver_tstate_t *ts = tunnelGetState(t);
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    /* Waiting for the first byte keeps idle spares from opening backend connections. */
    preconnectserverLinestateInitialize(ls, t, l);
    const wid_t          wid   = lineGetWID(l);
    local_idle_table_t **table = &ts->waiting_lines[wid];
    wloop_t             *loop  = getWorkerLoop(wid);
    if (wloopIsQuiescing(loop))
    {
        tunnelCloseFrom(t, l, preconnectserverLinestateDestroy);
        return;
    }
    if (*table == NULL)
    {
        *table = localIdleTableTryCreate(loop);
    }
    if (*table != NULL)
    {
        /* Idle tables use cached loop time. Start the wait at this Init even during a long callback. */
        wloopUpdateTime(loop);
        ls->idle_handle = localidletableCreateItem(
            *table, (hash_t) (uintptr_t) l, ls, preconnectserverOnWaitExpire, ts->initial_idle_timeout_ms);
    }
    if (UNLIKELY(ls->idle_handle == NULL))
    {
        LOGW("PreConnectServer: closing a line: its first-payload deadline could not be armed");
        tunnelCloseFrom(t, l, preconnectserverLinestateDestroy);
    }
}
