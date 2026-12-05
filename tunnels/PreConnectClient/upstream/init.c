#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    preconnectclient_tstate_t     *ts    = tunnelGetState(t);
    preconnectclient_thread_box_t *box   = &ts->threadlocal_pool[lineGetWID(l)];
    preconnectclient_spare_t      *spare = box->ready_head;

    if (spare == NULL)
    {
        /* No established spare on this worker: open this line exactly as if the
         * node were absent, and top the pool up for the next one. */
        preconnectclientRefill(t, lineGetWID(l));
        tunnelBypassLine(t, l);
        tunnelNextUpStreamInit(t, l);
        return;
    }

    preconnectclientTake(spare, l);
}
