#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverDetachIdleItem(preconnectserver_lstate_t *ls)
{
    if (ls->idle_handle == NULL)
    {
        return;
    }

    local_idle_item_t *item = ls->idle_handle;
    ls->idle_handle         = NULL;
    if (! localidletableRemoveIdleItem(item->table, item))
    {
        LOGF("PreConnectServer: failed to detach a waiting line from the idle table");
        abortProgramNow(1);
    }
}

void preconnectserverOnWaitExpire(local_idle_item_t *item)
{
    preconnectserver_lstate_t *ls = item->userdata;
    tunnel_t                  *t  = ls->t;
    line_t                    *l  = ls->l;
    assert(ls->idle_handle == item);
    assert(! ls->gate.opened);

    if (item->expiring)
    {
        preconnectserver_tstate_t *ts = tunnelGetState(t);
        LOGD("PreConnectServer: closing a line that sent no bytes within %u ms", ts->initial_idle_timeout_ms);
        /* A natural expiry still owns its map key. Retire it before
         * notifications can return this line to the pool. */
        preconnectserverDetachIdleItem(ls);
    }
    else
    {
        /* Worker Stop already detached the item. */
        ls->idle_handle = NULL;
    }
    tunnelCloseFrom(t, l, preconnectserverLinestateDestroy);
}
