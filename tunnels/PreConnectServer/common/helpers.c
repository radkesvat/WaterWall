#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverDetachIdleItem(preconnectserver_lstate_t *ls)
{
    if (ls->idle_handle == NULL)
    {
        return;
    }

    preconnectserver_tstate_t *ts = tunnelGetState(ls->t);
    ls->idle_handle               = NULL;
    if (! idletableRemoveIdleItemByHash(lineGetWID(ls->l), ts->waiting_lines, (hash_t) (uintptr_t) ls->l))
    {
        LOGF("PreConnectServer: failed to detach a waiting line from the idle table");
        abortProgramNow(1);
    }
}

void preconnectserverOnWaitExpire(idle_item_t *item)
{
    preconnectserver_lstate_t *ls = item->userdata;
    tunnel_t                  *t  = ls->t;
    line_t                    *l  = ls->l;
    preconnectserver_tstate_t *ts = tunnelGetState(t);
    assert(ls->idle_handle == item);
    assert(ls->phase == kPreConnectServerPhaseWaiting);

    ls->idle_handle = NULL;
    if (atomicLoadRelaxed(&ts->stopping))
    {
        /* Worker drain: the deadline goes away and the line's owner closes it. */
        return;
    }

    LOGD("PreConnectServer: closing a line that sent no payload within %u ms", ts->initial_idle_timeout_ms);
    preconnectserverLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, l);
}

void preconnectserverCloseLineFromUpstream(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kPreConnectServerPhaseNone)
    {
        return;
    }

    const bool close_next = ls->phase == kPreConnectServerPhaseOpening;
    preconnectserverDetachIdleItem(ls);
    preconnectserverLinestateDestroy(ls);

    if (close_next)
    {
        tunnelNextUpStreamFinish(t, l);
    }
}

void preconnectserverCloseLineFromDownstream(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kPreConnectServerPhaseNone)
    {
        return;
    }

    preconnectserverDetachIdleItem(ls);
    preconnectserverLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, l);
}

void preconnectserverCloseLineFromRefusal(tunnel_t *t, line_t *l)
{
    lineRef(l);

    preconnectserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kPreConnectServerPhaseNone)
    {
        lineUnref(l);
        return;
    }

    const bool close_next = ls->phase == kPreConnectServerPhaseOpening;
    preconnectserverDetachIdleItem(ls);
    preconnectserverLinestateDestroy(ls);

    if (close_next)
    {
        tunnelNextUpStreamFinish(t, l);
    }
    if (lineIsAlive(l))
    {
        tunnelPrevDownStreamFinish(t, l);
    }
    lineUnref(l);
}
