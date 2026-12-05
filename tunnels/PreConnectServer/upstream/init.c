#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    preconnectserver_tstate_t *ts = tunnelGetState(t);
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    /* Hold next's Init until the first payload: an idle pre-opened line then
     * costs nothing past this node and cannot hit a backend's timeouts. */
    preconnectserverLinestateInitialize(ls, t, l);
    ls->idle_handle = idletableCreateItem(ts->waiting_lines,
                                          (hash_t) (uintptr_t) l,
                                          ls,
                                          preconnectserverOnWaitExpire,
                                          lineGetWID(l),
                                          ts->initial_idle_timeout_ms);
    if (UNLIKELY(ls->idle_handle == NULL))
    {
        LOGW("PreConnectServer: closing a line: its first-payload deadline could not be armed");
        preconnectserverLinestateDestroy(ls);
        tunnelPrevDownStreamFinish(t, l);
    }
}
