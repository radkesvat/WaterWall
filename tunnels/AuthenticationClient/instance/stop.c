#include "../common/internal.h"

#include "loggers/network_logger.h"

void authenticationclientTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                        context;
    authenticationclient_tstate_t *ts = tunnelGetState(t);

    mutexLock(&ts->control_mutex);
    ts->stopping = true;
    mutexUnlock(&ts->control_mutex);

    if (ts->verbose)
    {
        LOGD("AuthenticationClient: stop requested");
    }
}

void authenticationclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    if (UNLIKELY(wid != 0))
    {
        return;
    }

    authenticationclient_tstate_t *ts = tunnelGetState(t);

    if (ts->verbose)
    {
        LOGD("AuthenticationClient: worker 0 quiescing; deleting timers");
    }

    wtimerDeleteAndClear(&ts->ping_timer);
    wtimerDeleteAndClear(&ts->sync_timer);
    wtimerDeleteAndClear(&ts->journal_timer);
    wtimerDeleteAndClear(&ts->reconnect_timer);
    wtimerDeleteAndClear(&ts->request_timer);
    wtimerDeleteAndClear(&ts->progress_timer);
    authenticationclientLiveClose(ts);
}

void authenticationclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    if (wid != 0)
    {
        return;
    }

    authenticationclient_tstate_t *ts   = tunnelGetState(t);
    line_t                        *line = NULL;
    mutexLock(&ts->control_mutex);
    line = ts->control_line;
    mutexUnlock(&ts->control_mutex);

    if (LIKELY(line != NULL))
    {
        authenticationclientCloseControlLine(t, line, true);
    }
}
