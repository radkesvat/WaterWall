#include "structure.h"

#include "loggers/network_logger.h"

void authenticationserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    if (UNLIKELY(wid != 0))
    {
        return;
    }

    authenticationserver_tstate_t *ts = tunnelGetState(t);
    if (ts->verbose)
    {
        LOGD("AuthenticationServer: worker 0 stopping server timers");
    }

    wtimerDeleteAndClear(&ts->save_timer);
    wtimerDeleteAndClear(&ts->session_expiry_timer);
    wtimerDeleteAndClear(&ts->live_timer);
}
