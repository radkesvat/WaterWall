#include "internal.h"
#include "tunnel_flow_advanced.h"

static bool vlessserverFallbackResult(tunnel_t *t, line_t *l, fallback_replay_result_e result)
{
    if (result == kFallbackReplayRefused)
        tunnelFailLine(t, l);
    return result == kFallbackReplayOk;
}

void vlessserverFallbackTask(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    discard               vlessserverFallbackResult(t, l, fallbackReplayOnTask(&ls->fallback, t, l));
}

void vlessserverSendFallbackPayload(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    discard vlessserverFallbackResult(t, l, fallbackReplaySubmit(&ls->fallback, t, l, vlessserverFallbackTask));
}

bool vlessserverStartFallback(tunnel_t *t, line_t *l)
{
    vlessserver_tstate_t *ts = tunnelGetState(t);
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (ts->fallback_tunnel == NULL)
    {
        tunnelCloseFrom(t, l);
        return false;
    }
    fallbackReplayBegin(&ls->fallback, l, ts->fallback_tunnel, &ts->fallback_replay_config);
    ls->phase = kVlessServerPhaseFallback;
    lineMarkFallback(l);
    tunnelSelectUpstreamInit(t, l, ts->fallback_tunnel);
    if (! lineCanStartWork(l, t))
        return false;
    fallbackReplayMarkInitialized(&ls->fallback);
    return vlessserverFallbackResult(t, l, fallbackReplayInitDone(&ls->fallback, t, l, vlessserverFallbackTask));
}
