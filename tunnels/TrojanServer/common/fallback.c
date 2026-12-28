#include "internal.h"
#include "tunnel_flow_advanced.h"

static bool trojanserverFallbackResult(tunnel_t *t, line_t *l, fallback_replay_result_e result)
{
    if (result == kFallbackReplayRefused)
        tunnelFailLine(t, l);
    return result == kFallbackReplayOk;
}

void trojanserverFallbackTask(tunnel_t *t, line_t *l)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    discard                trojanserverFallbackResult(t, l, fallbackReplayOnTask(&ls->fallback, t, l));
}

void trojanserverSendFallbackPayload(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls)
{
    discard trojanserverFallbackResult(t, l, fallbackReplaySubmit(&ls->fallback, t, l, trojanserverFallbackTask));
}

bool trojanserverStartFallback(tunnel_t *t, line_t *l)
{
    trojanserver_tstate_t *ts = tunnelGetState(t);
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ts->fallback_tunnel == NULL)
    {
        tunnelCloseFrom(t, l);
        return false;
    }
    fallbackReplayBegin(&ls->fallback, l, ts->fallback_tunnel, &ts->fallback_replay_config);
    ls->phase = kTrojanServerPhaseFallback;
    lineMarkFallback(l);
    tunnelSelectUpstreamInit(t, l, ts->fallback_tunnel);
    if (! lineCanStartWork(l, t))
        return false;
    fallbackReplayMarkInitialized(&ls->fallback);
    return trojanserverFallbackResult(t, l, fallbackReplayInitDone(&ls->fallback, t, l, trojanserverFallbackTask));
}
