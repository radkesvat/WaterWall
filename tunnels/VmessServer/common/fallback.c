#include "auth.h"
#include "internal.h"
#include "tunnel_flow_advanced.h"

static bool vmessserverFallbackResult(tunnel_t *t, line_t *l, fallback_replay_result_e result)
{
    if (result == kFallbackReplayRefused)
        tunnelFailLine(t, l);
    return result == kFallbackReplayOk;
}

void vmessserverFallbackTask(tunnel_t *t, line_t *l)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);
    discard               vmessserverFallbackResult(t, l, fallbackReplayOnTask(&ls->fallback, t, l));
}

void vmessserverSendFallbackPayload(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls)
{
    discard vmessserverFallbackResult(t, l, fallbackReplaySubmit(&ls->fallback, t, l, vmessserverFallbackTask));
}

bool vmessserverStartFallback(tunnel_t *t, line_t *l)
{
    vmessserver_tstate_t *ts = tunnelGetState(t);
    vmessserver_lstate_t *ls = lineGetState(l, t);
    if (ts->fallback_tunnel == NULL || ls->auth_recognized)
    {
        tunnelCloseFrom(t, l);
        return false;
    }
    vmessserverAuthLineDetach(ls);
    fallbackReplayBegin(&ls->fallback, l, ts->fallback_tunnel, &ts->fallback_replay_config);
    ls->phase = kVmessServerPhaseFallback;
    lineMarkFallback(l);
    tunnelSelectUpstreamInit(t, l, ts->fallback_tunnel);
    if (! lineCanStartWork(l, t))
        return false;
    fallbackReplayMarkInitialized(&ls->fallback);
    return vmessserverFallbackResult(t, l, fallbackReplayInitDone(&ls->fallback, t, l, vmessserverFallbackTask));
}
