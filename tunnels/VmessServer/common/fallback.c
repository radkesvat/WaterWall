#include "auth.h"
#include "internal.h"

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
    ls->phase                             = kVmessServerPhaseFallback;
    const fallback_replay_result_e result = fallbackReplayStart(
        &ls->fallback, t, l, ts->fallback_tunnel, &ts->fallback_replay_config, vmessserverFallbackTask);
    return vmessserverFallbackResult(t, l, result);
}
