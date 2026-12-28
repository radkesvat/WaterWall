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
    discard vlessserverFallbackResult(t, l, fallbackReplayOnTask(&ls->fallback, t, l, vlessserverFallbackTask));
}

bool vlessserverSendFallbackPayload(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, sbuf_t *buf)
{
    return vlessserverFallbackResult(t, l, fallbackReplaySubmit(&ls->fallback, t, l, buf, vlessserverFallbackTask));
}

bool vlessserverStartFallback(tunnel_t *t, line_t *l)
{
    vlessserver_tstate_t *ts = tunnelGetState(t);
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (ts->fallback_tunnel == NULL)
        goto failed;
    if (! bufferreaderMoveToQueue(&ls->reader, &ls->pending_up, true))
        goto failed;
    if (ts->fallback_replay_config.delay_ms != 0)
    {
        /* Fallback selection precedes TCP budget attachment. */
        bufferbudgetAssertEmpty(&ls->upstream_budget);
        bufferbudgetInit(&ls->upstream_budget,
                         (buffer_budget_cost_t) {kVlessServerMaxPendingBytes, kVlessServerMaxFallbackCharge});
    }
    if (fallbackReplayBegin(&ls->fallback,
                            l,
                            ts->fallback_tunnel,
                            &ts->fallback_replay_config,
                            &ls->upstream_budget,
                            &ls->pending_up) != kFallbackReplayOk)
        goto failed;
    ls->phase = kVlessServerPhaseFallback;
    lineMarkFallback(l);
    tunnelSelectUpstreamInit(t, l, ts->fallback_tunnel);
    if (! lineCanStartWork(l, t))
        return false;
    fallbackReplayMarkInitialized(&ls->fallback);
    return vlessserverFallbackResult(t, l, fallbackReplayInitDone(&ls->fallback, t, l, vlessserverFallbackTask));
failed:
    tunnelCloseFrom(t, l);
    return false;
}
