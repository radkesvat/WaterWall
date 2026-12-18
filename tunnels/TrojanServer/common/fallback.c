#include "internal.h"

static void trojanserverFallbackTask(tunnel_t *t, line_t *l);

static bool trojanserverFallbackResult(tunnel_t *t, line_t *l, fallback_replay_result_e result)
{
    if (result == kFallbackReplayRefused)
        trojanserverCloseLineBidirectional(t, l);
    return result == kFallbackReplayOk;
}

static void trojanserverFallbackTask(tunnel_t *t, line_t *l)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    const bool owns_pump = ! ls->pumping;
    if (owns_pump)
        ls->pumping = true;
    const bool ready =
        trojanserverFallbackResult(t, l, fallbackReplayOnTask(&ls->fallback, t, l, trojanserverFallbackTask));
    if (ready && owns_pump)
    {
        ls->pumping = false;
        discard trojanserverPump(t, l);
    }
}

fallback_replay_result_e trojanserverDrainFallbackPayload(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls,
                                                          bool *dispatched)
{
    return fallbackReplayDrainOne(&ls->fallback, t, l, trojanserverFallbackTask, dispatched);
}

bool trojanserverSendFallbackPayload(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, sbuf_t *buf)
{
    /* A direct helper call may run during the independent replay pump.
     * Let its owner drain any queued zero-delay input. */
    const bool owns_pump = ! ls->pumping;
    if (owns_pump)
        ls->pumping = true;
    const bool ready =
        trojanserverFallbackResult(t, l, fallbackReplaySubmit(&ls->fallback, t, l, buf, trojanserverFallbackTask));
    if (ready && owns_pump)
    {
        ls->pumping = false;
        return trojanserverPump(t, l);
    }
    return ready;
}

void trojanserverCloseFallbackFromUpstream(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls)
{
    ls->phase = kTrojanServerPhaseClosing;
    fallbackReplayCloseFromPrev(&ls->fallback, l);
    trojanserverCleanup(t, l);
    tunnelNextUpStreamFinish(t, l);
}

bool trojanserverStartFallback(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls)
{
    trojanserver_tstate_t *ts = tunnelGetState(t);
    if (ts->fallback_tunnel == NULL || bufferreaderLength(&ls->reader) > kTrojanServerMaxPendingBytes)
        goto failed;
    if (! bufferreaderMoveToQueue(&ls->reader, &ls->pending_up, true))
        goto failed;
    if (ts->fallback_replay_config.delay_ms != 0)
    {
        /* The parser has not attached the authenticated TCP output budget.
         * Reuse its empty storage for the selected delayed-fallback policy. */
        bufferbudgetAssertEmpty(&ls->output_budget);
        bufferbudgetInit(&ls->output_budget,
                         (buffer_budget_cost_t) {kTrojanServerMaxPendingBytes, kTrojanServerMaxFallbackCharge});
    }
    if (fallbackReplayBegin(
            &ls->fallback, l, ts->fallback_tunnel, &ts->fallback_replay_config, &ls->output_budget, &ls->pending_up) !=
        kFallbackReplayOk)
        goto failed;
    trojanserverResetHeader(ls);
    ls->phase            = kTrojanServerPhaseFallback;
    ls->branch           = kTrojanServerBranchFallback;
    ls->next_initialized = true;
    lineMarkFallback(l);
    tunnelSelectUpStreamInit(t, l, ts->fallback_tunnel);
    if (! lineCanStartWork(l, t))
        return false;
    /* Init is complete even while replaying the remembered receiver Pause. */
    fallbackReplayMarkInitialized(&ls->fallback);
    if (ls->prev_paused && ! ls->next_pause_sent)
    {
        trojanserverSetPrevPaused(t, l, true);
        if (! lineCanStartWork(l, t))
            return false;
    }
    return trojanserverFallbackResult(t, l, fallbackReplayInitDone(&ls->fallback, t, l, trojanserverFallbackTask));
failed:
    trojanserverCloseLineBidirectional(t, l);
    return false;
}
