#include "auth.h"
#include "internal.h"

static bool vmessserverFallbackResult(tunnel_t *t, line_t *l, fallback_replay_result_e result)
{
    if (result == kFallbackReplayRefused)
        vmessserverCloseLineBidirectional(t, l);
    return result == kFallbackReplayOk;
}

static void vmessserverFallbackTask(tunnel_t *t, line_t *l)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);
    discard vmessserverFallbackResult(t, l, fallbackReplayOnTask(&ls->fallback, t, l, vmessserverFallbackTask));
}

bool vmessserverSendFallbackPayload(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls, sbuf_t *buf)
{
    return vmessserverFallbackResult(t, l, fallbackReplaySubmit(&ls->fallback, t, l, buf, vmessserverFallbackTask));
}

static bool finishFallbackInit(vmessserver_lstate_t *ls)
{
    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;
    if (ls->response_paused)
    {
        ls->response_paused = false;
        tunnelNextUpstreamPause(t, l);
        if (! lineCanStartWork(l, t))
            return false;
    }
    return vmessserverFallbackResult(t, l, fallbackReplayInitDone(&ls->fallback, t, l, vmessserverFallbackTask));
}

static void fallbackReady(void *userdata)
{
    vmessserver_lstate_t *ls = userdata;
    if (lineCanStartWork(ls->line, ls->tunnel))
        discard finishFallbackInit(ls);
}

bool vmessserverStartFallback(tunnel_t *t, line_t *l)
{
    vmessserver_tstate_t *ts = tunnelGetState(t);
    vmessserver_lstate_t *ls = lineGetState(l, t);
    if (ts->fallback_tunnel == NULL || ls->auth_recognized)
        goto failed;
    vmessserverAuthLineDetach(ls);
    vmessserverRetainActiveHead(ls);
    if (ls->header_filled != 0)
    {
        buffer_pool_t *pool   = lineGetBufferPool(l);
        sbuf_t        *prefix = bufferpoolGetBestFit(pool, ls->header_filled, bufferpoolGetLargeBufferPadding(pool));
        sbufWrite(prefix, ls->header, ls->header_filled);
        sbufSetLength(prefix, ls->header_filled);
        if (! bufferqueueTryPushFront(&ls->pending_up, &prefix))
        {
            lineReuseBuffer(l, prefix);
            goto failed;
        }
    }
    if (fallbackReplayBegin(&ls->fallback,
                            l,
                            ts->fallback_tunnel,
                            &ts->fallback_replay_config,
                            &ls->upstream_budget,
                            &ls->pending_up) != kFallbackReplayOk)
        goto failed;
    ls->input_bytes   = 0;
    ls->header_filled = 0;
    ls->phase         = kVmessServerPhaseFallback;
    lineMarkFallback(l);
    /* The authentication continuation holds the wire across this call.
     * A private branch predecessor must be the same target for all events. */
    tunnelSelectUpstreamInit(t, l, ts->fallback_tunnel);
    if (! lineCanStartWork(l, t))
        return false;
    fallbackReplayMarkInitialized(&ls->fallback);
    /* A signal from Est can supersede the pre-Init Pause. The transcript
     * remains ordered in the replay owner until that signal is known. */
    if (ls->response_paused && tunnelDispatchHasRunnableEntries(l))
    {
        if (! tunnelAfterFeedback(l, &ls->branch_feedback, fallbackReady, ls))
            goto failed;
        return true;
    }
    return finishFallbackInit(ls);
failed:
    vmessserverCloseLineBidirectional(t, l);
    return false;
}

void vmessserverCloseFallbackFromUpstream(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls)
{
    ls->phase = kVmessServerPhaseClosing;
    fallbackReplayCloseFromPrev(&ls->fallback, l);
    vmessserverLinestateDestroy(ls);
    tunnelNextUpstreamFinish(t, l);
}
