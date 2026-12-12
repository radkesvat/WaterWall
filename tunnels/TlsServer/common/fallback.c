#include "structure.h"

#include "loggers/network_logger.h"

bool tlsserverStartProtectedBranch(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    if (ls->protected_init_sent)
    {
        return true;
    }

    ls->protected_init_sent = true;
    if (! lineCallWithRef(l, tunnelNextUpStreamInit, t))
    {
        return false;
    }
    /* Init can cancel a pending Pause or close this borrowed line. */
    ls = lineGetState(l, t);
    if (ls->tunnel == t && ls->pending_branch_pause && ! ls->upstream_finished)
    {
        ls->pending_branch_pause = false;
        if (! lineCallWithRef(l, tunnelNextUpStreamPause, t))
        {
            return false;
        }
    }
    return ls->tunnel == t && ! ls->resources_released;
}

static bool tlsserverFallbackResult(tunnel_t *t, line_t *l, fallback_replay_result_e result)
{
    if (result == kFallbackReplayRefused)
    {
        LOGW("TlsServer: fallback retention or scheduling refused");
        tlsserverCloseLineFatal(t, l);
    }
    return result == kFallbackReplayOk;
}

static void tlsserverDelayedFallbackPayloadTask(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    discard             tlsserverFallbackResult(
        t, l, fallbackReplayOnTask(&ls->fallback, t, l, tlsserverDelayedFallbackPayloadTask));
}

bool tlsserverSendFallbackPayload(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, sbuf_t *buf)
{
    return tlsserverFallbackResult(
        t, l, fallbackReplaySubmit(&ls->fallback, t, l, buf, tlsserverDelayedFallbackPayloadTask));
}

bool tlsserverStartFallback(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    tlsserver_tstate_t *ts = tunnelGetState(t);
    assert(ts->fallback_tunnel != NULL && ! ls->fallback_mode);

    if (ts->fallback_replay_config.delay_ms != 0)
    {
        bufferbudgetAssertEmpty(&ls->fallback_budget);
        bufferbudgetInit(&ls->fallback_budget,
                         (buffer_budget_cost_t) {kTlsServerMaxFallbackPendingBytes, kTlsServerMaxFallbackCharge});
    }

    buffer_queue_t transcript = {0};
    sbuf_t        *first      = bufferstreamFullRead(&ls->fallback_probe);
    if (first != NULL)
    {
        bufferqueuePushBack(&transcript, first);
    }
    if (! tlsserverFallbackResult(
            t,
            l,
            fallbackReplayBegin(
                &ls->fallback, l, ts->fallback_tunnel, &ts->fallback_replay_config, &ls->fallback_budget, &transcript)))
    {
        return false;
    }

    lineMarkFallback(l);
    tlsserverDisarmHandshakeDeadline(ls);
    tlsserverLinestateRelease(ls);

    /* Publish the selected branch and transcript before Init can admit later bytes. */
    ls->fallback_mode = true;
    if (! lineCallWithRef(l, tunnelUpStreamInit, ts->fallback_tunnel))
    {
        return false;
    }
    ls = lineGetState(l, t);
    if (ls->tunnel != t)
    {
        return false;
    }
    /* Init has completed; a close during replayed Pause must flush the transcript. */
    fallbackReplayMarkInitialized(&ls->fallback);
    if (ls->pending_branch_pause)
    {
        ls->pending_branch_pause = false;
        if (! lineCallWithRef(l, tunnelUpStreamPause, ts->fallback_tunnel))
        {
            return false;
        }
    }
    return tlsserverFallbackResult(
        t, l, fallbackReplayInitDone(&ls->fallback, t, l, tlsserverDelayedFallbackPayloadTask));
}

void tlsserverCloseFallbackFromUpstream(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    tlsserver_tstate_t *ts       = tunnelGetState(t);
    tunnel_t           *fallback = ts->fallback_tunnel;

    lineRef(l);
    /* Close the returning callback direction before the final reentrant replay. */
    ls->fallback_close_draining = true;
    bool send_finish;
    if (fallbackReplayCloseFromPrev(&ls->fallback, l, &send_finish) != kFallbackReplayGone)
    {
        tlsserverLinestateDestroy(ls);
        if (send_finish)
        {
            tunnelUpStreamFin(fallback, l);
        }
    }
    lineUnref(l);
}
