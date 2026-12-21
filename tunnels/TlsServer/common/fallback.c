#include "structure.h"

#include "loggers/network_logger.h"

bool tlsserverStartProtectedBranch(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    if (ls->protected_init_sent)
    {
        return true;
    }

    /* Keep both wire readers running for stacked handshakes. Block
     * only application data, leaving feedback and TLS input available. */
    ls->protected_init_sent = true;
    tunnelBlockDownstreamPayload(t, l);
    tunnelNextUpstreamInit(t, l);
    if (! tunnelNeighborIsAttached(t, l, true))
        return false;
    if (ls->prev_paused)
        tunnelNextUpstreamPause(t, l);
    return true;
}

void tlsserverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    if (ls->fallback_mode)
        fallbackReplayPressure(&ls->fallback, t, l, true);
    else
        tunnelPrevDownstreamPause(t, l);
}

void tlsserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    if (ls->fallback_mode)
        fallbackReplayPressure(&ls->fallback, t, l, false);
    else
        tunnelPrevDownstreamResume(t, l);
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
    tunnelSelectUpstreamInit(t, l, ts->fallback_tunnel);
    if (! tunnelNeighborIsAttached(t, l, true))
        return false;
    fallbackReplayMarkInitialized(&ls->fallback);
    if (ls->prev_paused)
        tunnelNextUpstreamPause(t, l);
    return tlsserverFallbackResult(
        t, l, fallbackReplayInitDone(&ls->fallback, t, l, tlsserverDelayedFallbackPayloadTask));
}

void tlsserverCloseFallbackFromUpstream(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    fallbackReplayCloseFromPrev(&ls->fallback, l);
    tlsserverLinestateDestroy(ls);
    tunnelNextUpstreamFinish(t, l);
}
