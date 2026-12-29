#include "structure.h"

#include "loggers/network_logger.h"

void tlsserverStartProtectedBranch(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    assert(ls->handshake_completed && ! ls->protected_init_sent && ! ls->fallback_mode);
    ls->protected_init_sent = true;
    tunnelNextUpstreamInit(t, l);
    /* A greeting from Init reverses direction and waits for this frame.
     * Keep it behind the ticket without delaying the upstream request. */
    if (tunnelWriteDownstream(t, l) == kTunnelFlowWaiting)
        tunnelHoldDownstreamInput(t, l);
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

void tlsserverDelayedFallbackPayloadTask(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    discard             tlsserverFallbackResult(t, l, fallbackReplayOnTask(&ls->fallback, t, l));
}

void tlsserverSendFallbackPayload(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    discard tlsserverFallbackResult(
        t, l, fallbackReplaySubmit(&ls->fallback, t, l, tlsserverDelayedFallbackPayloadTask));
}

bool tlsserverStartFallback(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    tlsserver_tstate_t *ts = tunnelGetState(t);
    assert(ts->fallback_tunnel != NULL && ! ls->fallback_mode);

    tlsserverLinestateRelease(ls);
    ls->fallback_mode                     = true;
    const fallback_replay_result_e result = fallbackReplayStart(
        &ls->fallback, t, l, ts->fallback_tunnel, &ts->fallback_replay_config, tlsserverDelayedFallbackPayloadTask);
    return tlsserverFallbackResult(t, l, result);
}
