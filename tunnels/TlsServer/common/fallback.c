#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_flow_advanced.h"

void tlsserverStartProtectedBranch(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    assert(ls->handshake_completed && ! ls->protected_init_sent && ! ls->fallback_mode);
    ls->protected_init_sent = true;
    tunnelNextUpstreamInit(t, l);
    /* A queued ticket parks the greeting at plaintext admission. Only
     * actual wire pressure should also hold the service producer. */
    if (tunnelWriteDownstream(t, l) == kTunnelFlowWaiting && tunnelConsumerPaused(t, l, false))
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

    fallbackReplayBegin(&ls->fallback, l, ts->fallback_tunnel, &ts->fallback_replay_config);
    lineMarkFallback(l);
    tlsserverDisarmHandshakeDeadline(ls);
    tlsserverLinestateRelease(ls);

    /* Publish the selected branch and transcript before Init can admit later bytes. */
    ls->fallback_mode = true;
    tunnelSelectUpstreamInit(t, l, ts->fallback_tunnel);
    if (! tunnelCanSend(t, l, true))
        return false;
    fallbackReplayMarkInitialized(&ls->fallback);
    return tlsserverFallbackResult(
        t, l, fallbackReplayInitDone(&ls->fallback, t, l, tlsserverDelayedFallbackPayloadTask));
}
