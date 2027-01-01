#include "UserController/interface.h"
#include "internal.h"
#include "loggers/network_logger.h"

static usercontroller_payload_mode_t httpproxyserverResolvePayloadMode(tunnel_t *owner, line_t *line)
{
    discard owner;
    discard line;
    return kUserControllerPayloadStream;
}

tunnel_t *httpproxyserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(hps_tstate_t), sizeof(hps_session_t));
    if (! t)
        return NULL;
    hps_tstate_t *ts   = tunnelGetState(t);
    t->fnInitU         = httpproxyserverTunnelUpstreamInit;
    t->fnFinishU       = httpproxyserverTunnelUpstreamFinish;
    t->onProtocolProgress = hpsProgress;
    t->onRetryUpstream    = hpsProgress;
    t->onRetryDownstream  = hpsProgress;
    t->onLineCleanup   = hpsCleanupLine;
    t->fnPayloadU      = httpproxyserverTunnelUpstreamPayload;
    t->fnEstD          = httpproxyserverTunnelDownstreamEst;
    t->fnFinishD       = httpproxyserverTunnelDownstreamFinish;
    t->fnPayloadD      = httpproxyserverTunnelDownstreamPayload;
    t->onPrepare          = httpproxyserverTunnelOnPrepare;
    t->onDestroy       = httpproxyserverTunnelDestroy;
    if (! hpsParseSettings(ts, node))
    {
        LOGF("HttpProxyServer: invalid settings, authentication selection, or missing next node");
        goto fail;
    }
    t->required_input_upstream = t->required_input_downstream = max(ts->max_header, kHpsTrailerLimit);
    if (ts->auth_mode == kHpsAuthTracked &&
        ! usercontrollerCreateChild(&ts->user_controller, t, httpproxyserverResolvePayloadMode))
        goto fail;
    if (ts->user_controller.instance != NULL || ts->fallback_node != NULL)
        t->onDescribe = httpproxyserverTunnelDescribe;
    return t;
fail:
    httpproxyserverTunnelDestroy(t, wwLifecycleStartupRollback());
    return NULL;
}
