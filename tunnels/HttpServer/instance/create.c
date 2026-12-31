#include "structure.h"

#include "loggers/network_logger.h"

static bool initializeNghttp2State(httpserver_tstate_t *ts)
{
    if (ts->version_mode == kHttpVersionModeHttp1)
    {
        return true;
    }

    if (! httpserverBuildHttp2Headers(ts))
        return false;

    if (nghttp2_session_callbacks_new(&ts->cbs) != 0)
    {
        LOGF("HttpServer: nghttp2_session_callbacks_new failed");
        return false;
    }
    httpserverTransportInitializeHttp2Callbacks(ts->cbs);

    if (nghttp2_option_new(&ts->ngoptions) != 0)
    {
        LOGF("HttpServer: nghttp2_option_new failed");
        return false;
    }

    nghttp2_option_set_peer_max_concurrent_streams(ts->ngoptions, 1);
    nghttp2_option_set_no_http_messaging(ts->ngoptions, 0);
    nghttp2_option_set_no_auto_window_update(ts->ngoptions, 0);

    return true;
}

tunnel_t *httpserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(httpserver_tstate_t), sizeof(httpserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->onProtocolProgress = httpserverProgress;
    t->onLineCleanup     = httpserverCleanupLine;
    t->fnInitU           = &httpserverTunnelUpstreamInit;
    t->fnFinishU         = &httpserverTunnelUpstreamFinish;
    t->fnPayloadU        = &httpserverTunnelUpstreamPayload;
    t->onRetryDownstream = httpserverWireReady;

    t->fnEstD     = &httpserverTunnelDownstreamEst;
    t->fnFinishD  = &httpserverTunnelDownstreamFinish;
    t->fnPayloadD = &httpserverTunnelDownstreamPayload;

    t->onDestroy = &httpserverTunnelDestroy;

    httpserver_tstate_t *ts       = tunnelGetState(t);
    const cJSON         *settings = node->node_settings_json;

    if (! httpserverParseSettings(ts, settings) || ! initializeNghttp2State(ts))
    {
        httpserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    t->required_input_upstream =
        ts->version_mode == kHttpVersionModeHttp2 ? kHttpReceiveSliceBytes : kHttp1MaxHeaderBytes;
    httpserverSplitInitWorkers(ts);
    t->onWorkerStop = httpserverSplitWorkerStop;
    if (ts->h1_transport_mode == kHttpH1TransportSplit)
    {
        if (UNLIKELY(! mutexTryInit(&ts->split_mutex)))
        {
            LOGF("HttpServer: failed to initialize split pairing mutex");
            httpserverTunnelDestroy(t, wwLifecycleStartupRollback());
            return NULL;
        }
        ts->split_mutex_initialized = true;
        ts->split_pending           = hmap_httpserver_split_t_with_capacity(64);
        t->separate_input_lines = true;
        tunnel_t *pipe_tunnel = pipetunnelCreate(t);
        if (! pipe_tunnel)
        {
            /* pipetunnelCreate() did not take ownership of the child. */
            httpserverTunnelDestroy(t, wwLifecycleStartupRollback());
            return NULL;
        }
        return pipe_tunnel;
    }

    return t;
}
