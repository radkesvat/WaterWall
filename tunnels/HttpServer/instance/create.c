#include "structure.h"

#include "loggers/network_logger.h"

static bool initializeSplitMaps(httpserver_tstate_t *ts)
{
    ts->split_upload_map   = hmap_httpserver_split_t_init();
    ts->split_download_map = hmap_httpserver_split_t_init();
    // Both fixed reservations have representable geometry; heap exhaustion is fatal.
    const bool upload_reserved   = hmap_httpserver_split_t_reserve(&ts->split_upload_map, 64);
    const bool download_reserved = hmap_httpserver_split_t_reserve(&ts->split_download_map, 64);
    assert(upload_reserved && download_reserved);
    discard upload_reserved;
    discard download_reserved;
    if (UNLIKELY(! mutexTryInit(&ts->split_upload_map_mutex)))
    {
        hmap_httpserver_split_t_drop(&ts->split_upload_map);
        hmap_httpserver_split_t_drop(&ts->split_download_map);
        LOGF("HttpServer: failed to initialize split upload-map mutex");
        return false;
    }
    if (UNLIKELY(! mutexTryInit(&ts->split_download_map_mutex)))
    {
        mutexDestroy(&ts->split_upload_map_mutex);
        hmap_httpserver_split_t_drop(&ts->split_upload_map);
        hmap_httpserver_split_t_drop(&ts->split_download_map);
        LOGF("HttpServer: failed to initialize split download-map mutex");
        return false;
    }
    ts->split_maps_initialized = true;
    return true;
}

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

    t->fnInitU    = &httpserverTunnelUpStreamInit;
    t->fnEstU     = &httpserverTunnelUpStreamEst;
    t->fnFinU     = &httpserverTunnelUpStreamFinish;
    t->fnPayloadU = &httpserverTunnelUpStreamPayload;
    t->fnPauseU   = &httpserverTunnelUpStreamPause;
    t->fnResumeU  = &httpserverTunnelUpStreamResume;

    t->fnEstD     = &httpserverTunnelDownStreamEst;
    t->fnFinD     = &httpserverTunnelDownStreamFinish;
    t->fnPayloadD = &httpserverTunnelDownStreamPayload;
    t->fnPauseD   = &httpserverTunnelDownStreamPause;
    t->fnResumeD  = &httpserverTunnelDownStreamResume;

    t->onDestroy = &httpserverTunnelDestroy;

    httpserver_tstate_t *ts       = tunnelGetState(t);
    const cJSON         *settings = node->node_settings_json;

    if (! httpserverParseSettings(ts, settings) || ! initializeNghttp2State(ts) ||
        (ts->h1_transport_mode == kHttpH1TransportSplit && ! initializeSplitMaps(ts)))
    {
        httpserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->h1_transport_mode == kHttpH1TransportSplit || ts->version_mode != kHttpVersionModeHttp1)
    {
        httpserverSplitInitWorkers(ts);
        t->onWorkerStop = httpserverSplitWorkerStop;
    }
    if (ts->h1_transport_mode == kHttpH1TransportSplit)
    {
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
