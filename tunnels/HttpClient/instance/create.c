#include "structure.h"

#include "loggers/network_logger.h"

static bool initializeNghttp2State(httpclient_tstate_t *ts)
{
    if (! httpclientUsesHttp2(ts))
    {
        return true;
    }

    if (! httpclientBuildHttp2Headers(ts))
        return false;

    if (nghttp2_session_callbacks_new(&ts->cbs) != 0)
    {
        LOGF("HttpClient: nghttp2_session_callbacks_new failed");
        return false;
    }

    httpclientTransportInitializeHttp2Callbacks(ts->cbs);

    if (nghttp2_option_new(&ts->ngoptions) != 0)
    {
        LOGF("HttpClient: nghttp2_option_new failed");
        return false;
    }

    nghttp2_option_set_peer_max_concurrent_streams(ts->ngoptions, 1);
    nghttp2_option_set_no_http_messaging(ts->ngoptions, 0);
    nghttp2_option_set_no_auto_window_update(ts->ngoptions, 0);

    return true;
}

static bool buildUpgradeSettings(httpclient_tstate_t *ts)
{
    if (ts->start_mode != kHttpClientStartH2c)
    {
        return true;
    }

    nghttp2_settings_entry settings[kHttpClientHttp2SettingsMaxCount];
    size_t                 settings_count = httpclientBuildHttp2Settings(ts, settings);

    uint8_t       payload[128];
    nghttp2_ssize raw_len = nghttp2_pack_settings_payload2(payload, sizeof(payload), settings, settings_count);
    if (raw_len <= 0)
    {
        LOGF("HttpClient: nghttp2_pack_settings_payload2 failed");
        return false;
    }

    ts->upgrade_settings_payload_len = (size_t) raw_len;
    ts->upgrade_settings_payload     = memoryAllocate(ts->upgrade_settings_payload_len);
    memoryCopy(ts->upgrade_settings_payload, payload, ts->upgrade_settings_payload_len);

    size_t b64_cap           = ((ts->upgrade_settings_payload_len + 2U) / 3U) * 4U + 2U;
    ts->upgrade_settings_b64 = memoryAllocate(b64_cap);
    size_t b64_len           = 0;
    if (! wwBase64UrlEncodeNoPadding(ts->upgrade_settings_payload,
                                     ts->upgrade_settings_payload_len,
                                     ts->upgrade_settings_b64,
                                     b64_cap,
                                     &b64_len) ||
        b64_len == 0)
    {
        LOGF("HttpClient: HTTP2-Settings encoding failed");
        return false;
    }

    return true;
}

tunnel_t *httpclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(httpclient_tstate_t), sizeof(httpclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->onProtocolProgress = httpclientProgress;
    t->onLineCleanup   = httpclientCleanupLine;
    t->fnInitU         = &httpclientTunnelUpstreamInit;
    t->fnFinishU       = &httpclientTunnelUpstreamFinish;
    t->fnPayloadU      = &httpclientTunnelUpstreamPayload;
    t->onRetryUpstream = httpclientWireReady;

    t->fnEstD     = &httpclientTunnelDownstreamEst;
    t->fnFinishD  = &httpclientTunnelDownstreamFinish;
    t->fnPayloadD = &httpclientTunnelDownstreamPayload;

    t->onDestroy    = &httpclientTunnelDestroy;
    t->onWorkerStop = httpclientTunnelOnWorkerStop;

    httpclient_tstate_t *ts       = tunnelGetState(t);
    const cJSON         *settings = node->node_settings_json;

    ts->worker_count = getWorkersCount();
    ts->workers      = memoryAllocateZero(sizeof(*ts->workers) * ts->worker_count);
    for (wid_t wid = 0; wid < ts->worker_count; ++wid)
        list_init(&ts->workers[wid].split_closes);

    if (! httpclientParseSettings(ts, settings) || ! initializeNghttp2State(ts) || ! buildUpgradeSettings(ts))
    {
        httpclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    t->required_input_downstream =
        ts->start_mode == kHttpClientStartHttp2 ? kHttpReceiveSliceBytes : kHttp1MaxHeaderBytes;
    // The independent HTTP/2 carrier snapshots the destination. Split transports copy only ingress.
    t->startup.copies_destination = httpclientUsesOwnedCarrier(ts);
    t->startup.provides           = kStartupPayload;
    t->separate_input_lines       = httpclientSplitIsEnabled(t) || t->startup.copies_destination;
    return t;
}
