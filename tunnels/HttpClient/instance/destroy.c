#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(t != NULL);

    httpclient_tstate_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < ts->worker_count; ++wid)
    {
        assert(ts->workers[wid].owned_lines == NULL);
        assert(list_empty(&ts->workers[wid].split_closes));
        assert(! wloopDeferPending(&ts->workers[wid].split_close_deferred));
    }
    memoryFree(ts->workers);

    memoryFree(ts->h2_headers.fields);
    if (ts->cbs != NULL)
    {
        nghttp2_session_callbacks_del(ts->cbs);
        ts->cbs = NULL;
    }

    if (ts->ngoptions != NULL)
    {
        nghttp2_option_del(ts->ngoptions);
        ts->ngoptions = NULL;
    }

    memoryFree(ts->scheme);
    memoryFree(ts->path);
    memoryFree(ts->method);
    memoryFree(ts->user_agent);
    memoryFree(ts->websocket_origin);
    memoryFree(ts->websocket_subprotocol);
    memoryFree(ts->websocket_extensions);
    memoryFree(ts->upgrade_protocol);
    memoryFree(ts->split_upload_method);
    memoryFree(ts->split_download_method);
    memoryFree(ts->split_upload_path);
    memoryFree(ts->split_download_path);
    memoryFree(ts->split_id_name);
    memoryFree(ts->split_direction_name);
    memoryFree(ts->split_upload_value);
    memoryFree(ts->split_download_value);
    memoryFree(ts->split_cache_bypass_name);
    memoryFree(ts->split_token);
    memoryFree(ts->split_token_name);
    memoryFree(ts->upgrade_settings_payload);
    memoryFree(ts->upgrade_settings_b64);

    tunnelDestroy(t);
}
