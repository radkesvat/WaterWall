#include "http2_sniffing.h"

#include <nghttp2/nghttp2.h>

typedef struct router_http2_sniff_ctx_s
{
    int32_t request_stream_id;
    bool    request_complete;
    bool    authority_seen;

    uint8_t  host[UINT8_MAX + 1U];
    uint32_t host_len;
} router_http2_sniff_ctx_t;

static int routerHttp2OnBeginHeadersCallback(nghttp2_session *session, const nghttp2_frame *frame, void *user_data)
{
    (void) session;
    router_http2_sniff_ctx_t *ctx = user_data;
    if (ctx->request_stream_id == 0 && frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST)
    {
        ctx->request_stream_id = frame->hd.stream_id;
    }
    return 0;
}

static int routerHttp2OnFrameRecvCallback(nghttp2_session *session, const nghttp2_frame *frame, void *user_data)
{
    (void) session;
    router_http2_sniff_ctx_t *ctx = user_data;
    if (frame->hd.type == NGHTTP2_HEADERS && frame->hd.stream_id == ctx->request_stream_id)
    {
        ctx->request_complete = true;
    }
    return 0;
}

static bool routerHttp2HeaderNameEquals(const uint8_t *name, size_t namelen, const char *expected)
{
    size_t expected_len = stringLength(expected);
    return namelen == expected_len && memoryCompare(name, expected, expected_len) == 0;
}

static uint32_t routerHttp2NormalizeHost(const uint8_t *value, size_t value_len, uint8_t out[UINT8_MAX + 1U])
{
    if (value == NULL || value_len > UINT32_MAX)
        return 0;

    uint32_t length = (uint32_t) value_len;
    genericsnifferStripHostPortAndDot(&value, &length);
    if (length == 0 || length > UINT8_MAX)
        return 0;

    memoryCopy(out, value, length);
    out[length] = '\0';
    return length;
}

static int routerHttp2OnHeaderCallback(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name,
                                       size_t namelen, const uint8_t *value, size_t valuelen, uint8_t flags,
                                       void *user_data)
{
    (void) session;
    (void) flags;

    if (frame == NULL || frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST)
    {
        return 0;
    }

    router_http2_sniff_ctx_t *ctx = user_data;
    if (frame->hd.stream_id != ctx->request_stream_id || ctx->authority_seen)
        return 0;

    // The first :authority takes precedence even when its value is unusable.
    if (routerHttp2HeaderNameEquals(name, namelen, ":authority"))
        ctx->authority_seen = true;
    else if (ctx->host_len != 0 || ! routerHttp2HeaderNameEquals(name, namelen, "host"))
        return 0;

    ctx->host_len = routerHttp2NormalizeHost(value, valuelen, ctx->host);
    return 0;
}

static generic_sniffer_result_t routerHttp2NeedMoreOrMissing(uint32_t payload_len)
{
    return payload_len < (uint32_t) kGenericSnifferMaxWindowBytes ? kGenericSnifferNeedMore : kGenericSnifferMissing;
}

generic_sniffer_result_t routerHttp2SniffDomain(const uint8_t *payload, uint32_t payload_len, uint8_t *host,
                                                uint32_t host_cap, uint32_t *host_len)
{
    if ((payload == NULL && payload_len > 0) || host == NULL || host_cap == 0 || host_len == NULL)
    {
        return kGenericSnifferMissing;
    }

    host[0]   = '\0';
    *host_len = 0;

    if (payload_len == 0)
    {
        return routerHttp2NeedMoreOrMissing(payload_len);
    }

    const uint32_t compare_len = min(payload_len, NGHTTP2_CLIENT_MAGIC_LEN);
    if (memoryCompare(payload, NGHTTP2_CLIENT_MAGIC, compare_len) != 0)
    {
        return kGenericSnifferMissing;
    }

    if (payload_len < NGHTTP2_CLIENT_MAGIC_LEN)
    {
        return routerHttp2NeedMoreOrMissing(payload_len);
    }

    nghttp2_session_callbacks *callbacks = NULL;
    nghttp2_session           *session   = NULL;
    router_http2_sniff_ctx_t   ctx       = {0};

    if (nghttp2_session_callbacks_new(&callbacks) != 0)
    {
        return kGenericSnifferMissing;
    }

    nghttp2_session_callbacks_set_on_header_callback(callbacks, routerHttp2OnHeaderCallback);
    nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, routerHttp2OnBeginHeadersCallback);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, routerHttp2OnFrameRecvCallback);

    int rc = nghttp2_session_server_new(&session, callbacks, &ctx);
    nghttp2_session_callbacks_del(callbacks);
    if (rc != 0)
    {
        return kGenericSnifferMissing;
    }

    nghttp2_ssize consumed = nghttp2_session_mem_recv2(session, payload, payload_len);
    nghttp2_session_del(session);
    if (consumed < 0)
    {
        return kGenericSnifferMissing;
    }
    if (! ctx.request_complete)
    {
        return routerHttp2NeedMoreOrMissing(payload_len);
    }

    if (ctx.host_len == 0 || ctx.host_len >= host_cap)
        return kGenericSnifferMissing;

    memoryCopy(host, ctx.host, ctx.host_len + 1U);
    *host_len = ctx.host_len;
    return kGenericSnifferFound;
}
