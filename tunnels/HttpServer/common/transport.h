#pragma once

#include "HttpCommon/output.h"
#include "structure.h"

static inline bool httpserverVerboseEnabled(tunnel_t *t)
{
    httpserver_tstate_t *ts = tunnelGetState(t);
    return ts->verbose;
}

static inline bool httpserverLinestateIsActive(const httpserver_lstate_t *ls)
{
    return ls->line != NULL;
}

static inline bool httpserverCanSendDownstream(const httpserver_lstate_t *ls)
{
    return httpserverLinestateIsActive(ls) && ! ls->prev_finished;
}

typedef struct httpserver_h1_framing_s
{
    httpserver_h1_body_mode_t mode;
    int64_t                   length;
} httpserver_h1_framing_t;

static inline bool httpserverRequestHasBody(const httpserver_h1_framing_t *framing)
{
    return framing->mode == kHttpServerH1BodyChunked || framing->length > 0;
}

/* The receive drain holds the wire. On refusal a 400 handoff may close
 * it inline. Free the header and return through the normal failure path. */
bool httpserverAcceptRequestFraming(tunnel_t *t, line_t *l, const char *fields, httpserver_h1_framing_t *framing);

bool        httpserverShouldSkipExtraHeader(const char *name, bool websocket_mode);
const char *httpserverParseRequestLine(char *headers, const char **method, const char **path);
const char *httpserverLogMethod(const char *method);
bool        httpserverSendNghttp2Outbound(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool        httpserverPrepareH2c(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, const char *h2_settings_value);
bool        httpserverSendBytesDown(tunnel_t *t, line_t *l, const void *data, uint32_t len);
bool        httpserverSendRawDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf);
bool        httpserverForwardUpstreamPayload(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf);
