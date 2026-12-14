#pragma once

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

bool        httpserverShouldSkipExtraHeader(const char *name, bool websocket_mode);
const char *httpserverParseRequestLine(char *headers, const char **method, const char **path);
const char *httpserverLogMethod(const char *method);
bool        httpserverSendNghttp2Outbound(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);
bool        httpserverPrepareH2c(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, const char *h2_settings_value);
bool        httpserverSendBytesDown(tunnel_t *t, line_t *l, const void *data, uint32_t len);
bool        httpserverSendRawDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf);
bool        httpserverForwardUpstreamPayload(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf);
