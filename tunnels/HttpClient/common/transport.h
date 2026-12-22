#pragma once

#include "HttpCommon/output.h"
#include "structure.h"

static inline bool httpclientVerboseEnabled(tunnel_t *t)
{
    httpclient_tstate_t *ts = tunnelGetState(t);
    return ts->verbose;
}

static inline bool httpclientLinestateIsActive(const httpclient_lstate_t *ls)
{
    return ls->line != NULL;
}

static inline bool httpclientCanSendUpstream(const httpclient_lstate_t *ls)
{
    return httpclientLinestateIsActive(ls) && ! ls->next_finished &&
           (! ls->split_retiring || ls->split_send_final_chunk);
}

bool httpclientShouldSkipExtraHeader(const char *name, bool upgrade, bool websocket_mode);
bool httpclientSendBytesUp(tunnel_t *t, line_t *l, const void *data, uint32_t len);
bool httpclientSendRawUp(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *buf);
bool httpclientForwardDownstreamPayload(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *buf);
line_t *httpclientDownstreamTargetLine(httpclient_lstate_t *ls, line_t *fallback);
