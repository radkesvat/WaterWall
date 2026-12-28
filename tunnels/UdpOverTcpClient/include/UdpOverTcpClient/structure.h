#pragma once

#include "../../../Internals/udp_over_tcp.h"
#include "wwapi.h"

typedef struct udpovertcpclient_lstate_s
{
    log_rate_limiter_t size_drop_log;
    size_t             last_rejected_bytes;
} udpovertcpclient_lstate_t;

WW_EXPORT tunnel_t    *udpovertcpclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t udpovertcpclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void           udpovertcpclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t udpovertcpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void           udpovertcpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t udpovertcpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void udpovertcpclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void udpovertcpclientLogSizeDrop(udpovertcpclient_lstate_t *ls, size_t length);
