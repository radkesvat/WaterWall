#pragma once

#include "../../../Internals/udp_over_tcp.h"
#include "wwapi.h"

typedef struct udpovertcpserver_lstate_s
{
    log_rate_limiter_t size_drop_log;
    size_t             last_rejected_bytes;
} udpovertcpserver_lstate_t;

WW_EXPORT tunnel_t    *udpovertcpserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t udpovertcpserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void           udpovertcpserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void           udpovertcpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t udpovertcpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

input_result_t udpovertcpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void udpovertcpserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void udpovertcpserverLogSizeDrop(udpovertcpserver_lstate_t *ls, size_t length);
