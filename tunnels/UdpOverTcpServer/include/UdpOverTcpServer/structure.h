#pragma once

#include "wwapi.h"

typedef struct udpovertcpserver_lstate_s
{
    splice_frame_reader_t input;
    log_rate_limiter_t    size_drop_log;
    size_t                last_rejected_bytes;
} udpovertcpserver_lstate_t;

enum
{
    kHeaderSize = 2, // 2 bytes for the length of the packet
    kMaxAllowedUDPPacketLength =
        65535 - 20 - 8 - kHeaderSize, // Maximum UDP packet size (shared with udp_over_tcp_client)
    kReadChargeLimit = 4U * 1024U * 1024U,
};

WW_EXPORT tunnel_t    *udpovertcpserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t udpovertcpserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void udpovertcpserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void udpovertcpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void udpovertcpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void udpovertcpserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void udpovertcpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void udpovertcpserverLinestateInitialize(udpovertcpserver_lstate_t *ls, buffer_pool_t *pool, bool splice_output);
void udpovertcpserverLinestateDestroy(tunnel_t *t, line_t *l);
void udpovertcpserverLogSizeDrop(udpovertcpserver_lstate_t *ls, size_t length);
