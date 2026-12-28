#pragma once

#include "../../../Internals/KeepAliveCommon/stream.h"

typedef struct keepaliveserver_lstate_s
{
    keepalive_reader_t reader;
} keepaliveserver_lstate_t;

enum
{
    kTunnelStateSize                    = 0,
    kLineStateSize                      = sizeof(keepaliveserver_lstate_t)
};

WW_EXPORT tunnel_t    *keepaliveserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t keepaliveserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void keepaliveserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void keepaliveserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t keepaliveserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

input_result_t keepaliveserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void keepaliveserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);

void keepaliveserverSendNormalFrameDownstream(tunnel_t *t, line_t *l, sbuf_t *buf);
void keepaliveserverConsumeUpstreamFrames(tunnel_t *t, line_t *l, input_t *input);
