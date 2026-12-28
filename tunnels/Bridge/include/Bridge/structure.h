#pragma once

#include "Bridge/peer.h"

enum
{
    kTunnelStateSize = sizeof(bridge_tstate_t),
    kLineStateSize   = 0
};

WW_EXPORT tunnel_t    *bridgeTunnelCreate(node_t *node);
WW_EXPORT api_result_t bridgeTunnelApi(tunnel_t *instance, sbuf_t *message);

bool bridgeTunnelDescribe(tunnel_t *t, topology_t *graph);

void bridgeTunnelUpstreamInit(tunnel_t *t, line_t *l);
void bridgeTunnelUpstreamEst(tunnel_t *t, line_t *l);
void bridgeTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t bridgeTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void bridgeTunnelUpstreamPause(tunnel_t *t, line_t *l);
void bridgeTunnelUpstreamResume(tunnel_t *t, line_t *l);

void bridgeTunnelDownstreamInit(tunnel_t *t, line_t *l);
void bridgeTunnelDownstreamEst(tunnel_t *t, line_t *l);
void bridgeTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t bridgeTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void bridgeTunnelDownstreamPause(tunnel_t *t, line_t *l);
void bridgeTunnelDownstreamResume(tunnel_t *t, line_t *l);
