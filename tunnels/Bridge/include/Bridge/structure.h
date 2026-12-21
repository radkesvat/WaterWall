#pragma once

#include "Bridge/peer.h"

enum
{
    kTunnelStateSize = sizeof(bridge_tstate_t),
    kLineStateSize   = 0
};

WW_EXPORT tunnel_t    *bridgeTunnelCreate(node_t *node);
WW_EXPORT api_result_t bridgeTunnelApi(tunnel_t *instance, sbuf_t *message);

void bridgeTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void bridgeTunnelUpstreamInit(tunnel_t *t, line_t *l);
void bridgeTunnelUpstreamEst(tunnel_t *t, line_t *l);
void bridgeTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void bridgeTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void bridgeTunnelUpstreamPause(tunnel_t *t, line_t *l);
void bridgeTunnelUpstreamResume(tunnel_t *t, line_t *l);

void bridgeTunnelDownstreamInit(tunnel_t *t, line_t *l);
void bridgeTunnelDownstreamEst(tunnel_t *t, line_t *l);
void bridgeTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void bridgeTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void bridgeTunnelDownstreamPause(tunnel_t *t, line_t *l);
void bridgeTunnelDownstreamResume(tunnel_t *t, line_t *l);
