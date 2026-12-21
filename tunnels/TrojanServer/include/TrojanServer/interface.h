#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeTrojanServerGet(void);

WW_EXPORT void         trojanserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *trojanserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t trojanserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void trojanserverTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);
void trojanserverTunnelOnPrepair(tunnel_t *t);

void trojanserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void trojanserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void trojanserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void trojanserverTunnelUpstreamPause(tunnel_t *t, line_t *l);
void trojanserverTunnelUpstreamResume(tunnel_t *t, line_t *l);

void trojanserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void trojanserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void trojanserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void trojanserverTunnelDownstreamPause(tunnel_t *t, line_t *l);
void trojanserverTunnelDownstreamResume(tunnel_t *t, line_t *l);
