#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeVlessServerGet(void);

WW_EXPORT void         vlessserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *vlessserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t vlessserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void vlessserverTunnelOnPrepair(tunnel_t *t);
void vlessserverTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void vlessserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void vlessserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void vlessserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void vlessserverTunnelUpstreamPause(tunnel_t *t, line_t *l);
void vlessserverTunnelUpstreamResume(tunnel_t *t, line_t *l);

void vlessserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void vlessserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void vlessserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void vlessserverTunnelDownstreamPause(tunnel_t *t, line_t *l);
void vlessserverTunnelDownstreamResume(tunnel_t *t, line_t *l);
