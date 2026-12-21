#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeVmessServerGet(void);

WW_EXPORT void         vmessserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *vmessserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t vmessserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void vmessserverTunnelOnPrepair(tunnel_t *t);
void vmessserverTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void vmessserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void vmessserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void vmessserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void vmessserverTunnelUpstreamPause(tunnel_t *t, line_t *l);
void vmessserverTunnelUpstreamResume(tunnel_t *t, line_t *l);

void vmessserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void vmessserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void vmessserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void vmessserverTunnelDownstreamPause(tunnel_t *t, line_t *l);
void vmessserverTunnelDownstreamResume(tunnel_t *t, line_t *l);
