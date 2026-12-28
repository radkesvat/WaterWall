#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeVmessServerGet(void);

WW_EXPORT void         vmessserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *vmessserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t vmessserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void vmessserverTunnelOnPrepair(tunnel_t *t);
bool vmessserverTunnelDescribe(tunnel_t *t, topology_t *graph);

void vmessserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void vmessserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t vmessserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void vmessserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
input_result_t vmessserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
