#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeVlessServerGet(void);

WW_EXPORT void         vlessserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *vlessserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t vlessserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void vlessserverTunnelOnPrepair(tunnel_t *t);
bool vlessserverTunnelDescribe(tunnel_t *t, topology_t *graph);

void vlessserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void vlessserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t vlessserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void           vlessserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void vlessserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
input_result_t vlessserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
