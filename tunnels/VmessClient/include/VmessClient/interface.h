#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeVmessClientGet(void);

WW_EXPORT void         vmessclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *vmessclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t vmessclientTunnelApi(tunnel_t *instance, sbuf_t *message);

bool vmessclientTunnelDescribe(tunnel_t *t, topology_t *graph);

void vmessclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void vmessclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t vmessclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void vmessclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void vmessclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t vmessclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
bool vmessclientDomainResolverPrepare(tunnel_t *resolver, tunnel_t *client, line_t *l, void *user_lstate);
