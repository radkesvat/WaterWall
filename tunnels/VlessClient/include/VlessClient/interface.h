#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeVlessClientGet(void);

WW_EXPORT void         vlessclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *vlessclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t vlessclientTunnelApi(tunnel_t *instance, sbuf_t *message);

bool vlessclientTunnelDescribe(tunnel_t *t, topology_t *graph);

void vlessclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void vlessclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void vlessclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void vlessclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
bool vlessclientDomainResolverPrepare(tunnel_t *resolver, tunnel_t *client, line_t *l, void *user_lstate);
