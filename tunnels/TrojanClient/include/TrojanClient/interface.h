#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeTrojanClientGet(void);

WW_EXPORT void         trojanclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *trojanclientTunnelCreate(node_t *node);

bool trojanclientTunnelDescribe(tunnel_t *t, topology_t *graph);

void trojanclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t trojanclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void           trojanclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void           trojanclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void trojanclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
input_result_t trojanclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
bool trojanclientDomainResolverPrepare(tunnel_t *resolver, tunnel_t *client, line_t *l, void *user_lstate);
