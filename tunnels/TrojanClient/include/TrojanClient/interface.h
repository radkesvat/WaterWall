#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeTrojanClientGet(void);

WW_EXPORT void         trojanclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *trojanclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t trojanclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void trojanclientTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void trojanclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void trojanclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void trojanclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void trojanclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void trojanclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void trojanclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void trojanclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void trojanclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void trojanclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void trojanclientTunnelDownstreamResume(tunnel_t *t, line_t *l);
bool trojanclientDomainResolverPrepare(tunnel_t *resolver, tunnel_t *client, line_t *l, void *user_lstate);
