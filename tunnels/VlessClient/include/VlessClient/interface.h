#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeVlessClientGet(void);

WW_EXPORT void         vlessclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *vlessclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t vlessclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void vlessclientTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void vlessclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void vlessclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void vlessclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void vlessclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void vlessclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void vlessclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void vlessclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void vlessclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void vlessclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void vlessclientTunnelDownstreamResume(tunnel_t *t, line_t *l);
bool vlessclientDomainResolverPrepare(tunnel_t *resolver, tunnel_t *client, line_t *l, void *user_lstate);
