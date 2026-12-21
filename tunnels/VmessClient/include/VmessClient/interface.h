#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeVmessClientGet(void);

WW_EXPORT void         vmessclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *vmessclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t vmessclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void vmessclientTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void vmessclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void vmessclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void vmessclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void vmessclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void vmessclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void vmessclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void vmessclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void vmessclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void vmessclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void vmessclientTunnelDownstreamResume(tunnel_t *t, line_t *l);
bool vmessclientDomainResolverPrepare(tunnel_t *resolver, tunnel_t *client, line_t *l, void *user_lstate);
