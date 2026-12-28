#pragma once
#include "wwapi.h"
WW_EXPORT node_t nodeHttpProxyClientGet(void);

WW_EXPORT tunnel_t    *httpproxyclientTunnelCreate(node_t *node);
WW_EXPORT void         httpproxyclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT api_result_t httpproxyclientTunnelApi(tunnel_t *t, sbuf_t *message);
void httpproxyclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void                   httpproxyclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t         httpproxyclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void                   httpproxyclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t         httpproxyclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void                   httpproxyclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
bool                   httpproxyclientTunnelDescribe(tunnel_t *t, topology_t *graph);
bool hpcDomainResolverPrepare(tunnel_t *resolver, tunnel_t *owner, line_t *l, void *user_lstate);
