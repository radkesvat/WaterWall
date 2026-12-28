#pragma once
#include "wwapi.h"

WW_EXPORT node_t nodeHttpProxyServerGet(void);

WW_EXPORT tunnel_t    *httpproxyserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t httpproxyserverTunnelApi(tunnel_t *t, sbuf_t *message);
void                   httpproxyserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
bool                   httpproxyserverTunnelDescribe(tunnel_t *t, topology_t *graph);
void                   httpproxyserverTunnelOnPrepair(tunnel_t *t);
void httpproxyserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void                   httpproxyserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void                   httpproxyserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t         httpproxyserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void                   httpproxyserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void                   httpproxyserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t         httpproxyserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
