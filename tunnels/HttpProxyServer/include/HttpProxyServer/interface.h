#pragma once
#include "wwapi.h"

WW_EXPORT node_t nodeHttpProxyServerGet(void);

WW_EXPORT tunnel_t    *httpproxyserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t httpproxyserverTunnelApi(tunnel_t *t, sbuf_t *message);
void                   httpproxyserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
void                   httpproxyserverTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);
void                   httpproxyserverTunnelOnPrepair(tunnel_t *t);
void httpproxyserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void httpproxyserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void                   httpproxyserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void                   httpproxyserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void                   httpproxyserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void                   httpproxyserverTunnelUpstreamPause(tunnel_t *t, line_t *l);
void                   httpproxyserverTunnelUpstreamResume(tunnel_t *t, line_t *l);
void                   httpproxyserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void                   httpproxyserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void                   httpproxyserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void                   httpproxyserverTunnelDownstreamPause(tunnel_t *t, line_t *l);
void                   httpproxyserverTunnelDownstreamResume(tunnel_t *t, line_t *l);
