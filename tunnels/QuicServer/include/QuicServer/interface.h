#pragma once

#include "wwapi.h"

WW_EXPORT node_t       nodeQuicServerGet(void);
WW_EXPORT tunnel_t    *quicserverTunnelCreate(node_t *node);
WW_EXPORT void         quicserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT api_result_t quicserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void quicserverTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void quicserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void quicserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void quicserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void quicserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void quicserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void quicserverTunnelUpstreamPause(tunnel_t *t, line_t *l);
void quicserverTunnelUpstreamResume(tunnel_t *t, line_t *l);

void quicserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void quicserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void quicserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void quicserverTunnelDownstreamPause(tunnel_t *t, line_t *l);
void quicserverTunnelDownstreamResume(tunnel_t *t, line_t *l);
