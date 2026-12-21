#pragma once

#include "wwapi.h"

WW_EXPORT node_t       nodeQuicClientGet(void);
WW_EXPORT tunnel_t    *quicclientTunnelCreate(node_t *node);
WW_EXPORT void         quicclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT api_result_t quicclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void quicclientTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void quicclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void quicclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void quicclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void quicclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void quicclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void quicclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void quicclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void quicclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void quicclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void quicclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void quicclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void quicclientTunnelDownstreamResume(tunnel_t *t, line_t *l);
