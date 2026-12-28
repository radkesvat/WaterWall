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
input_result_t quicclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void quicclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);

void quicclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
input_result_t quicclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void quicclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
