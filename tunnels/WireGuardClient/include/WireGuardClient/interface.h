#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeWireGuardClientGet(void);

tunnel_t *wireguardclientTunnelCreate(node_t *node);
void      wireguardclientTunnelOnStart(tunnel_t *t);
void      wireguardclientTunnelOnQuiesceRequest(tunnel_t *t);
void      wireguardclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid);
void      wireguardclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid);
void      wireguardclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);

input_result_t wireguardclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void wireguardclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t wireguardclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void wireguardclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
