#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeWireGuardServerGet(void);

tunnel_t *wireguardserverTunnelCreate(node_t *node);
void      wireguardserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
bool      wireguardserverTunnelDescribe(tunnel_t *t, topology_t *graph);
void      wireguardserverTunnelOnPrepare(tunnel_t *t);
void      wireguardserverTunnelOnStart(tunnel_t *t);
void      wireguardserverTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void      wireguardserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void      wireguardserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void wireguardserverTunnelUpstreamInit(tunnel_t *t, line_t *line);
input_result_t wireguardserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void wireguardserverTunnelUpstreamFinish(tunnel_t *t, line_t *line);
input_result_t wireguardserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void wireguardserverTunnelDownstreamFinish(tunnel_t *t, line_t *line);
