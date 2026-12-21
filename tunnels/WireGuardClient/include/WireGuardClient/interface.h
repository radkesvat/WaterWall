#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeWireGuardClientGet(void);

tunnel_t *wireguardclientTunnelCreate(node_t *node);
void      wireguardclientTunnelOnStart(tunnel_t *t);
void      wireguardclientTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void      wireguardclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void      wireguardclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void      wireguardclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);

void wireguardclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *packet);
void wireguardclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void wireguardclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *packet);
void wireguardclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void wireguardclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void wireguardclientTunnelDownstreamResume(tunnel_t *t, line_t *l);
