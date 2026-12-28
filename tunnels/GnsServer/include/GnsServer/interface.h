#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeGnsServerGet(void);
WW_EXPORT tunnel_t *gnsserverTunnelCreate(node_t *node);

void gnsserverTunnelUpstreamInit(tunnel_t *t, line_t *line);
void gnsserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void gnsserverTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void gnsserverTunnelDownstreamEst(tunnel_t *t, line_t *line);
void gnsserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void gnsserverTunnelDownstreamFinish(tunnel_t *t, line_t *line);
