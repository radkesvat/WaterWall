#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeEnetServerGet(void);
WW_EXPORT tunnel_t *enetserverTunnelCreate(node_t *node);

void enetserverTunnelUpstreamInit(tunnel_t *t, line_t *line);
void enetserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void enetserverTunnelUpstreamPause(tunnel_t *t, line_t *line);
void enetserverTunnelUpstreamResume(tunnel_t *t, line_t *line);
void enetserverTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void enetserverTunnelDownstreamEst(tunnel_t *t, line_t *line);
void enetserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void enetserverTunnelDownstreamPause(tunnel_t *t, line_t *line);
void enetserverTunnelDownstreamResume(tunnel_t *t, line_t *line);
void enetserverTunnelDownstreamFinish(tunnel_t *t, line_t *line);
