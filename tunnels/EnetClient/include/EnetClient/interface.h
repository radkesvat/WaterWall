#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeEnetClientGet(void);
WW_EXPORT tunnel_t *enetclientTunnelCreate(node_t *node);

void enetclientTunnelUpstreamInit(tunnel_t *t, line_t *line);
void enetclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void enetclientTunnelUpstreamPause(tunnel_t *t, line_t *line);
void enetclientTunnelUpstreamResume(tunnel_t *t, line_t *line);
void enetclientTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void enetclientTunnelDownstreamEst(tunnel_t *t, line_t *line);
void enetclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void enetclientTunnelDownstreamPause(tunnel_t *t, line_t *line);
void enetclientTunnelDownstreamResume(tunnel_t *t, line_t *line);
void enetclientTunnelDownstreamFinish(tunnel_t *t, line_t *line);
