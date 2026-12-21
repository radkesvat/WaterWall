#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeGnsClientGet(void);
WW_EXPORT tunnel_t *gnsclientTunnelCreate(node_t *node);

void gnsclientTunnelUpstreamInit(tunnel_t *t, line_t *line);
void gnsclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void gnsclientTunnelUpstreamPause(tunnel_t *t, line_t *line);
void gnsclientTunnelUpstreamResume(tunnel_t *t, line_t *line);
void gnsclientTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void gnsclientTunnelDownstreamEst(tunnel_t *t, line_t *line);
void gnsclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void gnsclientTunnelDownstreamPause(tunnel_t *t, line_t *line);
void gnsclientTunnelDownstreamResume(tunnel_t *t, line_t *line);
void gnsclientTunnelDownstreamFinish(tunnel_t *t, line_t *line);
