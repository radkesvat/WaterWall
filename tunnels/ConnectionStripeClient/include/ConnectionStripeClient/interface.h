#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeConnectionStripeClientGet(void);
WW_EXPORT tunnel_t *connectionstripeclientTunnelCreate(node_t *node);

void connectionstripeclientTunnelUpstreamInit(tunnel_t *t, line_t *line);
void connectionstripeclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void connectionstripeclientTunnelUpstreamPause(tunnel_t *t, line_t *line);
void connectionstripeclientTunnelUpstreamResume(tunnel_t *t, line_t *line);
void connectionstripeclientTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void connectionstripeclientTunnelDownstreamEst(tunnel_t *t, line_t *line);
void connectionstripeclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void connectionstripeclientTunnelDownstreamPause(tunnel_t *t, line_t *line);
void connectionstripeclientTunnelDownstreamResume(tunnel_t *t, line_t *line);
void connectionstripeclientTunnelDownstreamFinish(tunnel_t *t, line_t *line);
