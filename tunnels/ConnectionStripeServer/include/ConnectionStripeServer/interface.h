#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeConnectionStripeServerGet(void);
WW_EXPORT tunnel_t *connectionstripeserverTunnelCreate(node_t *node);

void connectionstripeserverTunnelUpstreamInit(tunnel_t *t, line_t *line);
void connectionstripeserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void connectionstripeserverTunnelUpstreamPause(tunnel_t *t, line_t *line);
void connectionstripeserverTunnelUpstreamResume(tunnel_t *t, line_t *line);
void connectionstripeserverTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void connectionstripeserverTunnelDownstreamEst(tunnel_t *t, line_t *line);
void connectionstripeserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void connectionstripeserverTunnelDownstreamPause(tunnel_t *t, line_t *line);
void connectionstripeserverTunnelDownstreamResume(tunnel_t *t, line_t *line);
void connectionstripeserverTunnelDownstreamFinish(tunnel_t *t, line_t *line);
