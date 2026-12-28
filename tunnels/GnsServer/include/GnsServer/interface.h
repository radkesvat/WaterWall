#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeGnsServerGet(void);
WW_EXPORT tunnel_t *gnsserverTunnelCreate(node_t *node);

void gnsserverTunnelUpstreamInit(tunnel_t *t, line_t *line);
input_result_t gnsserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void gnsserverTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void gnsserverTunnelDownstreamEst(tunnel_t *t, line_t *line);
input_result_t gnsserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void gnsserverTunnelDownstreamFinish(tunnel_t *t, line_t *line);
