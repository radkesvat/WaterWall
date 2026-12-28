#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeEnetServerGet(void);
WW_EXPORT tunnel_t *enetserverTunnelCreate(node_t *node);

void enetserverTunnelUpstreamInit(tunnel_t *t, line_t *line);
input_result_t enetserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void enetserverTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void enetserverTunnelDownstreamEst(tunnel_t *t, line_t *line);
input_result_t enetserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void enetserverTunnelDownstreamFinish(tunnel_t *t, line_t *line);
