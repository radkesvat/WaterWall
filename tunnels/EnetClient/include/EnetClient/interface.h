#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeEnetClientGet(void);
WW_EXPORT tunnel_t *enetclientTunnelCreate(node_t *node);

void enetclientTunnelUpstreamInit(tunnel_t *t, line_t *line);
input_result_t enetclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void enetclientTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void enetclientTunnelDownstreamEst(tunnel_t *t, line_t *line);
input_result_t enetclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void enetclientTunnelDownstreamFinish(tunnel_t *t, line_t *line);
