#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeGnsClientGet(void);
WW_EXPORT tunnel_t *gnsclientTunnelCreate(node_t *node);

void gnsclientTunnelUpstreamInit(tunnel_t *t, line_t *line);
input_result_t gnsclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void gnsclientTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void gnsclientTunnelDownstreamEst(tunnel_t *t, line_t *line);
input_result_t gnsclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void gnsclientTunnelDownstreamFinish(tunnel_t *t, line_t *line);
