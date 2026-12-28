#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeConnectionStripeClientGet(void);
WW_EXPORT tunnel_t *connectionstripeclientTunnelCreate(node_t *node);

void connectionstripeclientTunnelUpstreamInit(tunnel_t *t, line_t *line);
input_result_t connectionstripeclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void connectionstripeclientTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void connectionstripeclientTunnelDownstreamEst(tunnel_t *t, line_t *line);
input_result_t connectionstripeclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void connectionstripeclientTunnelDownstreamFinish(tunnel_t *t, line_t *line);
