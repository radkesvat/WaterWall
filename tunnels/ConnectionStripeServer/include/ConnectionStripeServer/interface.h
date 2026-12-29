#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeConnectionStripeServerGet(void);
WW_EXPORT tunnel_t *connectionstripeserverTunnelCreate(node_t *node);

void connectionstripeserverTunnelUpstreamInit(tunnel_t *t, line_t *line);
input_result_t connectionstripeserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void connectionstripeserverTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void connectionstripeserverTunnelDownstreamEst(tunnel_t *t, line_t *line);
input_result_t connectionstripeserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void connectionstripeserverTunnelDownstreamFinish(tunnel_t *t, line_t *line);
