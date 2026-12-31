#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeConnectionStripeServerGet(void);
WW_EXPORT tunnel_t *connectionstripeserverTunnelCreate(node_t *node);

void connectionstripeserverTunnelDownstreamEst(tunnel_t *t, line_t *line);
