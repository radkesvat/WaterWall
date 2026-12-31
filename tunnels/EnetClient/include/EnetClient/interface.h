#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeEnetClientGet(void);
WW_EXPORT tunnel_t *enetclientTunnelCreate(node_t *node);

void enetclientTunnelUpstreamInit(tunnel_t *t, line_t *line);
