#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeGnsServerGet(void);
WW_EXPORT tunnel_t *gnsserverTunnelCreate(node_t *node);

void    gnsserverTunnelUpstreamInit(tunnel_t *t, line_t *carrier);
line_t *gnsserverCreateApplication(tunnel_t *t, line_t *carrier);
