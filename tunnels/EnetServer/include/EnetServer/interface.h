#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeEnetServerGet(void);
WW_EXPORT tunnel_t *enetserverTunnelCreate(node_t *node);

void    enetserverTunnelUpstreamInit(tunnel_t *t, line_t *carrier);
line_t *enetserverCreateApplication(tunnel_t *t, line_t *carrier);
