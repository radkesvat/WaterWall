#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeGnsClientGet(void);
WW_EXPORT tunnel_t *gnsclientTunnelCreate(node_t *node);

void gnsclientTunnelUpstreamInit(tunnel_t *t, line_t *application);
