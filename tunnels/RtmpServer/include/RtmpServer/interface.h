#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeRtmpServerGet(void);
WW_EXPORT tunnel_t *rtmpserverTunnelCreate(node_t *node);

void rtmpserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
