#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeRtmpClientGet(void);
WW_EXPORT tunnel_t *rtmpclientTunnelCreate(node_t *node);

void rtmpclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
