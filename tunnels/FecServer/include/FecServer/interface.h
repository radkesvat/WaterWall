#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeFecServerGet(void);
WW_EXPORT tunnel_t *fecserverTunnelCreate(node_t *node);
