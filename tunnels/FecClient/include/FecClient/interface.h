#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeFecClientGet(void);
WW_EXPORT tunnel_t *fecclientTunnelCreate(node_t *node);
