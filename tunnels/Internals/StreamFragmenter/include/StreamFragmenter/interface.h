#pragma once

#include "wwapi.h"

WW_EXPORT node_t       nodeStreamFragmenterGet(void);
WW_EXPORT tunnel_t    *streamfragmenterTunnelCreate(node_t *node);
