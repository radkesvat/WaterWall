#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeQuicServerGet(void);
WW_EXPORT tunnel_t *quicserverTunnelCreate(node_t *node);
WW_EXPORT void      quicserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);

void quicserverTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void quicserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void quicserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
