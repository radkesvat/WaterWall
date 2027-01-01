#include "structure.h"

void ctpTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard       context;
    ctp_tstate_t *ts = tunnelGetState(t);
    atomicStoreExplicit(&ts->accepting, false, memory_order_release);
}
