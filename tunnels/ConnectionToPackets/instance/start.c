#include "structure.h"

void ctpTunnelOnStart(tunnel_t *t)
{
    ctp_tstate_t *ts = tunnelGetState(t);
    atomicStoreExplicit(&ts->accepting, true, memory_order_release);
}
