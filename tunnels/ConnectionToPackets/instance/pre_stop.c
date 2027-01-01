#include "structure.h"

void ctpTunnelOnQuiesceRequest(tunnel_t *t)
{
    ctp_tstate_t *ts = tunnelGetState(t);
    atomicStoreExplicit(&ts->accepting, false, memory_order_release);
}
