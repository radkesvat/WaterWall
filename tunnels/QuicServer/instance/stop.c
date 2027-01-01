#include "structure.h"

void quicserverTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    quicCloseAdmission(t);
}

void quicserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    quicStopWorker(t, wid);
}
