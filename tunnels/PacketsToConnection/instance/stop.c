#include "structure.h"

void ptcTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));
    ptcDrainOwnedLinesOnCurrentWorker(t, wid);
    ptcDestroyWorkerRoute(t, wid);
}
