#include "structure.h"

void ctpTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));
    ctpDrainTerminalLinesOnCurrentWorker(t, wid);
    ctpDetachWorkerLines(t, wid);
    ctpDestroyWorkerNetif(t, wid);
}
