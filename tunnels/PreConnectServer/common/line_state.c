#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverLinestateInitialize(preconnectserver_lstate_t *ls, tunnel_t *t, line_t *l)
{
    *ls = (preconnectserver_lstate_t){.t = t, .l = l, .phase = kPreConnectServerPhaseWaiting};
    nextinitgateInit(&ls->gate, kPreConnectServerMaxReentryBytes, kPreConnectServerMaxReentryCharge);
}

void preconnectserverLinestateDestroy(preconnectserver_lstate_t *ls)
{
    assert(ls->phase != kPreConnectServerPhaseNone);
    assert(ls->idle_handle == NULL);

    nextinitgateDestroy(&ls->gate, lineGetBufferPool(ls->l));
    memoryZeroAligned32(ls, tunnelGetCorrectAlignedLineStateSize(sizeof(*ls)));
}
