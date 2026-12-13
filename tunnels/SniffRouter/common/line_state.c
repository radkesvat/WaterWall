#include "structure.h"

void sniffrouterLinestateInitialize(sniffrouter_lstate_t *ls)
{
    *ls = (sniffrouter_lstate_t) {.route_kind = kSniffRouteUndecided};
    bufferqueueInitEmpty(&ls->datagrams);
}

void sniffrouterLinestateDestroy(line_t *l, sniffrouter_lstate_t *ls)
{
    wtimerDeleteAndClear(&ls->sniff_timer);
    bufferqueueDestroy(&ls->datagrams);
    if (ls->pending != NULL)
    {
        // A UDP inspection view is a private allocation. The FIFO owns the actual deliveries.
        if (ls->datagram_input)
            sbufDestroy(ls->pending);
        else
            lineReuseBuffer(l, ls->pending);
    }
    lineZeroState(ls, sizeof(*ls));
}
