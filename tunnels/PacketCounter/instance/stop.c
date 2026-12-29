#include "structure.h"

void packetcounterTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    // The timer has settled. Report before the coordinator freezes the exit status.
    packetcounterFinalizeReport(t, false);
}
