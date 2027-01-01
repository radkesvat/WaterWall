#include "structure.h"

void packetcounterTunnelOnStop(tunnel_t *t)
{
    // The timer has settled. Report before the coordinator freezes the exit status.
    packetcounterFinalizeReport(t, false);
}
