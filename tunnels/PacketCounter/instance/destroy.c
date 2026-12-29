#include "structure.h"

void packetcounterTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                 context;
    packetcounter_tstate_t *state = tunnelGetState(t);

    memoryFree(state->source_ranges);
    memoryFree(state->received_counts);
    memoryFree(state->output_file);
    mutexDestroy(&state->state_mutex);
    tunnelDestroy(t);
}
