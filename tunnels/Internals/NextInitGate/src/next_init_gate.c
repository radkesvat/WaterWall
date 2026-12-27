#include "NextInitGate/next_init_gate.h"

bool nextinitgateSignal(next_init_gate_t *gate, bool paused)
{
    if (gate->opened)
        return true;
    gate->pause_latched = paused;
    return false;
}

void nextinitgateOpen(next_init_gate_t *gate, tunnel_t *t, line_t *line, sbuf_t *first)
{
    assert(! gate->opened);
    gate->opened = true;

    tunnelNextUpstreamInit(t, line);
    if (gate->pause_latched)
    {
        gate->pause_latched = false;
        // An early hold can be withdrawn by closure even before the
        // Resume action has reached this slot.
        if (tunnelCanSend(t, line, false))
            tunnelNextUpstreamPause(t, line);
    }
    if (first != NULL)
        tunnelNextUpstreamPayload(t, line, first);
}
