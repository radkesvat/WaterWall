#include "NextInitGate/next_init_gate.h"

void nextinitgateOpen(next_init_gate_t *gate, tunnel_t *t, line_t *line, sbuf_t *first)
{
    assert(! gate->opened);
    gate->opened = true;

    tunnelNextUpstreamInit(t, line);
    if (first != NULL)
        tunnelNextUpstreamPayload(t, line, first);
}
