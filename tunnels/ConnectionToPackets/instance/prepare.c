#include "structure.h"

void ctpTunnelOnPrepare(tunnel_t *t)
{
    // onStart opens this gate before worker dispatch begins.
    static const packet_init_gate_t gate = {.enter = ctpNextGateEnter, .leave = ctpNextGateLeave};
    if (! packettunnelQueueInit(t, &gate))
    {
        ctp_tstate_t *ts = tunnelGetState(t);
        atomicStoreRelaxed(&ts->stopping, true);
    }
}
