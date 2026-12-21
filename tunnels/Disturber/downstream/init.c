#include "structure.h"

#include "loggers/network_logger.h"

void disturberTunnelDownstreamInit(tunnel_t *t, line_t *l)
{
    disturber_tstate_t *ts = tunnelGetState(t);
    disturber_lstate_t *ls = lineGetState(l, t);
    // The dispatcher permits downstream Init only on the worker packet line.
    assert(disturberIsWorkerPacketLine(t, l));
    disturberLinestateInitialize(ls, ts);

    if (ts->disturb_downstream && nonCryptoPercentGateStep(&ls->downstream.instant_close_gate))
    {
        LOGD("Disturber: Closing downstream direction instantly");
        ls->downstream.is_deadhang = true;
    }

    tunnelPrevDownstreamInit(t, l);
}
