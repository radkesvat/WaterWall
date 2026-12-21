#include "structure.h"

#include "loggers/network_logger.h"

void junkdatagramsenderTunnelDownstreamInit(tunnel_t *t, line_t *l)
{
    // Downstream Init belongs exclusively to the worker packet line.
    assert(junkdatagramsenderIsWorkerPacketLine(t, l));

    junkdatagramsender_tstate_t *ts = tunnelGetState(t);
    junkdatagramsender_lstate_t *ls = lineGetState(l, t);
    junkdatagramsenderLinestateInitialize(ls, ts);

    tunnelPrevDownstreamInit(t, l);
}
