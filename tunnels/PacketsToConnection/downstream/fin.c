#include "structure.h"

#include "loggers/network_logger.h"

void ptcTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (UNLIKELY(tunnelchainIsWorkerPacketLine(t->chain, l)))
    {
        LOGF("PacketsToConnection: unexpected downstream Finish on worker packet line %d",
             workerWIDForLog(lineGetWID(l)));
        abortProgramNow(1);
    }
    ptc_lstate_t *ls = lineGetState(l, t);
    if (ls->kind != kPtcLineKindTcp || l->aborting)
        return;

    // WW has settled all writes for this input. The bounded closer may
    // adopt the last suffix and its receive debt without a line reference.
    ww_lwip_engine_t *previous;
    const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
    assert(entered);
    discard                            entered;
    const ptc_tcp_drain_adopt_result_t result = ptcTcpDrainAdoptLocked(t, ls);
    wwLwipEngineLeave(ls->engine, previous);
    if (result != kPtcTcpDrainAdopted)
        tunnelFailLine(t, l);
}
