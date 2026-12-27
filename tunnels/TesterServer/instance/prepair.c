#include "structure.h"

#include "loggers/network_logger.h"

static void testerserverPreparePacketWorker(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                arg2;
    discard                arg3;
    const worker_t        *owner = worker;
    tunnel_t              *t     = arg1;
    line_t                *line  = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), owner->wid);
    testerserver_lstate_t *ls    = lineGetState(line, t);

    // Another packet head may already have delivered Init through a Bridge.
    if (ls->read_stream.pool == NULL)
        testerserverLinestateInitialize(ls, lineGetBufferPool(line));
}

void testerserverTunnelOnPrepair(tunnel_t *t)
{
    const testerserver_tstate_t *ts    = tunnelGetState(t);
    tunnel_chain_t              *chain = tunnelGetChain(t);

    if (ts->packet_mode && chain->packet_lines == NULL)
    {
        LOGF("TesterServer: packet-mode requires packet lines; add a packet-layer tunnel in the chain");
        startupFailureRecord(1);
        return;
    }
    if (! ts->packet_init_on_start)
        return;

    // A reader can post its first request from any onStart hook. Initializing
    // this slot later would overwrite the queued response and request index.
    for (wid_t wid = 0; wid < chain->workers_count; ++wid)
    {
        if (sendWorkerMessageForceQueueWithCleanup(wid, testerserverPreparePacketWorker, NULL, t, NULL, NULL) !=
            kWorkerMessageSubmitAccepted)
        {
            LOGF("TesterServer: failed to admit required packet-worker startup on worker %u", (unsigned int) wid);
            startupFailureRecord(1);
            return;
        }
    }
}
