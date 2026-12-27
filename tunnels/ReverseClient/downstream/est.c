#include "structure.h"

#include "loggers/network_logger.h"

void reverseclientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    reverseclient_tstate_t       *ts     = tunnelGetState(t);
    reverseclient_pair_t         *pair   = ((reverseclient_lstate_t *) lineGetState(l, t))->pair;
    reverseclient_worker_state_t *worker = &ts->workers[lineGetWID(l)];

    if (pair->closing || l == pair->destination_line || pair->phase != kReverseClientPairConnecting ||
        ! tunnelCanSend(t, l, true))
    {
        return;
    }

    assert(worker->connecting_count > 0);
    worker->connecting_count--;
    worker->unused_count++;
    pair->phase = kReverseClientPairUnused;

    LOGD("ReverseClient: connected, wid: %d unused: %u active: %u",
         lineGetWID(l),
         worker->unused_count,
         atomicLoadU32Relaxed(&ts->active_pairs));
    reverseclientRefill(t, lineGetWID(l));
}
