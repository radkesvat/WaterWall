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

    spareMarkEstablished(&worker->refill);
    pair->phase = kReverseClientPairUnused;

    LOGD("ReverseClient: connected, wid: %d unused: %u active: %u",
         lineGetWID(l),
         worker->refill.unused_count,
         atomicLoadU32Relaxed(&ts->active_pairs));
    reverseclientRefill(t, lineGetWID(l));
}
