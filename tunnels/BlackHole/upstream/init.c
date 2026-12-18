#include "structure.h"

#include "loggers/network_logger.h"

void blackholeTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    blackhole_tstate_t *state = tunnelGetState(t);
    /* A normal merge has a predecessor per line. Packet returns use
     * the statically bound neighbor. */
    assert(l->is_packet_line ? t->prev != NULL : tunnelNeighborIsAttached(t, l, false));

    if (state->mode == kBlackHoleModeActive)
    {
        /* PacketGenerator absorbs the packet-path close. A normal line
         * retires this endpoint before notifying its previous participant. */
        if (tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l))
            tunnelPrevDownStreamFinish(t, l);
        else
            tunnelCloseFrom(t, l, NULL);
        return;
    }

    tunnelPrevDownStreamEst(t, l);
}
