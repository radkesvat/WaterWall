#include "structure.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_startup.h"

/* Return packets can be selected on any worker. Only the owner may
 * read the live carrier, so publish availability through the registry. */
void streamtopacketsSyncSelection(tunnel_t *t, line_t *l)
{
    const bool                open   = tunnelCanSend(t, l, false);
    streamtopacketsSetLinePaused(t, l, ! open || tunnelConsumerPaused(t, l, false));
    if (open)
    {
        const bool waiting = tunnelNotifyPressure(t, l, false, false);
        discard waiting;
    }
}

void streamtopacketsTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    streamtopackets_lstate_t *line_ls = lineGetState(l, t);

    streamtopacketsLinestateInitialize(line_ls);
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportBoth) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    /*
     * Registration alone neither changes the active source nor makes this line
     * selectable: it stays a candidate until it produces a valid IPv4 packet or a
     * valid sensitive-mode heartbeat.
     */
    if (UNLIKELY(! streamtopacketsRegisterCandidateLine(t, l)))
    {
        tunnelCloseFrom(t, l);
        return;
    }

    // A selected write may originate on another worker. Its registry token
    // identifies this carrier until Finish retires the association.
    line_ls->writer.owner   = t;
    line_ls->writer.carrier = l;
    streamtopacketsSyncSelection(t, l);
    tunnelPrevDownstreamEst(t, l);
}
