#include "structure.h"

void reverseclientTunnelDownstreamFinish(tunnel_t *t, line_t *line)
{
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(line, t))->pair;
    // A spare can end silently. Once activation starts, its complete
    // length and all promised padding must precede EOF.
    if (line == pair->transport_line && (pair->activation.remaining || tunnelInputHasItem(t, line, false)))
    {
        tunnelFailLine(t, line);
        return;
    }
    reverseclientClosePair(
        pair, line == pair->destination_line ? kReverseClientCloseDestination : kReverseClientCloseTransport);
}
