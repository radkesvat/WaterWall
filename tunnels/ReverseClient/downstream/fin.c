#include "structure.h"

void reverseclientTunnelDownstreamFinish(tunnel_t *t, line_t *line)
{
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(line, t))->pair;
    reverseclientClosePair(
        pair, line == pair->destination_line ? kReverseClientCloseDestination : kReverseClientCloseTransport);
}
