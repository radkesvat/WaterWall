#include "structure.h"

input_result_t reverseclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(line, t))->pair;
    if (pair->closing || pair->transport_line == NULL)
    {
        inputDrop(input);
        return kInputReady;
    }
    if (line == pair->destination_line)
    {
        tunnelNextUpstreamPayload(t, pair->transport_line, inputTake(input));
        return kInputReady;
    }
    if (pair->phase == kReverseClientPairActive && ! pair->activation.dispatching)
    {
        tunnelNextUpstreamPayload(t, pair->destination_line, inputTake(input));
        return kInputReady;
    }
    if (! pair->handshake_submitted || reverseclientHandshakeQueued(pair))
    {
        const bool has_input = inputLength(input) != 0;
        inputDrop(input);
        if (has_input)
            reverseclientClosePair(pair, kReverseClientCloseInternal);
        return kInputReady;
    }
    reverseclientReceiveActivation(pair, input);
    return kInputReady;
}
