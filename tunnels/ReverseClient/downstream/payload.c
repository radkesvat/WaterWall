#include "structure.h"

void reverseclientTunnelDownStreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(line, t))->pair;
    if (pair->closing || pair->transport_line == NULL)
    {
        lineReuseBuffer(line, buf);
        return;
    }
    if (line == pair->destination_line)
    {
        tunnelNextUpStreamPayload(t, pair->transport_line, buf);
        return;
    }
    if (pair->phase == kReverseClientPairActive && ! pair->activation.dispatching)
    {
        tunnelNextUpStreamPayload(t, pair->destination_line, buf);
        return;
    }
    if (pair->handshake != kReverseHandshakeSent)
    {
        const bool has_input = sbufGetLength(buf) != 0;
        lineReuseBuffer(line, buf);
        if (has_input)
            reverseclientClosePair(pair, kReverseClientCloseInternal);
        return;
    }
    reverseclientReceiveActivation(pair, buf);
}
