#include "structure.h"

void reverseclientTunnelDownStreamPayload(tunnel_t *t, line_t *transport_line, sbuf_t *buf)
{
    reverseclient_lstate_t *state = lineGetState(transport_line, t);
    reverseclient_pair_t   *pair  = state->pair;

    if (pair->phase == kReverseClientPairActive && ! pair->activation.dispatching)
    {
        tunnelPrevDownStreamPayload(t, pair->destination_line, buf);
        return;
    }

    // Activation can reenter handshake delivery, but cannot precede it.
    if (pair->handshake != kReverseHandshakeSent)
    {
        const bool has_input = sbufGetLength(buf) != 0;
        lineReuseBuffer(transport_line, buf);
        if (has_input)
        {
            reverseclientClosePair(pair, kReverseClientCloseInternal);
        }
        return;
    }
    reverseclientReceiveActivation(pair, buf);
}
