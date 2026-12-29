#pragma once

#include "tunnel.h"
#include "tunnel_admission.h"

/* A request or first reply adds a bounded header to one stream piece.
 * Keep a larger suffix on the cursor so another Payload can never pass it. */
static inline sbuf_t *proxyTakeTcpPiece(input_t *input)
{
    if (inputLength(input) <= kTunnelPayloadHandoffBytes)
        return inputTake(input);
    return streamTakeBytes(inputStream(input), kTunnelPayloadHandoffBytes);
}

/* Finish can overtake a voluntary continuation after the header went out.
 * Submit the already-admitted suffix ahead of Finish, in bounded pieces. */
static inline void proxyFinishTcpPieces(tunnel_t *t, line_t *l, bool up)
{
    input_t *input = tunnelInput(t, l, up);
    while (inputHasItem(input))
    {
        sbuf_t *buf = proxyTakeTcpPiece(input);
        if (! buf)
            return;
        if (up)
            tunnelNextUpstreamPayload(t, l, buf);
        else
            tunnelPrevDownstreamPayload(t, l, buf);
        if (l->aborting)
            return;
    }
}
