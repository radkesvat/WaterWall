#pragma once

#include "wwapi.h"

/* Finish can overtake a voluntary continuation after the header went out.
 * Submit the already-admitted suffix ahead of Finish, in bounded pieces. */
static inline void proxyFinishTcpPieces(tunnel_t *t, line_t *l, bool up)
{
    input_t *input = tunnelInput(t, l, up);
    while (inputHasItem(input))
    {
        sbuf_t *buf = streamTakeBody(input, 0);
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
