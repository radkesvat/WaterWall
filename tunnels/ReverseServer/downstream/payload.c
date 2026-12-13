#include "structure.h"

void reverseserverTunnelDownStreamPayload(tunnel_t *t, line_t *user_line, sbuf_t *buf)
{
    reverseserver_lstate_t *user_state = lineGetState(user_line, t);
    if (user_state->phase == kReverseHalfPaired)
    {
        reverseserverForwardPairedPayload(t, user_line, buf);
        return;
    }
    if (user_state->phase != kReverseHalfWaiting)
    {
        lineReuseBuffer(user_line, buf);
        return;
    }
    if (! reverseserverRetainPayload(t, user_line, buf))
        return;
    reverseserverMatchUser(t, user_line);
}
