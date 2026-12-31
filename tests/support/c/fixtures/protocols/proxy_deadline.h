#pragma once

#include "fixtures/controlled_clock.h"
#include "fixtures/managed_lines.h"
#include "tunnel_progress.h"

/* A parked byte holds the sender's Finish behind it. The receiver can
 * still be active when the deadline arrives before the first idle sweep. */
static inline void twfExpireProxyInput(tunnel_t *sender, tunnel_t *receiver, line_t *line, bool upstream)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = 'x';
    if (upstream)
    {
        tunnelHoldUpstreamInput(receiver, line);
        tunnelNextUpstreamPayload(sender, line, buf);
    }
    else
    {
        tunnelHoldDownstreamInput(receiver, line);
        tunnelPrevDownstreamPayload(sender, line, buf);
    }

    const uint32_t previous      = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = 25;
    tunnelCloseFrom(sender, line);
    GSTATE.line_close_timeout_ms = previous;
    twfRequire(lineHasCloseDeadline(line) && lineCanStartWork(line, receiver) &&
                   tunnelReceiverPayloadPending(receiver, line, upstream),
               "parked input did not retain the closing proxy slot");
    twfSetTimeMS(twfCloseDeadlineMS(line));
}
