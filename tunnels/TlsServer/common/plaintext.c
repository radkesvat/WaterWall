#include "structure.h"

/* A server can start the protected path before seeing ClientHello. It
 * must keep the wire reader running. A startup Pause toward an outbound
 * client could stop its handshake while that client pauses our reader. */
void tlsserverPauseBackend(tunnel_t *t, line_t *l)
{
    tunnelBlockDownstreamPayload(t, l);
    tunnelNextUpstreamPause(t, l);
}

static void resumeBackend(void *userdata)
{
    tlsserver_lstate_t *ls = userdata;
    if (lineCanStartWork(ls->line, ls->tunnel) && ! ls->prev_paused && ! ls->shaping_producer_paused)
        tunnelNextUpstreamResume(ls->tunnel, ls->line);
}

void tlsserverResumeBackend(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    if (! ls->handshake_completed)
    {
        tunnelNextUpstreamResume(t, l);
        return;
    }
    if (tunnelReceiverPayloadPending(t, l, false) || tunnelDispatchHasRunnableEntries(l))
    {
        /* Publish the waiter first. In a timer, unblock can run replay. */
        const bool admitted = tunnelAfterReceiverPayload(t, l, false, &ls->release, resumeBackend, ls);
        if (admitted)
            tunnelUnblockDownstreamPayload(t, l);
        return;
    }
    tunnelUnblockDownstreamPayload(t, l);
    tunnelNextUpstreamResume(t, l);
}
