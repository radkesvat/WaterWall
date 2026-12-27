#include "structure.h"

void tlsclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (ls->upstream_finished)
    {
        return;
    }
    ls->next_paused = false;
    if (! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) && ls->shaping_output_timer == NULL)
    {
        /* Settle the first renewed batch before releasing this producer. */
        ls->shaping_producer_paused = true;
        if (! tunnelFeedbackPending(&ls->shaping_output.wire_ready))
            tlsclientYieldOutput(ls);
        return;
    }
    if (! ls->shaping_producer_paused && ! tunnelFeedbackPending(&ls->direct_ready))
        tunnelStartupPressure(&ls->startup, t, l, false);
}

/* A plaintext consumer may pause downloads before TLS has a connection.
 * The wire reader still needs the peer's handshake flight. */
void tlsclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    ls->read_paused        = true;
    if (ls->handshake_completed || ls->resources_released)
        tunnelNextUpstreamPause(t, l);
}

void tlsclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    ls->read_paused        = false;
    if (ls->handshake_completed || ls->resources_released)
        tunnelNextUpstreamResume(t, l);
}
