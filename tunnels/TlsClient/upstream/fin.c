#include "structure.h"

#include "loggers/network_logger.h"

void tlsclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    ls->upstream_finished  = true;
    tlsclientCancelShapedOutputTimer(ls);
    /* The final handshake flight precedes opening the input gate. Only
     * shaped ciphertext can still await its local release deadline. */
    if (! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) &&
        ! tlsclientDrainShapedOutput(t, l, ls, true, false))
    {
        LOGW("TlsClient: could not submit final shaped ciphertext, discarding the remainder");
    }
    tlsclientLinestateDestroy(ls);
    tunnelNextUpstreamFinish(t, l);
}
