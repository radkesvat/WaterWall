#include "structure.h"

#include "loggers/network_logger.h"

void tlsclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    ls->upstream_finished  = true;
    tlsclientCancelShapedOutputTimer(ls);
    if (! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) &&
        ! tlsclientDrainShapedOutput(t, l, ls, true, false))
    {
        LOGW("TlsClient: could not submit final shaped ciphertext, discarding the remainder");
    }
    /* A takeover owner closes on cover failure. Never flush a pending
     * BoringSSL error alert into the raw stream. */
    else if (ls->ssl != NULL && ls->takeover_phase == kTlsClientTakeoverHandshake &&
             ! tlsclientDrainFinalPlaintext(t, l))
    {
        LOGW("TlsClient: could not submit final plaintext, discarding the remainder");
    }
    tlsclientLinestateDestroy(ls);
    tunnelNextUpStreamFinish(t, l);
}
