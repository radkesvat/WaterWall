#include "structure.h"

#include "loggers/network_logger.h"

void tlsserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);

    assert(! ls->upstream_finished);
    if (ls->fallback_mode)
    {
        tunnelPrevDownStreamPayload(t, l, buf);
        return;
    }

    if (ls->verbose)
    {
        LOGD("TlsServer: worker %u received %zu downstream cleartext bytes",
             (unsigned int) lineGetWID(l),
             sbufGetLength(buf));
    }

    /* An independent output wake can still own the earlier reply. */
    if (! ls->handshake_completed || ls->active_down != NULL)
    {
        if (UNLIKELY(! bufferqueueTryPushBack(&ls->pending_down, &buf)))
        {
            LOGW("TlsServer: pending downstream plaintext queue limit exceeded");
            lineReuseBuffer(l, buf);
            tlsserverCloseLineFatal(t, l);
        }
        return;
    }

    if (! tlsserverEncryptAndSendApplicationData(t, l, ls, buf))
    {
        LOGW("TlsServer: failed to encrypt downstream payload; closing line");
        tlsserverPrintSSLState(ls->ssl);
        tlsserverCloseLineFatal(t, l);
    }
}
