#include "structure.h"

#include "loggers/network_logger.h"

static bool tlsserverSendCloseNotify(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool peer_closed)
{
    assert(! ls->resources_released && ls->ssl != NULL && ls->upstream_finished);
    if (! ls->handshake_completed && ! SSL_is_init_finished(ls->ssl))
    {
        return true;
    }

    /* Backend Finish can interrupt the last handshake handoff. Flush its
     * remaining bytes before enabling application shaping. For an established
     * line this sends all older ciphertext ahead of the active plaintext. */
    if (! tlsserverFlushSslOutput(t, l, ls, false))
    {
        return false;
    }
    ls->handshake_completed = true;

    /* Once the peer has closed, only already encrypted data and our reciprocal
     * alert can go out. Local Finish also settles the accepted cleartext. */
    if (! peer_closed && ! tlsserverFlushPendingDownQueue(t, l, ls, false))
    {
        return false;
    }

    int shutdown_result = SSL_shutdown(ls->ssl);
    if (! tlsserverFlushSslOutput(t, l, ls, false))
    {
        return false;
    }
    return shutdown_result >= 0 || (SSL_get_shutdown(ls->ssl) & SSL_SENT_SHUTDOWN) != 0;
}

void tlsserverCleanup(tunnel_t *t, line_t *l)
{
    tlsserverLinestateDestroy(lineGetState(l, t));
}

void tlsserverFinishTlsOutput(tunnel_t *t, line_t *l, bool peer_closed)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    ls->upstream_finished  = true;
    tlsserverCancelShapedOutputTimer(ls);
    if (! tlsserverSendCloseNotify(t, l, ls, peer_closed))
    {
        LOGW("TlsServer: final TLS output failed, closing the transport");
        tlsserverPrintSSLState(ls->ssl);
    }
    if (peer_closed)
    {
        /* close_notify arrived as wire Payload. Both sides still need Finish. */
        tunnelCloseFrom(t, l, tlsserverCleanup);
        return;
    }
    tlsserverLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, l);
}

void tlsserverCloseLineFatal(tunnel_t *t, line_t *l)
{
    LOGW("TlsServer: closing line after fatal TLS failure");
    tunnelCloseFrom(t, l, tlsserverCleanup);
}
