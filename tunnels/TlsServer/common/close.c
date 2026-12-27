#include "structure.h"

#include "loggers/network_logger.h"

static bool tlsserverSendCloseNotify(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    assert(! ls->resources_released && ls->ssl != NULL && ls->upstream_finished);
    if (! ls->handshake_completed)
        return true;

    /* Submit every accepted ciphertext record before the alert. */
    if (! tlsserverFlushSslOutput(t, l, ls, false))
        return false;

    int shutdown_result = SSL_shutdown(ls->ssl);
    if (! tlsserverFlushSslOutput(t, l, ls, false))
    {
        return false;
    }
    return shutdown_result >= 0 || (SSL_get_shutdown(ls->ssl) & SSL_SENT_SHUTDOWN) != 0;
}

void tlsserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard             reason;
    tlsserver_lstate_t *ls = lineGetState(l, t);
    /* Setup refusal can precede publication, including a partial SSL allocation. */
    if (ls->line != NULL)
        tlsserverLinestateDestroy(ls);
}

void tlsserverFinishTlsOutput(tunnel_t *t, line_t *l, bool peer_closed)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    ls->upstream_finished  = true;
    tlsserverCancelShapedOutputTimer(ls);
    if (! tlsserverSendCloseNotify(t, l, ls))
    {
        LOGW("TlsServer: final TLS output failed, closing the transport");
        tlsserverPrintSSLState(ls->ssl);
        tunnelFailLine(t, l);
        return;
    }
    if (peer_closed)
    {
        /* close_notify arrived as wire Payload. Both sides still need Finish. */
        tunnelCloseFrom(t, l);
    }
}

void tlsserverCloseLineFatal(tunnel_t *t, line_t *l)
{
    LOGW("TlsServer: closing line after fatal TLS failure");
    const tlsserver_lstate_t *ls = lineGetState(l, t);
    if (ls->handshake_completed || ls->fallback_mode)
        tunnelFailLine(t, l);
    else
        tunnelCloseFrom(t, l);
}
