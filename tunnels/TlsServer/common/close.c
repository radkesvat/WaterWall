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
    if (! tlsserverFlushSslOutput(t, l, ls))
    {
        return false;
    }
    ls->handshake_completed = true;

    /* Once the peer has closed, only already encrypted data and our reciprocal
     * alert can go out. Local Finish also settles the accepted cleartext. */
    if (! peer_closed && ! tlsserverFlushPendingDownQueue(t, l, ls))
    {
        return false;
    }

    int shutdown_result = SSL_shutdown(ls->ssl);
    if (! tlsserverFlushSslOutput(t, l, ls))
    {
        return false;
    }
    return shutdown_result >= 0 || (SSL_get_shutdown(ls->ssl) & SSL_SENT_SHUTDOWN) != 0;
}

void tlsserverFinishTlsOutput(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    lineRef(l);

    /* A peer close_notify has already finished the backend before we enter. */
    const bool peer_closed = ls->upstream_finished;
    ls->upstream_finished  = true;
    tlsserverCancelShapedOutputTimer(ls);

    const bool sent = tlsserverSendCloseNotify(t, l, ls, peer_closed);
    if (lineIsAlive(l) && ls->tunnel == t && ! ls->resources_released)
    {
        if (! sent)
        {
            LOGW("TlsServer: final TLS output failed; closing the transport");
            tlsserverPrintSSLState(ls->ssl);
        }
        tlsserverLinestateDestroy(ls);
        tunnelPrevDownStreamFinish(t, l);
    }
    lineUnref(l);
}

void tlsserverCloseLineFatal(tunnel_t *t, line_t *l)
{
    assert(lineIsAlive(l));

    tlsserver_lstate_t *ls              = lineGetState(l, t);
    tlsserver_tstate_t *ts              = tunnelGetState(t);
    bool                fallback_branch = ls->fallback_mode;
    tunnel_t           *target     = fallback_branch ? ts->fallback_tunnel : (ls->protected_init_sent ? t->next : NULL);
    bool                close_next = target != NULL && (fallback_branch || ! ls->upstream_finished);

    LOGW("TlsServer: closing line after fatal TLS failure (close_next=%d)", (int) close_next);

    lineRef(l);
    tlsserverLinestateDestroy(ls);

    if (close_next)
    {
        if (fallback_branch)
        {
            tunnelUpStreamFin(target, l);
        }
        else
        {
            tunnelNextUpStreamFinish(t, l);
        }
    }

    /* Final TLS output may re-enter this terminal path while its frontend
     * remains live. Raw frontend Finish retires the association synchronously. */
    if (lineIsAlive(l))
    {
        tunnelPrevDownStreamFinish(t, l);
    }
    lineUnref(l);
}
