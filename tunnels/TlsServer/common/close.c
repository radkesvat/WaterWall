#include "structure.h"

#include "loggers/network_logger.h"

bool tlsserverSendCloseNotify(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    assert(! ls->resources_released && ls->ssl != NULL);
    if (! ls->handshake_completed)
    {
        if (ls->verbose)
        {
            LOGD("TlsServer: skipping close_notify before handshake completion");
        }
        return true;
    }

    if (ls->verbose)
    {
        LOGD("TlsServer: worker %u sending TLS close_notify", (unsigned int) lineGetWID(l));
    }

    int shutdown_result = SSL_shutdown(ls->ssl);

    if (! tlsserverFlushSslOutput(t, l, ls))
    {
        LOGW("TlsServer: failed while flushing close_notify");
        return false;
    }

    if (shutdown_result >= 0 || (SSL_get_shutdown(ls->ssl) & SSL_SENT_SHUTDOWN) != 0)
    {
        if (ls->verbose)
        {
            LOGD("TlsServer: close_notify sent successfully");
        }
        return true;
    }

    LOGW("TlsServer: SSL_shutdown did not send close_notify (result=%d)", shutdown_result);
    return false;
}

void tlsserverFinishTlsOutput(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    lineRef(l);

    if (ls->verbose)
    {
        LOGD("TlsServer: worker %u finishing TLS output (upstream_finished=%d)",
             (unsigned int) lineGetWID(l),
             (int) ls->upstream_finished);
    }

    ls->upstream_finished = true;
    tlsserverCancelShapedOutputTimer(ls);

    bool notified = tlsserverSendCloseNotify(t, l, ls);
    if (! lineIsAlive(l))
    {
        lineUnref(l);
        return;
    }

    ls = lineGetState(l, t);
    if (ls->tunnel != t || ls->resources_released)
    {
        lineUnref(l);
        return;
    }
    if (! notified)
    {
        LOGW("TlsServer: close_notify failed; forwarding downstream Finish without TLS shutdown alert");
        tlsserverPrintSSLState(ls->ssl);
        tlsserverLinestateDestroy(ls);
        tunnelPrevDownStreamFinish(t, l);
        lineUnref(l);
        return;
    }

    if (ls->verbose)
    {
        LOGD("TlsServer: destroying TLS state and forwarding downstream Finish");
    }
    tlsserverLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, l);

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
