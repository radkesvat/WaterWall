#include "structure.h"

#include "loggers/network_logger.h"

/* OpenSSL may fill the write BIO with the entire call before returning. Keep
 * ordinary records coalesced in small batches, but check a live shaper after
 * each record so its own admission and retirement boundaries stay visible. */
static bool tlsserverWritePlaintextChunk(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    sbuf_t      *buf   = ls->active_down;
    const size_t limit = ls->shaping_output.initialized ? SSL3_RT_MAX_PLAIN_LENGTH : 4U * SSL3_RT_MAX_PLAIN_LENGTH;
    const int    count = (int) min(sbufGetLength(buf), limit);

    ls->shaping_writing_application = true;
    const int written               = SSL_write(ls->ssl, sbufGetRawPtr(buf), count);
    ls->shaping_writing_application = false;
    if (UNLIKELY(written <= 0))
    {
        /* No I/O event can make progress inside this synchronous BIO pump. */
        LOGW("TlsServer: SSL_write failed (ssl_error=%d)", SSL_get_error(ls->ssl, written));
        tlsserverPrintSSLError();
        return false;
    }

    /* A nested backend Finish takes over this exact remainder. The active
     * allocation stays charged until recycled, even on the last chunk. */
    sbufShiftRight(buf, (size_t) written);
    if (ls->active_down_reservation.budget != NULL)
    {
        bufferbudgetReservationSetBytes(&ls->active_down_reservation, sbufGetLength(buf));
    }
    return tlsserverFlushSslOutput(t, l, ls);
}

bool tlsserverFlushPendingDownQueue(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    assert(ls->handshake_completed);
    for (;;)
    {
        if (ls->active_down == NULL)
        {
            ls->active_down = bufferqueuePopFrontReserved(&ls->pending_down, &ls->active_down_reservation);
            if (ls->active_down == NULL)
            {
                return true;
            }
        }

        while (sbufGetLength(ls->active_down) != 0)
        {
            if (! tlsserverWritePlaintextChunk(t, l, ls))
            {
                /* A failed handoff can already have destroyed the entire line.
                 * The terminal path owns the active buffer in either case. */
                return false;
            }
        }
        lineReuseBuffer(l, ls->active_down);
        ls->active_down = NULL;
        bufferbudgetReservationRelease(&ls->active_down_reservation);
    }
}

bool tlsserverEncryptAndSendApplicationData(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, sbuf_t *buf)
{
    assert(ls->active_down == NULL && bufferqueueGetEntryCount(&ls->pending_down) == 0);
    /* One synchronous input can exceed the backlog budget. Only inputs that
     * have to wait for the handshake or an older write enter pending_down. */
    ls->active_down = buf;
    return tlsserverFlushPendingDownQueue(t, l, ls);
}
