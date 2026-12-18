#include "structure.h"
#include "tunnel_admission.h"

#include "loggers/network_logger.h"

/* OpenSSL may fill the write BIO with the entire call before returning. Keep
 * ordinary records coalesced in small batches, but check a live shaper after
 * each record so its own admission and retirement boundaries stay visible. */
static bool tlsserverWritePlaintextChunk(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool independent)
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

    /* Keep a queued allocation charged through its last wire handoff. */
    sbufShiftRight(buf, (size_t) written);
    if (ls->active_down_reservation.budget != NULL)
    {
        bufferbudgetReservationSetBytes(&ls->active_down_reservation, sbufGetLength(buf));
    }
    return tlsserverFlushSslOutput(t, l, ls, independent);
}

bool tlsserverFlushPendingDownQueue(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool independent)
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
            if (! tlsserverWritePlaintextChunk(t, l, ls, independent))
            {
                /* A failed handoff can already have destroyed the entire line.
                 * The terminal path owns the active buffer in either case. */
                return false;
            }
            /* A pending handshake reply reverses direction. Keep its active
             * reservation until earlier output has crossed the worker FIFO. */
            if (! ls->upstream_finished && ls->active_down_reservation.budget != NULL && tunnelDispatchHasFeedback(l) &&
                (sbufGetLength(ls->active_down) != 0 || bufferqueueGetEntryCount(&ls->pending_down) != 0))
            {
                tlsserverYieldOutput(ls);
                return true;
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
    /* Direct input remains exempt. A queued write keeps its original
     * charge and decreasing suffix through any output wake. */
    ls->active_down = buf;
    if (tunnelPayloadIsReplay(t, l) &&
        ! bufferbudgetTryReserve(&ls->pending_down_budget, buf, &ls->active_down_reservation))
        return false;
    return tlsserverFlushPendingDownQueue(t, l, ls, false);
}
