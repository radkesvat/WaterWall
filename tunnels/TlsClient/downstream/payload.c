#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_progress.h"

enum tlsclient_read_result_e
{
    kTlsClientReadIdle,
    kTlsClientReadClosed,
    kTlsClientReadFailed,
};

static enum tlsclient_read_result_e readDecryptedData(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    while (true)
    {
        sbuf_t *data_buf = bufferpoolGetBestFit(pool, SSL3_RT_MAX_PLAIN_LENGTH, bufferpoolGetLargeBufferPadding(pool));
        const int avail  = (int) sbufGetWritableCapacity(data_buf);
        const int n      = SSL_read(ls->ssl, sbufGetMutablePtr(data_buf), avail);
        if (n <= 0)
        {
            const int error = SSL_get_error(ls->ssl, n);
            lineReuseBuffer(l, data_buf);
            if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
                return kTlsClientReadIdle;
            if (error == SSL_ERROR_ZERO_RETURN)
            {
                /* A peer close_notify ends this line without a reply. */
                tlsclientCloseLineBidirectional(t, l);
                return kTlsClientReadClosed;
            }
            tlsclientLogReadFailure(error);
            return kTlsClientReadFailed;
        }

        sbufSetLength(data_buf, n);
        tunnelPrevDownstreamPayload(t, l, data_buf);
    }
}

input_result_t tlsclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    tlsclient_tstate_t *ts = tunnelGetState(t);
    tlsclient_lstate_t *ls = lineGetState(l, t);

    if (ls->upstream_finished)
    {
        inputDrop(incoming);
        return kInputReady;
    }

    if (ls->takeover_phase == kTlsClientTakeoverDrain || ls->takeover_phase == kTlsClientTakeoverPassthrough)
    {
        inputForward(incoming);
        return kInputReady;
    }

    if (UNLIKELY(inputLength(incoming) == 0))
    {
        inputDrop(incoming);
        return kInputReady;
    }

    if (UNLIKELY(! ls->handshake_completed))
    {
        const tlsclient_handshake_result_t result = tlsclientConsumeHandshake(t, l, ls, incoming);
        if (result == kTlsClientHandshakeFailed)
            goto failed;
        if (result != kTlsClientHandshakeComplete || ts->handshake_takeover_enabled)
            return kInputReady;
    }
    else if (UNLIKELY(! tlsclientFeedCiphertext(ls, inputTake(incoming))))
    {
        goto failed;
    }

    if (UNLIKELY(! tlsclientFlushSslOutput(t, l, ls, false)))
        goto failed;

    switch (readDecryptedData(t, l, ls))
    {
    case kTlsClientReadClosed:
        return kInputReady;
    case kTlsClientReadFailed:
        goto failed;
    case kTlsClientReadIdle:
        break;
    }

    /* Inbound traffic can retire shaping and reopen a held input. */
    if (UNLIKELY(! tlsclientFlushSslOutput(t, l, ls, false)))
        goto failed;

    return kInputReady;

failed:
    LOGD("TlsClient: downstream TLS processing failed");
    if (! ls->resources_released)
        tlsclientLogSSLState(ls);
    /* Owner rejection is a negotiation outcome. Preserve the final
     * handshake flight unless startup data is already owed. */
    if ((ls->handshake_completed && ls->takeover_phase != kTlsClientTakeoverRejected) ||
        tunnelReceiverPayloadPending(t, l, true))
        tunnelFailLine(t, l);
    else
        tlsclientCloseLineBidirectional(t, l);
    return kInputReady;
}

void tlsclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (tunnelInputHasItem(t, l, false))
        tunnelFailLine(t, l);
}
