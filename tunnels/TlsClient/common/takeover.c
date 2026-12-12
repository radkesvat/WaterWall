#include "structure.h"

#include "loggers/network_logger.h"

static bool tlsclientRecordHeader(const uint8_t header[kTlsClientRecordHeaderSize], size_t *record_len)
{
    const uint8_t  type     = header[0];
    const uint16_t body_len = ((uint16_t) header[3] << 8U) | (uint16_t) header[4];

    if ((type != SSL3_RT_CHANGE_CIPHER_SPEC && type != SSL3_RT_ALERT && type != SSL3_RT_HANDSHAKE &&
         type != SSL3_RT_APPLICATION_DATA) ||
        header[1] != SSL3_VERSION_MAJOR || header[2] < (TLS1_VERSION & 0xff) || header[2] > (TLS1_3_VERSION & 0xff) ||
        body_len > kTlsClientMaxRecordBody)
    {
        return false;
    }

    *record_len = kTlsClientRecordHeaderSize + (size_t) body_len;
    return true;
}

static bool tlsclientRawRecordIsComplete(const sbuf_t *record)
{
    assert(record != NULL);
    if (sbufGetLength(record) < kTlsClientRecordHeaderSize)
    {
        return false;
    }

    size_t record_len = 0;
    return tlsclientRecordHeader(sbufGetRawPtr(record), &record_len) && record_len == sbufGetLength(record);
}

bool tlsclientTakeoverTryReadRecord(tlsclient_lstate_t *ls, sbuf_t **record, bool *invalid)
{
    assert(ls != NULL && record != NULL && invalid != NULL);
    *record  = NULL;
    *invalid = false;

    if (bufferstreamGetLength(&ls->takeover_stream) < kTlsClientRecordHeaderSize)
    {
        return false;
    }

    uint8_t header[kTlsClientRecordHeaderSize];
    bufferstreamCopyBytesAt(&ls->takeover_stream, 0, header, sizeof(header));

    size_t record_len = 0;
    if (! tlsclientRecordHeader(header, &record_len))
    {
        *invalid = true;
        return false;
    }

    if (bufferstreamGetLength(&ls->takeover_stream) < record_len)
    {
        return false;
    }

    *record = bufferstreamReadExact(&ls->takeover_stream, record_len);
    return true;
}

/*
 * The takeover path supplies one externally framed TLS record at a time.
 * Vendored BoringSSL's tls_read_buffer_extend_to() reads only the requested
 * header/record length and handshake.cc discards the consumed read_buffer.
 * In TLS (unlike DTLS), BoringSSL documents that it performs no read-ahead.
 * Checking both the BIO and SSL_has_pending() therefore covers the transport
 * BIO and BoringSSL's internal decrypted/encrypted read buffer respectively.
 */
bool tlsclientSslReadBoundaryIsClean(tlsclient_lstate_t *ls)
{
    return ls->ssl != NULL && SSL_get_rbio(ls->ssl) != NULL && BIO_ctrl_pending(SSL_get_rbio(ls->ssl)) == 0 &&
           SSL_has_pending(ls->ssl) == 0;
}

static bool tlsclientFlushPostHandshakeProtocolOutput(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls)
{
    /*
     * BoringSSL queues a requested TLS 1.3 KeyUpdate response internally.
     * Its public SSL_key_update contract specifies a zero-length SSL_write as
     * the way to flush queued handshake messages without application data.
     */
    int n = SSL_write(ls->ssl, NULL, 0);
    if (n < 0)
    {
        int ssl_error = SSL_get_error(ls->ssl, n);
        if (ssl_error != SSL_ERROR_WANT_READ && ssl_error != SSL_ERROR_WANT_WRITE)
        {
            return false;
        }
    }

    return tlsclientFlushSslOutput(t, l, ls);
}

bool tlsclientTunnelEnableHandshakeTakeover(tunnel_t *t, tunnel_t *owner, tlsclient_handshake_ready_fn handshake_ready)
{
    tlsclient_tstate_t *ts = tunnelGetState(t);
    if (tlsrecordshapingConfigCanDelay(&ts->record_shaping))
    {
        LOGF("TlsClient: handshake takeover cannot be combined with tls13-record-shaping delay");
        return false;
    }
    assert(owner != NULL && handshake_ready != NULL);
    ts->handshake_owner            = owner;
    ts->handshake_ready            = handshake_ready;
    ts->handshake_takeover_enabled = true;
    return true;
}

bool tlsclientTunnelIsHandshakeCompleted(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    return ls->handshake_completed;
}

bool tlsclientTunnelGetHandshakeBinding(tunnel_t *t, line_t *l, tlsclient_handshake_binding_t *binding)
{
    assert(t != NULL && l != NULL && binding != NULL);

    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (! ls->handshake_completed || ! ls->outer_client_random_captured || ls->ssl == NULL || ls->resources_released ||
        ls->takeover_phase == kTlsClientTakeoverPassthrough)
    {
        return false;
    }

    tlsclient_handshake_binding_t result  = {0};
    const SSL_CIPHER             *cipher  = SSL_get_current_cipher(ls->ssl);
    int                           version = SSL_version(ls->ssl);

    if (cipher == NULL || version <= 0 || version > UINT16_MAX ||
        SSL_get_server_random(ls->ssl, result.server_random, sizeof(result.server_random)) !=
            sizeof(result.server_random))
    {
        memoryZero(&result, sizeof(result));
        return false;
    }

    memoryCopy(result.client_random, ls->outer_client_random, sizeof(result.client_random));
    result.tls_version  = (uint16_t) version;
    result.cipher_suite = SSL_CIPHER_get_protocol_id(cipher);
    if (result.cipher_suite == 0)
    {
        memoryZero(&result, sizeof(result));
        return false;
    }

    if (result.tls_version == TLS1_2_VERSION)
    {
        result.next_read_sequence    = SSL_get_read_sequence(ls->ssl);
        result.next_write_sequence   = SSL_get_write_sequence(ls->ssl);
        result.tls12_sequences_valid = true;
    }

    *binding = result;
    memoryZero(&result, sizeof(result));
    return true;
}

bool tlsclientTunnelDeinitAfterHandshake(tunnel_t *t, line_t *l, sbuf_t **pending_raw)
{
    tlsclient_tstate_t *ts = tunnelGetState(t);
    tlsclient_lstate_t *ls = lineGetState(l, t);

    if (pending_raw != NULL)
    {
        *pending_raw = NULL;
    }

    if (ts->handshake_takeover_enabled && ls->handshake_completed &&
        ls->takeover_phase == kTlsClientTakeoverPassthrough)
    {
        return true;
    }

    if (! ts->handshake_takeover_enabled || ! ls->handshake_completed || ls->ssl == NULL || ls->resources_released)
    {
        return false;
    }

    if (SSL_version(ls->ssl) == TLS1_3_VERSION || ls->takeover_phase != kTlsClientTakeoverHandshake ||
        ! tlsclientSslReadBoundaryIsClean(ls) || BIO_ctrl_pending(ls->wbio) != 0 ||
        ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
    {
        return false;
    }

    if (! bufferstreamIsEmpty(&ls->takeover_stream) && pending_raw != NULL)
    {
        *pending_raw = bufferstreamFullRead(&ls->takeover_stream);
    }
    tlsclientLinestateRelease(ls);
    ls->takeover_phase = kTlsClientTakeoverPassthrough;

    return true;
}

bool tlsclientTunnelBeginTakeoverDrain(tunnel_t *t, line_t *l, sbuf_t **pending_raw)
{
    assert(t != NULL && l != NULL && pending_raw != NULL);
    *pending_raw = NULL;

    tlsclient_tstate_t *ts = tunnelGetState(t);
    tlsclient_lstate_t *ls = lineGetState(l, t);

    if (! ts->handshake_takeover_enabled || ! ls->handshake_completed || ls->ssl == NULL || ls->resources_released ||
        ls->takeover_phase != kTlsClientTakeoverHandshake || SSL_version(ls->ssl) != TLS1_3_VERSION ||
        ! tlsclientSslReadBoundaryIsClean(ls) || BIO_ctrl_pending(ls->wbio) != 0 ||
        ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
    {
        return false;
    }

    /* Mark the raw-output phase before returning bytes to a re-entrant owner. */
    ls->takeover_phase = kTlsClientTakeoverDrain;
    if (! bufferstreamIsEmpty(&ls->takeover_stream))
    {
        *pending_raw = bufferstreamFullRead(&ls->takeover_stream);
    }
    return true;
}

static tlsclient_post_handshake_result_t tlsclientPostHandshakeClose(tunnel_t *t, line_t *l, bool fatal)
{
    tlsclientCloseLineBidirectional(t, l);
    return fatal ? kTlsClientPostHandshakeFatal : kTlsClientPostHandshakeClose;
}

static bool tlsclientPostHandshakeConsumeStateIsLive(const tlsclient_lstate_t *ls)
{
    assert(ls != NULL);
    return ls->post_handshake_consume_in_progress && ! ls->resources_released &&
           ls->takeover_phase == kTlsClientTakeoverDrain && ls->ssl != NULL && ls->rbio != NULL && ls->wbio != NULL;
}

tlsclient_post_handshake_result_t tlsclientTunnelConsumePostHandshakeRecord(tunnel_t *t, line_t *l, sbuf_t *record)
{
    assert(t != NULL && l != NULL && record != NULL);

    if (! lineIsAlive(l))
    {
        reuseBuffer(record);
        return kTlsClientPostHandshakeFatal;
    }

    lineRef(l);
    tlsclient_tstate_t *ts = tunnelGetState(t);
    tlsclient_lstate_t *ls = lineGetState(l, t);

    if (! ts->handshake_takeover_enabled || ! ls->handshake_completed || ls->resources_released ||
        ls->post_handshake_consume_in_progress || ls->takeover_phase != kTlsClientTakeoverDrain || ls->ssl == NULL ||
        SSL_version(ls->ssl) != TLS1_3_VERSION || ! tlsclientSslReadBoundaryIsClean(ls) ||
        ! tlsclientRawRecordIsComplete(record))
    {
        lineReuseBuffer(l, record);
        lineUnref(l);
        return tlsclientPostHandshakeClose(t, l, true);
    }

    ls->post_handshake_consume_in_progress = true;

    if (UNLIKELY(! tlsclientFeedCiphertext(ls, record)))
    {
        ls->post_handshake_consume_in_progress = false;
        lineUnref(l);
        return tlsclientPostHandshakeClose(t, l, true);
    }

    sbuf_t *discard_buf = bufferpoolGetLargeBuffer(lineGetBufferPool(l));
    int     avail       = (int) sbufGetWritableCapacity(discard_buf);

    while (true)
    {
        int n = SSL_read(ls->ssl, sbufGetMutablePtr(discard_buf), avail);
        if (n > 0)
        {
            if (! tlsclientFlushSslOutput(t, l, ls))
            {
                reuseBuffer(discard_buf);
                if (! lineIsAlive(l))
                {
                    lineUnref(l);
                    return kTlsClientPostHandshakeFatal;
                }

                ls = lineGetState(l, t);
                if (! tlsclientPostHandshakeConsumeStateIsLive(ls))
                {
                    lineUnref(l);
                    return kTlsClientPostHandshakeFatal;
                }
                ls->post_handshake_consume_in_progress = false;
                lineUnref(l);
                return tlsclientPostHandshakeClose(t, l, true);
            }

            ls = lineGetState(l, t);
            if (! tlsclientPostHandshakeConsumeStateIsLive(ls))
            {
                reuseBuffer(discard_buf);
                lineUnref(l);
                return kTlsClientPostHandshakeFatal;
            }
            continue;
        }

        int ssl_error = SSL_get_error(ls->ssl, n);
        if (ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE)
        {
            if (! tlsclientFlushPostHandshakeProtocolOutput(t, l, ls))
            {
                reuseBuffer(discard_buf);
                if (! lineIsAlive(l))
                {
                    lineUnref(l);
                    return kTlsClientPostHandshakeFatal;
                }

                ls = lineGetState(l, t);
                if (! tlsclientPostHandshakeConsumeStateIsLive(ls))
                {
                    lineUnref(l);
                    return kTlsClientPostHandshakeFatal;
                }
                ls->post_handshake_consume_in_progress = false;
                lineUnref(l);
                return tlsclientPostHandshakeClose(t, l, true);
            }

            ls = lineGetState(l, t);
            if (! tlsclientPostHandshakeConsumeStateIsLive(ls))
            {
                reuseBuffer(discard_buf);
                lineUnref(l);
                return kTlsClientPostHandshakeFatal;
            }

            if (ssl_error == SSL_ERROR_WANT_WRITE)
            {
                continue;
            }

            bool clean = tlsclientSslReadBoundaryIsClean(ls);
            reuseBuffer(discard_buf);
            ls->post_handshake_consume_in_progress = false;
            if (! clean)
            {
                lineUnref(l);
                return tlsclientPostHandshakeClose(t, l, true);
            }
            lineUnref(l);
            return kTlsClientPostHandshakeNeedMore;
        }

        const bool clean_close = ssl_error == SSL_ERROR_ZERO_RETURN;
        if (! clean_close)
            tlsclientLogReadFailure(ssl_error);
        reuseBuffer(discard_buf);
        ls->post_handshake_consume_in_progress = false;
        lineUnref(l);
        return tlsclientPostHandshakeClose(t, l, ! clean_close);
    }
}

bool tlsclientTunnelCompleteTakeover(tunnel_t *t, line_t *l)
{
    assert(t != NULL && l != NULL);

    tlsclient_tstate_t *ts = tunnelGetState(t);
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (! ts->handshake_takeover_enabled || ! ls->handshake_completed || ls->resources_released ||
        ls->post_handshake_consume_in_progress || ls->takeover_phase != kTlsClientTakeoverDrain ||
        ! bufferstreamIsEmpty(&ls->takeover_stream) || ls->ssl == NULL || SSL_version(ls->ssl) != TLS1_3_VERSION ||
        ! tlsclientSslReadBoundaryIsClean(ls) || BIO_ctrl_pending(ls->wbio) != 0 ||
        ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
    {
        return false;
    }

    tlsclientLinestateRelease(ls);
    ls->takeover_phase = kTlsClientTakeoverPassthrough;
    return true;
}
