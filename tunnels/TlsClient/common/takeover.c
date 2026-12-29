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

bool tlsclientTakeoverTryReadRecord(stream_input_t *stream, sbuf_t **record, bool *invalid)
{
    assert(stream != NULL && record != NULL && invalid != NULL);
    *record  = NULL;
    *invalid = false;

    if (streamAvailable(stream) < kTlsClientRecordHeaderSize)
    {
        return false;
    }

    const uint8_t *header = streamPeek(stream, kTlsClientRecordHeaderSize);
    if (! header)
        return false;

    size_t record_len = 0;
    if (! tlsclientRecordHeader(header, &record_len))
    {
        *invalid = true;
        return false;
    }

    if (streamAvailable(stream) < record_len)
    {
        return false;
    }

    *record = streamTakeBytes(stream, record_len);
    return *record != NULL;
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

    return tlsclientFlushSslOutput(t, l, ls, true);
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
    t->required_input_downstream   = kTlsClientRecordHeaderSize + kTlsClientMaxRecordBody;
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

/* Only the handshake-ready callback can have an unread tail. It runs
 * inside this TLS slot, before a later wire arrival can enter. */
static bool takeHandshakeTail(tunnel_t *t, line_t *l, sbuf_t **pending_raw)
{
    const size_t bytes = tunnelInputBytes(t, l, false);
    if (! bytes)
        return true;
    stream_input_t *stream = inputStream(tunnelInput(t, l, false));
    if (! pending_raw)
    {
        streamConsume(stream, bytes);
        return true;
    }
    *pending_raw = streamTakeBytes(stream, bytes);
    return *pending_raw != NULL;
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

    if (! takeHandshakeTail(t, l, pending_raw))
        return false;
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
    return takeHandshakeTail(t, l, pending_raw);
}

void tlsclientTunnelRejectTakeover(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->handshake_completed && ls->handshake_ready_sent);
    ls->takeover_phase = kTlsClientTakeoverRejected;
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

    buffer_pool_t *pool = lineGetBufferPool(l);
    if (! lineCanStartWork(l, t))
    {
        bufferpoolReuseBuffer(pool, record);
        return kTlsClientPostHandshakeFatal;
    }
    tlsclient_tstate_t *ts = tunnelGetState(t);
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (! ts->handshake_takeover_enabled || ! ls->handshake_completed || ls->resources_released ||
        ls->post_handshake_consume_in_progress || ls->takeover_phase != kTlsClientTakeoverDrain || ls->ssl == NULL ||
        SSL_version(ls->ssl) != TLS1_3_VERSION || ! tlsclientSslReadBoundaryIsClean(ls) ||
        ! tlsclientRawRecordIsComplete(record))
    {
        bufferpoolReuseBuffer(pool, record);
        return kTlsClientPostHandshakeFatal;
    }

    if (! tlsclientFeedCiphertext(ls, record))
        return kTlsClientPostHandshakeFatal;

    /* The takeover owner can drive this outside the TLS callback. The
     * engine can detach even if an observer keeps the line allocated. */
    lineRef(l);
    ls->post_handshake_consume_in_progress    = true;
    sbuf_t                           *scratch = bufferpoolGetLargeBuffer(pool);
    const int                         avail   = (int) sbufGetWritableCapacity(scratch);
    tlsclient_post_handshake_result_t result  = kTlsClientPostHandshakeFatal;
    for (;;)
    {
        int n     = SSL_read(ls->ssl, sbufGetMutablePtr(scratch), avail);
        int error = n > 0 ? SSL_ERROR_NONE : SSL_get_error(ls->ssl, n);
        if (error != SSL_ERROR_NONE && error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
        {
            if (error == SSL_ERROR_ZERO_RETURN)
                result = kTlsClientPostHandshakeClose;
            else
                tlsclientLogReadFailure(error);
            break;
        }
        bool flushed =
            n > 0 ? tlsclientFlushSslOutput(t, l, ls, true) : tlsclientFlushPostHandshakeProtocolOutput(t, l, ls);
        if (! lineCanStartWork(l, t) || ! tlsclientPostHandshakeConsumeStateIsLive(ls))
            goto done;
        if (! flushed)
            break;
        if (error == SSL_ERROR_WANT_READ)
        {
            if (tlsclientSslReadBoundaryIsClean(ls))
                result = kTlsClientPostHandshakeNeedMore;
            break;
        }
    }
    ls->post_handshake_consume_in_progress = false;
done:
    bufferpoolReuseBuffer(pool, scratch);
    lineUnref(l);
    return result;
}

bool tlsclientTunnelCompleteTakeover(tunnel_t *t, line_t *l)
{
    assert(t != NULL && l != NULL);

    tlsclient_tstate_t *ts = tunnelGetState(t);
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (! ts->handshake_takeover_enabled || ! ls->handshake_completed || ls->resources_released ||
        ls->post_handshake_consume_in_progress || ls->takeover_phase != kTlsClientTakeoverDrain ||
        tunnelInputHasItem(t, l, false) || ls->ssl == NULL || SSL_version(ls->ssl) != TLS1_3_VERSION ||
        ! tlsclientSslReadBoundaryIsClean(ls) || BIO_ctrl_pending(ls->wbio) != 0 ||
        ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
    {
        return false;
    }

    tlsclientLinestateRelease(ls);
    ls->takeover_phase = kTlsClientTakeoverPassthrough;
    return true;
}
