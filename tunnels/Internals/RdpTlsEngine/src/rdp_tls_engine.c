#include "RdpTlsEngine/rdp_tls_engine.h"

#include <openssl/err.h>

static const char kBindingLabel[] = "EXPORTER-Channel-Binding";

bool rdptlsInit(rdp_tls_t *tls, SSL_CTX *ctx, buffer_pool_t *pool, bool server)
{
    memoryZero(tls, sizeof(*tls));
    BIO *rbio = tlsbufferbioNew(ctx, pool);
    BIO *wbio = tlsbufferbioNew(ctx, pool);
    SSL *ssl  = SSL_new(ctx);
    if (UNLIKELY(rbio == NULL || wbio == NULL || ssl == NULL))
    {
        if (ssl != NULL)
        {
            SSL_free(ssl);
        }
        if (rbio != NULL)
        {
            BIO_free(rbio);
        }
        if (wbio != NULL)
        {
            BIO_free(wbio);
        }
        return false;
    }
    if (server)
    {
        SSL_set_accept_state(ssl);
    }
    else
    {
        SSL_set_connect_state(ssl);
    }
    SSL_set_bio(ssl, rbio, wbio); /* SSL owns both BIOs from here */
    tls->ssl    = ssl;
    tls->server = server;
    return true;
}

void rdptlsDestroy(rdp_tls_t *tls)
{
    if (tls->ssl != NULL)
    {
        SSL_free(tls->ssl);
        tls->ssl = NULL;
    }
}

bool rdptlsFeed(rdp_tls_t *tls, sbuf_t *buf)
{
    return tlsbufferbioFeed(SSL_get_rbio(tls->ssl), buf);
}

rdp_tls_handshake_t rdptlsHandshake(rdp_tls_t *tls)
{
    const int n = SSL_do_handshake(tls->ssl);
    if (n == 1)
    {
        return kRdpTlsHandshakeDone;
    }
    const int error = SSL_get_error(tls->ssl, n);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
    {
        return kRdpTlsHandshakeWantMore;
    }
    return kRdpTlsHandshakeFailed;
}

/* In place: merges contiguous plaintext TLS 1.2 handshake records at the start of buf (headers only are
 * removed, so the buffer shrinks and nothing is allocated). Only complete records are merged; the merged
 * payload never exceeds the 16384-byte record limit. */
static void groupPlainHandshakeRecords(sbuf_t *buf)
{
    uint8_t *p   = sbufGetMutablePtr(buf);
    size_t   len = sbufGetLength(buf);
    if (len < 5 || p[0] != 0x16 || p[1] != 0x03 || p[2] != 0x03)
    {
        return;
    }
    size_t merged = ((size_t) p[3] << 8) | p[4];
    if (5 + merged > len)
    {
        return;
    }
    size_t end = 5 + merged;
    while (end + 5 <= len && p[end] == 0x16 && p[end + 1] == 0x03 && p[end + 2] == 0x03)
    {
        const size_t n = ((size_t) p[end + 3] << 8) | p[end + 4];
        if (end + 5 + n > len || merged + n > 16384)
        {
            break;
        }
        memoryMove(p + end, p + end + 5, len - end - 5);
        len -= 5;
        merged += n;
        end += n;
    }
    p[3] = (uint8_t) (merged >> 8);
    p[4] = (uint8_t) merged;
    sbufSetLength(buf, len);
}

sbuf_t *rdptlsTakeOutput(rdp_tls_t *tls)
{
    sbuf_t *out = tlsbufferbioTake(SSL_get_wbio(tls->ssl));
    if (out != NULL && tls->server && ! tls->flight_taken && sbufGetLength(out) > 0)
    {
        tls->flight_taken = true;
        if (! SSL_is_init_finished(tls->ssl) && SSL_version(tls->ssl) == TLS1_2_VERSION)
        {
            groupPlainHandshakeRecords(out);
        }
    }
    return out;
}

rdp_tls_read_t rdptlsRead(rdp_tls_t *tls, uint8_t *out, size_t capacity, size_t *length)
{
    *length = 0;
    const int n = SSL_read(tls->ssl, out, (int) capacity);
    if (n > 0)
    {
        *length = (size_t) n;
        return kRdpTlsReadData;
    }
    const int error = SSL_get_error(tls->ssl, n);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
    {
        return kRdpTlsReadIdle;
    }
    if (error == SSL_ERROR_ZERO_RETURN)
    {
        return kRdpTlsReadClosed;
    }
    return kRdpTlsReadFailed;
}

bool rdptlsWrite(rdp_tls_t *tls, const uint8_t *data, size_t length)
{
    while (length > 0)
    {
        const int want    = length > (size_t) INT_MAX ? INT_MAX : (int) length;
        const int written = SSL_write(tls->ssl, data, want);
        if (UNLIKELY(written <= 0))
        {
            return false;
        }
        data += written;
        length -= (size_t) written;
    }
    return true;
}

rdp_tls_write_t rdptlsWriteRecord(rdp_tls_t *tls, const uint8_t *data, size_t length)
{
    if (length == 0 || length > 16384)
    {
        return kRdpTlsWriteFailed;
    }
    const int written = SSL_write(tls->ssl, data, (int) length);
    if (written == (int) length)
    {
        return kRdpTlsWriteOk;
    }
    if (written <= 0)
    {
        const int error = SSL_get_error(tls->ssl, written);
        if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
        {
            return kRdpTlsWriteRetry;
        }
    }
    return kRdpTlsWriteFailed;
}

void rdptlsShutdown(rdp_tls_t *tls)
{
    discard SSL_shutdown(tls->ssl);
}

rdp_tls_binding_t rdptlsBinding(rdp_tls_t *tls, uint8_t out[32])
{
    SSL *ssl = tls->ssl;
    if (! SSL_is_init_finished(ssl))
    {
        return kRdpTlsBindingNotCompleted;
    }
    const int version = SSL_version(ssl);
    if (version != TLS1_3_VERSION)
    {
        if (version != TLS1_2_VERSION)
        {
            return kRdpTlsBindingVersion;
        }
        if (SSL_get_extms_support(ssl) != 1)
        {
            return kRdpTlsBindingNoExtMaster;
        }
    }
    if (SSL_session_reused(ssl))
    {
        return kRdpTlsBindingResumed;
    }
    /* use_context = 1 with an empty context: RFC 9266 requires the context to be present and empty */
    if (SSL_export_keying_material(
            ssl, out, 32, kBindingLabel, sizeof(kBindingLabel) - 1, (const unsigned char *) "", 0, 1) != 1)
    {
        return kRdpTlsBindingExportFailed;
    }
    return kRdpTlsBindingOk;
}

const char *rdptlsErrorText(void)
{
    static thread_local char text[160];
    const unsigned long         code = ERR_peek_last_error();
    if (code == 0)
    {
        return "no provider error queued";
    }
    ERR_error_string_n(code, text, sizeof(text));
    ERR_clear_error();
    return text;
}

size_t rdptlsRetained(const rdp_tls_t *tls)
{
    if (tls->ssl == NULL)
    {
        return 0;
    }
    return (size_t) BIO_ctrl_pending(SSL_get_rbio(tls->ssl)) + (size_t) BIO_ctrl_pending(SSL_get_wbio(tls->ssl));
}
