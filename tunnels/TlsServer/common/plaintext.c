#include "structure.h"

#include "loggers/network_logger.h"

bool tlsserverEncryptAndSendApplicationData(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, sbuf_t *buf)
{
    int len = (int) sbufGetLength(buf);
    if (ls->verbose)
    {
        LOGD("TlsServer: worker %u encrypting %d cleartext bytes for downstream", (unsigned int) lineGetWID(l), len);
    }

    while (len > 0)
    {
        ls->shaping_writing_application = true;
        int n                           = SSL_write(ls->ssl, sbufGetRawPtr(buf), len);
        ls->shaping_writing_application = false;
        enum sslstatus status           = getSslStatus(ls->ssl, n);

        if (n > 0)
        {
            sbufShiftRight(buf, n);
            len -= n;

            if (! tlsserverFlushSslOutput(t, l, ls))
            {
                reuseBuffer(buf);
                return false;
            }
            if (ls->upstream_finished)
            {
                break;
            }
        }

        if (status == kSslstatusFail)
        {
            LOGW("TlsServer: SSL_write failed while encrypting cleartext payload");
            tlsserverPrintSSLError();
            reuseBuffer(buf);
            return false;
        }

        if (n < 0)
        {
            // WANT_READ/WANT_WRITE can never be satisfied inside this
            // synchronous mem-BIO loop; spinning here would hang the worker
            LOGW("TlsServer: SSL_write made no progress while encrypting cleartext payload");
            reuseBuffer(buf);
            return false;
        }

        if (n == 0)
        {
            if (ls->verbose)
            {
                LOGD("TlsServer: SSL_write produced no progress while encrypting cleartext payload");
            }
            break;
        }
    }

    lineReuseBuffer(l, buf);
    return true;
}

bool tlsserverFlushPendingDownQueue(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    size_t pending_count = bufferqueueGetEntryCount(&ls->pending_down);
    if (pending_count > 0 && ls->verbose)
    {
        LOGD("TlsServer: worker %u flushing %u queued downstream payload buffers after handshake",
             (unsigned int) lineGetWID(l),
             (unsigned int) pending_count);
    }

    while (bufferqueueGetEntryCount(&ls->pending_down) > 0)
    {
        if (ls->upstream_finished)
        {
            break;
        }
        sbuf_t *buf = bufferqueuePopFront(&ls->pending_down);
        if (! tlsserverEncryptAndSendApplicationData(t, l, ls, buf))
        {
            return false;
        }
    }

    return true;
}
