#include "structure.h"

#include "loggers/network_logger.h"

void encryptionserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    encryptionserver_lstate_t       *ls            = lineGetState(l, t);
    const encryptionserver_tstate_t *ts            = tunnelGetState(t);
    const uint32_t                   plaintext_len = sbufGetLength(buf);

    if (ls->datagram ? plaintext_len > ts->max_frame_payload : plaintext_len == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->pending_encode != NULL)
    {
        if (! bufferqueueTryPushBack(ls->pending_encode, &buf))
        {
            LOGW("EncryptionServer: nested plaintext backlog limit exceeded, closing line");
            lineReuseBuffer(l, buf);
            encryptionserverCloseLineBidirectional(t, l);
        }
        return;
    }

    if (plaintext_len > ts->max_frame_payload)
    {
        buffer_pool_t            *pool = lineGetBufferPool(l);
        encryption_stream_batch_t batch;
        encryptionStreamBatchInit(&batch, buf);
        ls->pending_encode = &batch.pending;
        sbuf_t *frame_buf;
        while ((frame_buf = encryptionStreamBatchTake(&batch, pool, ts->max_frame_payload)) != NULL)
        {
            if (encryptionEncodeFrame(ts->algorithm, ts->key, &frame_buf) != kWCryptoOk)
            {
                LOGW("EncryptionServer: failed to encrypt payload chunk, closing line");
                bufferpoolReuseBuffer(pool, frame_buf);
                ls->pending_encode = NULL;
                encryptionStreamBatchDestroy(&batch, pool);
                encryptionserverCloseLineBidirectional(t, l);
                return;
            }

            if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, frame_buf) ||
                ls->pending_encode != &batch.pending)
            {
                encryptionStreamBatchDestroy(&batch, pool);
                return;
            }
        }

        ls->pending_encode = NULL;
        encryptionStreamBatchDestroy(&batch, pool);
        return;
    }

    if (encryptionEncodeFrame(ts->algorithm, ts->key, &buf) != kWCryptoOk)
    {
        LOGW("EncryptionServer: failed to encrypt payload, closing line");
        lineReuseBuffer(l, buf);
        encryptionserverCloseLineBidirectional(t, l);
        return;
    }

    tunnelPrevDownStreamPayload(t, l, buf);
}
