#include "structure.h"

#include "loggers/network_logger.h"

input_result_t encryptionserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    const encryptionserver_tstate_t *ts     = tunnelGetState(t);
    stream_input_t                  *stream = inputStream(input);
    if (stream == NULL && inputLength(input) > ts->max_frame_payload)
    {
        inputDrop(input);
        return kInputReady;
    }
    if (stream != NULL)
        streamDiscardEmpty(stream);

    assert(t->node->required_padding_left >= kEncryptionFramePrefixSize);
    while (inputHasItem(input))
    {
        sbuf_t *buf = inputLength(input) > ts->max_frame_payload ? streamTakeBytes(stream, ts->max_frame_payload)
                                                                 : inputTake(input);
        if (buf == NULL)
            return kInputReady;
        buf = sbufEnsureHeadroom(lineGetBufferPool(l), buf, kEncryptionFramePrefixSize);
        if (encryptionEncodeFrame(ts->algorithm, ts->key, &buf) != kWCryptoOk)
        {
            LOGW("EncryptionServer: failed to encrypt payload, closing line");
            lineReuseBuffer(l, buf);
            if (stream == NULL)
                tunnelCloseFrom(t, l);
            else
                tunnelFailLine(t, l);
            return kInputReady;
        }
        tunnelPrevDownstreamPayload(t, l, buf);
    }
    return kInputReady;
}
