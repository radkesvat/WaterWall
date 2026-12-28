#include "transport.h"
#include "tunnel_stream.h"

#include "loggers/network_logger.h"

enum
{
    kHttpClientWebSocketHeaderMaxLen = 14,
    kWebSocketOpcodeBinary           = 0x2,
    kWebSocketOpcodeClose            = 0x8,
    kWebSocketOpcodePong             = 0xA
};

/* Client frames are always masked. */
static size_t httpclientBuildWebSocketHeader(uint8_t header[kHttpClientWebSocketHeaderMaxLen], uint8_t opcode,
                                             uint64_t payload_len, const uint8_t mask_key[4])
{
    size_t off    = 0;
    header[off++] = (uint8_t) (0x80U | (opcode & 0x0FU));

    const uint8_t len_byte = 0x80U;
    if (payload_len <= 125U)
    {
        header[off++] = (uint8_t) (len_byte | (uint8_t) payload_len);
    }
    else if (payload_len <= 0xFFFFU)
    {
        header[off++] = (uint8_t) (len_byte | 126U);
        header[off++] = (uint8_t) ((payload_len >> 8) & 0xFFU);
        header[off++] = (uint8_t) (payload_len & 0xFFU);
    }
    else
    {
        header[off++] = (uint8_t) (len_byte | 127U);
        for (int shift = 56; shift >= 0; shift -= 8)
        {
            header[off++] = (uint8_t) ((payload_len >> shift) & 0xFFU);
        }
    }

    memoryCopy(header + off, mask_key, 4);
    off += 4;

    return off;
}

static void httpclientMaskWebSocketPayload(sbuf_t *payload, const uint8_t mask_key[4])
{
    assert(payload != NULL && mask_key != NULL);

    uint8_t *ptr = sbufGetMutablePtr(payload);
    uint32_t len = sbufGetLength(payload);
    for (uint32_t i = 0; i < len; ++i)
    {
        ptr[i] ^= mask_key[i & 3U];
    }
}

/* Transfer each frame as one buffer so a nested send cannot split its header
 * from the body. The decoder represents an empty control payload as NULL. */
static bool httpclientSendWebSocketFrame(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *payload,
                                         uint8_t opcode)
{
    static_assert((unsigned) kHttpClientWebSocketHeaderMaxLen <= kHttpClientRequiredPaddingLeft,
                  "WebSocket header exceeds HttpClient padding");
    const uint32_t payload_len = payload == NULL ? 0 : sbufGetLength(payload);
    uint8_t        header[kHttpClientWebSocketHeaderMaxLen];
    uint8_t        mask_key[4];
    getRandomBytes(mask_key, sizeof(mask_key));
    const size_t header_len = httpclientBuildWebSocketHeader(header, opcode, payload_len, mask_key);

    if (payload == NULL || sbufGetHeadroom(payload) < header_len)
    {
        buffer_pool_t *pool    = lineGetBufferPool(l);
        const uint16_t padding = max(bufferpoolGetLargeBufferPadding(pool), kHttpClientRequiredPaddingLeft);
        sbuf_t        *padded  = bufferpoolTryGetBestFit(pool, payload_len, padding);
        if (padded == NULL)
        {
            assert(payload != NULL);
            bufferpoolReuseBuffer(pool, payload);
            return false;
        }
        if (payload != NULL)
        {
            sbufSetLength(padded, payload_len);
            sbufWriteLarge(padded, sbufGetRawPtr(payload), payload_len);
            bufferpoolReuseBuffer(pool, payload);
        }
        payload = padded;
    }

    httpclientMaskWebSocketPayload(payload, mask_key);
    sbufShiftLeft(payload, header_len);
    sbufWrite(payload, header, header_len);
    if (opcode == kWebSocketOpcodeClose && ls->runtime_proto == kHttpClientRuntimeHttp2)
    {
        /* Credit may end exactly at the last masked Close byte. */
        ls->fin_sent = true;
        return httpclientTransportSendHttp2DataFrame(t, l, ls, payload, true);
    }
    if (ls->runtime_proto == kHttpClientRuntimeHttp2)
        return httpclientSendRawUp(t, l, ls, payload);
    /* Preserve the frame and mask across bounded stream handoffs.
     * Submit its whole body before a reply can enter this slot. */
    do
    {
        if (! httpclientSendRawUp(t, l, ls, tunnelTakeStreamPiece(l, &payload)))
        {
            if (payload)
                lineReuseBuffer(l, payload);
            return false;
        }
    } while (payload);
    return true;
}

bool httpclientTransportSendWebSocketData(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *payload)
{
    return httpclientSendWebSocketFrame(t, l, ls, payload, kWebSocketOpcodeBinary);
}

bool httpclientTransportSendWebSocketClose(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->websocket_close_sent)
    {
        return true;
    }

    ls->websocket_close_sent = true;
    if (httpclientVerboseEnabled(t))
    {
        LOGD("HttpClient: sending websocket close frame");
    }
    return httpclientSendWebSocketFrame(t, l, ls, NULL, kWebSocketOpcodeClose);
}

bool httpclientTransportDrainWebSocketDown(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    while (! ls->websocket_close_received)
    {
        sbuf_t                       *payload = NULL;
        const http_websocket_result_t result  = httpReceiveWebSocketStep(
            &ls->receive,
            &ls->websocket_decoder,
            ls->runtime_proto == kHttpClientRuntimeHttp2 ? NULL : inputStream(tunnelInput(t, l, false)),
            httpclientDownstreamTargetLine(ls, l),
            false,
            &payload);
        if (result == kHttpWebSocketNeedMore || result == kHttpWebSocketYield)
            return true;
        if (result == kHttpWebSocketError)
        {
            LOGW("HttpClient: invalid websocket frame");
            return false;
        }
        if (result == kHttpWebSocketData)
        {
            if (! httpclientForwardDownstreamPayload(t, l, ls, payload))
                return false;
            continue;
        }
        const bool close = result == kHttpWebSocketClose;
        /* A resumed control frame can follow wire EOF or our own Close.
         * Neither allows another reply, even for a Ping. */
        const bool reply = ! ls->next_finished && ! ls->websocket_close_sent && (result == kHttpWebSocketPing || close);
        if (close)
        {
            /* Publish terminal state before the reply can reenter. */
            ls->websocket_close_received = true;
            ls->websocket_close_sent     = true;
            if (ls->runtime_proto == kHttpClientRuntimeHttp2)
            {
                bufferqueueDestroy(&ls->pending_up);
                httpReceiveWebSocketClear(&ls->receive, lineGetBufferPool(l));
                httpclientPeerClose(ls);
            }
        }
        if (reply)
        {
            if (! httpclientSendWebSocketFrame(t, l, ls, payload, close ? kWebSocketOpcodeClose : kWebSocketOpcodePong))
                return false;
        }
        else if (payload != NULL)
            lineReuseBuffer(l, payload);
        if (close)
            return true;
    }
    return true;
}
