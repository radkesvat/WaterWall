#include "transport.h"
#include "tunnel_stream.h"

#include "loggers/network_logger.h"

enum
{
    kWebSocketOpcodeBinary   = 0x2,
    kWebSocketOpcodeClose    = 0x8,
    kWebSocketOpcodePong     = 0xA,
    kWebSocketHeaderMaxBytes = 10
};

static size_t httpserverBuildWebSocketHeader(uint8_t header[kWebSocketHeaderMaxBytes], uint8_t opcode,
                                             uint64_t payload_len)
{
    size_t off    = 0;
    header[off++] = (uint8_t) (0x80U | (opcode & 0x0FU));

    if (payload_len <= 125U)
    {
        header[off++] = (uint8_t) payload_len;
    }
    else if (payload_len <= 0xFFFFU)
    {
        header[off++] = 126U;
        header[off++] = (uint8_t) ((payload_len >> 8) & 0xFFU);
        header[off++] = (uint8_t) (payload_len & 0xFFU);
    }
    else
    {
        header[off++] = 127U;
        for (int shift = 56; shift >= 0; shift -= 8)
        {
            header[off++] = (uint8_t) ((payload_len >> shift) & 0xFFU);
        }
    }

    return off;
}

static bool httpserverSendWebSocketControlFrame(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, uint8_t opcode,
                                                const void *payload, uint32_t payload_len)
{
    uint8_t header[kWebSocketHeaderMaxBytes];
    size_t  header_len = httpserverBuildWebSocketHeader(header, opcode, payload_len);

    /* Hand off the complete control frame before a callback can send data. */
    sbuf_t *buf = httpFrameBuffer(lineGetBufferPool(l), (uint32_t) header_len + payload_len);
    sbufAppendBytesInPlace(buf, header, header_len);
    if (payload_len != 0)
        sbufAppendBytesInPlace(buf, payload, payload_len);
    if (opcode == kWebSocketOpcodeClose && ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        /* Credit can end exactly at the last Close byte. End this provider
         * instead of requiring a subsequent empty DATA frame. */
        return httpserverTransportSendHttp2DataFrame(t, l, ls, buf, true);
    }
    return httpserverSendRawDown(t, l, ls, buf);
}

/* Keep one WebSocket frame across stream handoffs. Submit every piece
 * together so that no control frame can interrupt its body. */
static bool sendDataFrame(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *frame)
{
    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
        return httpserverSendRawDown(t, l, ls, frame);
    do
    {
        if (! httpserverSendRawDown(t, l, ls, tunnelTakeStreamPiece(l, &frame)))
        {
            if (frame)
                lineReuseBuffer(l, frame);
            return false;
        }
    } while (frame);
    return true;
}

bool httpserverTransportSendWebSocketData(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *payload)
{
    static_assert((unsigned) kWebSocketHeaderMaxBytes <= kHttpServerRequiredPaddingLeft,
                  "WebSocket header exceeds HttpServer padding");
    const size_t payload_len = sbufGetLength(payload);
    uint8_t      header[kWebSocketHeaderMaxBytes];
    size_t       header_len = httpserverBuildWebSocketHeader(header, kWebSocketOpcodeBinary, payload_len);

    if (sbufGetHeadroom(payload) >= header_len)
    {
        sbufShiftLeft(payload, header_len);
        sbufWrite(payload, header, header_len);
        return sendDataFrame(t, l, ls, payload);
    }

    /* A separate header callback could put a nested Pong or Close inside
     * this frame. Keep the entire frame together on the fallback path too. */
    buffer_pool_t *pool = lineGetBufferPool(l);
    sbuf_t        *frame =
        bufferpoolTryGetBestFit(pool, (uint64_t) payload_len + header_len, bufferpoolGetLargeBufferPadding(pool));
    if (frame == NULL)
    {
        bufferpoolReuseBuffer(pool, payload);
        return false;
    }
    sbufAppendBytesInPlace(frame, header, header_len);
    sbufAppendBytesInPlace(frame, sbufGetRawPtr(payload), payload_len);
    bufferpoolReuseBuffer(pool, payload);
    return sendDataFrame(t, l, ls, frame);
}

bool httpserverTransportSendWebSocketClose(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->websocket_close_sent)
    {
        return true;
    }

    ls->websocket_close_sent = true;
    if (httpserverVerboseEnabled(t))
    {
        LOGD("HttpServer: sending websocket close frame");
    }
    return httpserverSendWebSocketControlFrame(t, l, ls, kWebSocketOpcodeClose, NULL, 0);
}

bool httpserverTransportDrainWebSocketUp(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    while (! ls->websocket_close_received)
    {
        if (ls->next_finished && ! ls->receive.websocket_blocked)
        {
            if (ls->runtime_proto == kHttpServerRuntimeHttp2)
                httpReceiveWebSocketClear(&ls->receive, lineGetBufferPool(l));
            else
            {
                stream_input_t *wire = inputStream(tunnelInput(t, l, true));
                if (streamAvailable(wire))
                    streamConsume(wire, streamAvailable(wire));
            }
            return true;
        }
        sbuf_t                       *payload = NULL;
        const http_websocket_result_t result  = httpReceiveWebSocketStep(
            &ls->receive,
            &ls->websocket_decoder,
            ls->runtime_proto == kHttpServerRuntimeHttp2 ? NULL : inputStream(tunnelInput(t, l, true)),
            ls->next_finished ? NULL : l,
            true,
            &payload);
        if (result == kHttpWebSocketNeedMore || result == kHttpWebSocketYield)
            return true;
        if (result == kHttpWebSocketError)
        {
            LOGW("HttpServer: invalid websocket frame");
            return false;
        }
        if (result == kHttpWebSocketData)
        {
            if (! httpserverForwardUpstreamPayload(t, l, ls, payload))
                return false;
            continue;
        }
        const bool close = result == kHttpWebSocketClose;
        const bool reply = ! ls->prev_finished && ! ls->websocket_close_sent && (result == kHttpWebSocketPing || close);
        if (close)
        {
            /* Publish terminal state before the reply can reenter. */
            ls->websocket_close_received = true;
            ls->websocket_close_sent     = true;
            if (ls->runtime_proto == kHttpServerRuntimeHttp2)
            {
                /* The wire reader still needs credit for the Close reply. */
                httpReceiveWebSocketClear(&ls->receive, lineGetBufferPool(l));
                ls->next_finished = true;
                h2OutputDetachSource(&ls->h2_output);
                tunnelCloseSide(t, l, true);
                tunnelDiscardInput(t, l, false);
            }
        }
        buffer_pool_t *pool = lineGetBufferPool(l);
        bool           ok   = true;
        if (reply)
            ok = httpserverSendWebSocketControlFrame(t,
                                                     l,
                                                     ls,
                                                     close ? kWebSocketOpcodeClose : kWebSocketOpcodePong,
                                                     payload == NULL ? NULL : sbufGetRawPtr(payload),
                                                     payload == NULL ? 0 : sbufGetLength(payload));
        if (payload != NULL)
            bufferpoolReuseBuffer(pool, payload);
        if (! ok)
            return false;
        if (close)
            return true;
    }
    return true;
}
