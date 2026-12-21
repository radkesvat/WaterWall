#include "MuxCommon/mux_wire.h"
#include "loggers/network_logger.h"

void muxLogRejectedReactiveHeader(const char *role, const char *node_label, const splice_stream_t *stream,
                                  mux_length_t length)
{
    // Credit magic is already invalid as a Reactive frame length. Identify
    // the mismatch only on that error path, without consuming any input.
    const uint8_t *header = splicestreamPeekHeader(stream);
    assert(header && length > kMuxMaxDataFrameLength);
    if (memoryEqual(header, MUX_CREDIT_MAGIC, kMuxFrameLength))
        LOGW("%s: Reactive Mux received Credit Mux preface. Both endpoints must select matching flow-control (node=%s)",
             role,
             node_label);
    else
        LOGW("%s: invalid frame payload length %u (maximum %u)",
             role,
             (unsigned) length,
             (unsigned) kMuxMaxDataFrameLength);
}

void muxSetMuxFrameHeader(mux_wire_header_t *frame, mux_length_t length, mux_cid_t cid, uint8_t flag)
{
    assert(length <= kMuxMaxDataFrameLength);
    *frame = (mux_wire_header_t) {.bytes = {(uint8_t) (length >> 16),
                                            (uint8_t) (length >> 8),
                                            (uint8_t) length,
                                            flag,
                                            (uint8_t) (cid >> 24),
                                            (uint8_t) (cid >> 16),
                                            (uint8_t) (cid >> 8),
                                            (uint8_t) cid}};
}

void muxDecodeFrameHeader(const void *wire, mux_frame_t *frame)
{
    const uint8_t *bytes = wire;
    *frame               = (mux_frame_t) {.length = ((uint32_t) bytes[0] << 16) | ((uint32_t) bytes[1] << 8) | bytes[2],
                                          .flags  = bytes[3],
                                          .cid    = ((uint32_t) bytes[4] << 24) | ((uint32_t) bytes[5] << 16) |
                                                 ((uint32_t) bytes[6] << 8) | bytes[7]};
}

void muxMakeMuxFrame(sbuf_t *buf, mux_cid_t cid, uint8_t flag)
{
    assert(sbufGetLength(buf) <= kMuxMaxDataFrameLength);

    mux_wire_header_t frame;
    muxSetMuxFrameHeader(&frame, sbufGetLength(buf), cid, flag);
    sbufShiftLeft(buf, kMuxFrameLength);
    sbufWrite(buf, &frame, kMuxFrameLength);
}

void muxMakeMuxOpenDataFrames(sbuf_t *buf, mux_cid_t cid)
{
    uint32_t payload_length = sbufGetLength(buf);
    assert(payload_length <= kMuxMaxDataFrameLength);

    mux_wire_header_t open_frame;
    mux_wire_header_t data_frame;
    muxSetMuxFrameHeader(&open_frame, 0, cid, kMuxFlagOpen);
    muxSetMuxFrameHeader(&data_frame, payload_length, cid, kMuxFlagData);

    sbufShiftLeft(buf, kMuxFrameLength * 2);
    sbufWrite(buf, &open_frame, kMuxFrameLength);
    memoryCopy(sbufGetMutablePtr(buf) + kMuxFrameLength, &data_frame, kMuxFrameLength);
}

void muxMakeMuxOpenCloseFrames(sbuf_t *buf, mux_cid_t cid)
{
    mux_wire_header_t open_frame;
    mux_wire_header_t close_frame;
    muxSetMuxFrameHeader(&open_frame, 0, cid, kMuxFlagOpen);
    muxSetMuxFrameHeader(&close_frame, 0, cid, kMuxFlagClose);

    sbufShiftLeft(buf, kMuxFrameLength * 2);
    sbufWrite(buf, &open_frame, kMuxFrameLength);
    memoryCopy(sbufGetMutablePtr(buf) + kMuxFrameLength, &close_frame, kMuxFrameLength);
}

sbuf_t *muxEncodeDataFrame(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid, bool prepend_open)
{
    assert(sbufGetLength(input) <= kMuxMaxDataFrameLength);
    const uint16_t header = prepend_open ? 2 * kMuxFrameLength : kMuxFrameLength;
    if (UNLIKELY(sbufGetHeadroom(input) < header))
        input = sbufEnsureHeadroom(pool, input, header);
    if (prepend_open)
        muxMakeMuxOpenDataFrames(input, cid);
    else
        muxMakeMuxFrame(input, cid, kMuxFlagData);
    return input;
}

void muxRequirePadding(tunnel_t *t, bool prepend_open)
{
    const node_t  *node   = tunnelGetNode(t);
    const uint16_t header = prepend_open ? 2 * kMuxFrameLength : kMuxFrameLength;
    if (UNLIKELY(node && node->required_padding_left < header))
    {
        LOGF("Mux: missing %u-byte frame header allowance", (unsigned) header);
        abortProgramNow(1);
    }
}

sbuf_t *muxControlFrame(tunnel_t *t, line_t *carrier, mux_cid_t cid, uint8_t flag, bool prepend_open)
{
    muxRequirePadding(t, prepend_open);
    buffer_pool_t *pool    = lineGetBufferPool(carrier);
    const uint16_t header  = prepend_open ? 2 * kMuxFrameLength : kMuxFrameLength;
    const uint16_t padding = max(bufferpoolGetLargeBufferPadding(pool), header);
    sbuf_t        *buf     = bufferpoolGetBestFit(pool, 0, padding);
    if (prepend_open)
    {
        assert(flag == kMuxFlagClose);
        muxMakeMuxOpenCloseFrames(buf, cid);
    }
    else
        muxMakeMuxFrame(buf, cid, flag);
    return buf;
}

mux_peek_result_t muxPeekFrameHeader(const splice_stream_t *stream, mux_frame_t *frame)
{
    const uint8_t *header = splicestreamPeekHeader(stream);
    if (header == NULL)
        return kMuxPeekNeedMore;
    muxDecodeFrameHeader(header, frame);
    if (UNLIKELY(frame->length > kMuxMaxDataFrameLength))
        return kMuxPeekInvalidLength;
    return kMuxPeekReady;
}

sbuf_t *muxReadFrameBody(splice_stream_t *stream, const mux_frame_t *frame, bool prefer_splice)
{
    if (prefer_splice)
        return splicestreamMoveFrame(
            stream, frame->length ? bufferpoolGetSpliceBuffer(stream->pool) : NULL, frame->length);
    sbuf_t *dest = bufferpoolGetBestFit(stream->pool, frame->length, bufferpoolGetLargeBufferPadding(stream->pool));
    splicestreamMoveFrameToOrdinary(stream, dest, frame->length);
    return dest;
}
