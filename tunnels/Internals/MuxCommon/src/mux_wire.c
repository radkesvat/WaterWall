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
