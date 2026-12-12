#include "MuxCommon/credit/wire.h"

/* The preface and RELEASE body are whole multiples of the header cache.
 * Reuse it to gather small fields from ordinary buffers and private pipes
 * without allocating an additional payload buffer or changing stream mode. */
_Static_assert(sizeof(MUX_CREDIT_MAGIC) - 1 == kMuxFrameLength, "Credit Mux magic must occupy one header");
_Static_assert(kMuxCreditPrefaceLength == 3 * kMuxFrameLength, "Credit Mux preface must occupy three headers");
_Static_assert(kMuxReleaseLength == sizeof(mux_wire_header_t), "Mux RELEASE body must occupy one header");

void muxEncodeCreditPreface(void *wire, const mux_credit_params_t *limits)
{
    uint8_t *bytes = wire;
    memoryCopy(bytes, MUX_CREDIT_MAGIC, kMuxFrameLength);
    PUT_BE32(bytes + 8, limits->slots);
    PUT_BE32(bytes + 12, limits->floor);
    PUT_BE32(bytes + 16, limits->child);
    PUT_BE32(bytes + 20, limits->parent);
}

mux_peek_result_t muxReadCreditPreface(splice_stream_t *stream, mux_credit_params_t *limits)
{
    const uint8_t *bytes = splicestreamPeekHeader(stream);
    if (bytes == NULL)
        return kMuxPeekNeedMore;
    if (! memoryEqual(bytes, MUX_CREDIT_MAGIC, kMuxFrameLength))
        return kMuxPeekInvalidMagic;
    if (splicestreamLength(stream) < kMuxCreditPrefaceLength)
        return kMuxPeekNeedMore;

    splicestreamDiscardFrame(stream, 0);
    bytes         = splicestreamPeekHeader(stream);
    limits->slots = GET_BE32(bytes);
    limits->floor = GET_BE32(bytes + 4);
    splicestreamDiscardFrame(stream, 0);
    bytes          = splicestreamPeekHeader(stream);
    limits->child  = GET_BE32(bytes);
    limits->parent = GET_BE32(bytes + 4);
    splicestreamDiscardFrame(stream, 0);
    return kMuxPeekReady;
}

bool muxCreditFrameValid(const mux_frame_t *frame)
{
    if (frame->flags == kMuxFlagPing || frame->flags == kMuxFlagPong)
        return frame->length == 0; // Every token is valid, including zero.
    if (frame->cid == 0)
        return false;
    switch (frame->flags)
    {
    case kMuxFlagData:
        return frame->length <= kMuxMaxDataFrameLength;
    case kMuxFlagRelease:
        return frame->length == kMuxReleaseLength;
    case kMuxFlagOpen:
    case kMuxFlagClose:
    case kMuxFlagFlowPause:
    case kMuxFlagFlowResume:
    case kMuxFlagReset:
    case kMuxFlagDone:
        return frame->length == 0;
    default:
        return false;
    }
}

void muxEncodeRelease(void *body, uint64_t released)
{
    PUT_BE64(body, released);
}

bool muxReadCreditControl(splice_stream_t *stream, const mux_frame_t *frame, uint64_t *released)
{
    assert(muxCreditFrameValid(frame) && frame->flags != kMuxFlagData);
    assert(splicestreamPeekHeader(stream) != NULL);
    if (splicestreamBodyBytes(stream) < frame->length)
        return false;
    splicestreamDiscardFrame(stream, 0);
    if (frame->flags == kMuxFlagRelease)
    {
        *released = GET_BE64(splicestreamPeekHeader(stream));
        splicestreamDiscardFrame(stream, 0);
    }
    return true;
}
