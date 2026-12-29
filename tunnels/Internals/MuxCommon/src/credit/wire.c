#include "MuxCommon/credit/wire.h"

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

mux_peek_result_t muxInspectCreditPreface(const uint8_t *bytes, size_t length, mux_credit_params_t *limits)
{
    if (length < kMuxFrameLength)
        return kMuxPeekNeedMore;
    if (! memoryEqual(bytes, MUX_CREDIT_MAGIC, kMuxFrameLength))
        return kMuxPeekInvalidMagic;
    if (length < kMuxCreditPrefaceLength)
        return kMuxPeekNeedMore;
    limits->slots  = GET_BE32(bytes + 8);
    limits->floor  = GET_BE32(bytes + 12);
    limits->child  = GET_BE32(bytes + 16);
    limits->parent = GET_BE32(bytes + 20);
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

uint64_t muxDecodeRelease(const uint8_t *body)
{
    return GET_BE64(body);
}
