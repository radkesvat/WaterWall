#pragma once

#include "MuxCommon/credit/wire.h"

/* The mock peer records encoded output separately from the receiver's WW
 * input. Inspect its actual wire bytes with the same field decoders. */
static mux_peek_result_t capturedPreface(splice_stream_t *capture, mux_credit_params_t *limits)
{
    const size_t   count = splicestreamLength(capture);
    const uint8_t *magic = splicestreamPeekHeader(capture);
    if (count < kMuxCreditPrefaceLength || ! memoryEqual(magic, MUX_CREDIT_MAGIC, kMuxFrameLength))
        return muxInspectCreditPreface(magic, min(count, (size_t) kMuxFrameLength), limits);

    uint8_t wire[kMuxCreditPrefaceLength];
    for (size_t offset = 0; offset < sizeof(wire); offset += kMuxFrameLength)
    {
        memoryCopy(wire + offset, splicestreamPeekHeader(capture), kMuxFrameLength);
        splicestreamDiscardFrame(capture, 0);
    }
    return muxInspectCreditPreface(wire, sizeof(wire), limits);
}

static bool capturedControl(splice_stream_t *capture, const mux_frame_t *frame, uint64_t *released)
{
    if (splicestreamBodyBytes(capture) < frame->length)
        return false;
    splicestreamDiscardFrame(capture, 0);
    if (frame->flags == kMuxFlagRelease)
    {
        *released = muxDecodeRelease(splicestreamPeekHeader(capture));
        splicestreamDiscardFrame(capture, 0);
    }
    return true;
}
