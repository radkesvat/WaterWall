#pragma once

#include "MuxCommon/credit/ledger.h"
#include "MuxCommon/mux_wire.h"

enum
{
    kMuxFlagRelease         = 7, // RELEASE, RESET and DONE require Credit Mux.
    kMuxFlagReset           = 8,
    kMuxFlagDone            = 9,
    kMuxCreditPrefaceLength = 24,
    kMuxReleaseLength       = 8,
};

/** Write exactly kMuxCreditPrefaceLength bytes, or just the kMuxReleaseLength
 * body bytes for RELEASE. Both destinations may be unaligned. */
WW_EXPORT void muxEncodeCreditPreface(void *wire, const mux_credit_params_t *limits);
WW_EXPORT void muxEncodeRelease(void *body, uint64_t released);

/** Use the ordinary eight-byte header stream. Only kMuxPeekReady consumes
 * input and writes limits. Validate the original offer with muxCreditInit()
 * before using it. A bad magic is reported as soon as eight bytes arrive. */
WW_EXPORT mux_peek_result_t muxReadCreditPreface(splice_stream_t *stream, mux_credit_params_t *limits);

/** Validate type, length and CID at header completion. Session state and
 * direction determine whether an otherwise valid frame is allowed. */
WW_EXPORT bool muxCreditFrameValid(const mux_frame_t *frame);

/** Consume a validated non-DATA control. A partial body returns false without
 * consuming anything. Only a complete RELEASE writes the cumulative offset. */
WW_EXPORT bool muxReadCreditControl(splice_stream_t *stream, const mux_frame_t *frame, uint64_t *released);
