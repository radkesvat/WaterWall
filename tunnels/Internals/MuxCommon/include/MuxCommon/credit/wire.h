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

/** Decode the contiguous preface. Only Ready writes limits.
 * Validate the offer with muxCreditInit() before using it. */
WW_EXPORT mux_peek_result_t muxInspectCreditPreface(const uint8_t *bytes, size_t length, mux_credit_params_t *limits);

/** Validate type, length and CID at header completion. Session state and
 * direction determine whether an otherwise valid frame is allowed. */
WW_EXPORT bool muxCreditFrameValid(const mux_frame_t *frame);

/** Read a complete RELEASE body. The source may be unaligned. */
WW_EXPORT uint64_t muxDecodeRelease(const uint8_t *body);
