#ifndef MUX_COMMON_MUX_WIRE_H_
#define MUX_COMMON_MUX_WIRE_H_

#include "wwapi.h"

typedef uint32_t mux_length_t;
typedef uint32_t mux_cid_t;
#define kMuxCidMax UINT32_MAX

/* Both decoders recognize this marker. Reactive Mux checks it only
 * when diagnosing a rejected oversized frame. */
#define MUX_CREDIT_MAGIC "WWMUX2\r\n"

/* Network bytes: 24-bit payload length, 8-bit flags, 32-bit CID. */
typedef struct
{
    uint8_t bytes[8];
} mux_wire_header_t;

/* Decoded host values; never copy this structure to or from wire storage. */
typedef struct
{
    mux_length_t length;
    mux_cid_t    cid;
    uint8_t      flags;
} mux_frame_t;

_Static_assert(sizeof(mux_wire_header_t) == 8, "MUX wire header must be exactly eight bytes");
_Static_assert(sizeof(mux_length_t) >= 4, "MUX decoded length must hold 24 bits");

enum
{
    kMuxFlagOpen               = 0,
    kMuxFlagClose              = 1,
    kMuxFlagFlowPause          = 2,
    kMuxFlagFlowResume         = 3,
    kMuxFlagData               = 4,
    kMuxFlagPing               = 5, // Empty parent control; CID carries the probe token.
    kMuxFlagPong               = 6,
    kMuxFrameLength            = sizeof(mux_wire_header_t),
    kMuxMaxDataFrameLength     = 1024U * 1024U, // Payload only; independent of pool and pipe geometry.
    kMuxMaxBufferedFrameLength = kMuxMaxDataFrameLength + kMuxFrameLength,
};

static inline bool muxTurnFull(size_t bytes, unsigned entries)
{
    return bytes >= kTunnelPayloadHandoffBytes || entries >= 64;
}

/* Reactive staging accounts for the complete original allocation until
 * the carrier takes it. Compact only at the outward handoff so the bytes
 * reserved before publishing a batch stay exact. Open and Data can share
 * one frame. Preserve their bytes in the original order. */
WW_MUST_USE static inline sbuf_t *muxPrepareHandoff(buffer_pool_t *pool, sbuf_t *buf)
{
    if (tunnelStreamBufferFits(buf))
        return buf;
    const size_t length = sbufGetLength(buf);
    const size_t body   = MIN_SIZE(length, kMuxMaxDataFrameLength);
    const size_t prefix = length - body;
    assert(prefix <= 2 * kMuxFrameLength);
    const uint16_t padding = max(bufferpoolGetLargeBufferPadding(pool), (uint16_t) prefix);
    sbuf_t        *copy    = tunnelStreamBuffer(pool, body, padding);
    sbufSetLength(copy, body);
    uint8_t *wire = sbufShiftLeft(copy, prefix);
    sbufReadRangeToMemory(buf, wire, length);
    bufferpoolReuseBuffer(pool, buf);
    assert(tunnelStreamBufferFits(copy));
    return copy;
}

static inline void muxHandoff(tunnel_t *t, line_t *line, bool upstream, sbuf_t *buf)
{
    assert(! tunnelPayloadPending(line, upstream));
    buf = muxPrepareHandoff(lineGetBufferPool(line), buf);
    if (upstream)
        tunnelNextUpstreamPayload(t, line, buf);
    else
        tunnelPrevDownstreamPayload(t, line, buf);
}

/** Serialize a valid payload length (0 through kMuxMaxDataFrameLength inclusive). */
WW_EXPORT void muxSetMuxFrameHeader(mux_wire_header_t *frame, mux_length_t length, mux_cid_t cid, uint8_t flag);

WW_EXPORT void muxMakeMuxFrame(sbuf_t *buf, mux_cid_t cid, uint8_t flag);

WW_EXPORT void muxMakeMuxOpenDataFrames(sbuf_t *buf, mux_cid_t cid);

WW_EXPORT void muxMakeMuxOpenCloseFrames(sbuf_t *buf, mux_cid_t cid);

/* Consume a single fitting frame (including an empty Data frame). The
 * caller owns the returned buffer, which can replace a short-headroom input. */
WW_EXPORT WW_MUST_USE sbuf_t *muxEncodeDataFrame(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid, bool prepend_open);

void    muxRequirePadding(tunnel_t *t, bool prepend_open);
sbuf_t *muxControlFrame(tunnel_t *t, line_t *carrier, mux_cid_t cid, uint8_t flag, bool prepend_open);

/** Decode eight bytes, including unaligned storage, without validating the length. */
WW_EXPORT void muxDecodeFrameHeader(const void *wire, mux_frame_t *frame);

typedef enum mux_peek_result_e
{
    kMuxPeekNeedMore,
    kMuxPeekReady,
    kMuxPeekInvalidLength,
    kMuxPeekInvalidMagic
} mux_peek_result_t;

/** Pass a complete eight-byte header or NULL when still incomplete.
 * Reject oversized lengths immediately, regardless of type or CID. */
WW_EXPORT mux_peek_result_t muxInspectHeader(const uint8_t *header, mux_frame_t *frame);
void muxLogRejectedReactiveHeader(const char *role, const char *node_label, const uint8_t *header, mux_length_t length);

#endif // MUX_COMMON_MUX_WIRE_H_
