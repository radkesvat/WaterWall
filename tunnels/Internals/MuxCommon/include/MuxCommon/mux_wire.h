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

/** Serialize a valid payload length (0 through kMuxMaxDataFrameLength inclusive). */
WW_EXPORT void muxSetMuxFrameHeader(mux_wire_header_t *frame, mux_length_t length, mux_cid_t cid, uint8_t flag);

WW_EXPORT void muxMakeMuxFrame(sbuf_t *buf, mux_cid_t cid, uint8_t flag);

WW_EXPORT void muxMakeMuxOpenDataFrames(sbuf_t *buf, mux_cid_t cid);

/** Decode eight bytes, including unaligned storage, without validating the length. */
WW_EXPORT void muxDecodeFrameHeader(const void *wire, mux_frame_t *frame);

typedef enum mux_peek_result_e
{
    kMuxPeekNeedMore,
    kMuxPeekReady,
    kMuxPeekInvalidLength,
    kMuxPeekInvalidMagic
} mux_peek_result_t;

/** No I/O or consumption. Reject an oversized length as soon as the header is
 * complete, for every frame type. Ready does not require any body bytes. */
WW_EXPORT mux_peek_result_t muxPeekFrameHeader(const splice_stream_t *stream, mux_frame_t *frame);
/** Diagnose kMuxPeekInvalidLength on a Reactive Mux carrier before teardown. */
void muxLogRejectedReactiveHeader(const char *role, const char *node_label, const splice_stream_t *stream,
                                  mux_length_t length);

/** Consume header and exact body. Returns only the owned body with onward
 * padding; optional splice assembly may return a complete ordinary fallback. */
WW_EXPORT sbuf_t *muxReadFrameBody(splice_stream_t *stream, const mux_frame_t *frame, bool prefer_splice);

#endif // MUX_COMMON_MUX_WIRE_H_
