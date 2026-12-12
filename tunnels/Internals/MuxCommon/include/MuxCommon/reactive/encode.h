#pragma once

#include "MuxCommon/mux_parent_output.h"
#include "MuxCommon/mux_wire.h"

typedef enum mux_encode_result_e
{
    kMuxEncodeSuccess,
    kMuxEncodeLengthOverflow
} mux_encode_result_t;

WW_EXPORT void muxMakeMuxOpenCloseFrames(sbuf_t *buf, mux_cid_t cid);

/**
 * Compute the size of a DATA-framed payload, optionally preceded by OPEN.
 * Caller supplies a non-NULL encoded_length output.
 *
 * @return true when the encoded stream fits in uint32_t; false otherwise,
 *         leaving @p encoded_length unchanged.
 */
WW_EXPORT bool muxTryComputeEncodedLength(uint32_t payload_length, bool prepend_open, uint32_t *encoded_length);

/**
 * Consume one child payload and encode it as one or more MUX DATA frames.
 * An empty payload produces one zero-length DATA frame. Payloads larger than
 * kMuxMaxDataFrameLength are split; decoding does not restore their original
 * callback boundary. Child delivery is an ordered byte stream: receivers may
 * split or combine DATA bodies and ignore empty DATA. Datagram boundaries
 * require explicit framing such as UdpOverTcp on the child sides.
 *
 * Large splice inputs must use muxEncodeSpliceBatch instead.
 * The input buffer is consumed on every result. On in-place success,
 * @p encoded_out receives @p input. On expanded success it receives a new
 * buffer and @p input has been returned to @p pool exactly once. On failure,
 * every owned buffer is returned to @p pool and @p encoded_out is NULL.
 */
WW_EXPORT mux_encode_result_t muxEncodeChildPayload(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid,
                                                    bool prepend_open, sbuf_t **encoded_out);

/** Consume large splice input on every result. Stage the complete ordered batch
 * and transactionally append to output under limit, including writable parents.
 * No callback or wire-state publication occurs here. False leaves output unchanged; caller closes the affected parent.
 */
WW_EXPORT bool muxEncodeSpliceBatch(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid, bool prepend_open,
                                    mux_parent_output_t *output, size_t limit);
