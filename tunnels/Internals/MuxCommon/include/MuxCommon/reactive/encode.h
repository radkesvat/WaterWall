#pragma once

#include "MuxCommon/mux_parent_output.h"
#include "MuxCommon/mux_wire.h"

typedef enum mux_encode_result_e
{
    kMuxEncodeSuccess,
    kMuxEncodeLengthOverflow,
    kMuxEncodeLimit
} mux_encode_result_t;

typedef struct
{
    size_t   charge;
    size_t   slots;
    size_t   full_charge;
    uint16_t padding;
} mux_encoding_t;

/* Borrow the application buffer. The same geometry covers capacity
 * checks, ordinary fallback and the consuming encoder. NULL measures
 * the client's lazy Open + Close pair. */
mux_encode_result_t muxMeasureEncoding(const buffer_pool_t *pool, const sbuf_t *input, bool prepend_open,
                                       mux_encoding_t *encoding);

WW_MUST_USE sbuf_t *muxEncodeSingle(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid, bool prepend_open);

/**
 * Compute the size of a DATA-framed payload, optionally preceded by OPEN.
 * Caller supplies a non-NULL encoded_length output.
 *
 * @return true when the encoded stream fits in uint32_t; false otherwise,
 *         leaving @p encoded_length unchanged.
 */
WW_EXPORT bool muxTryComputeEncodedLength(uint32_t payload_length, bool prepend_open, uint32_t *encoded_length);

/* Consume a larger stream input on every result. Reserve the complete
 * batch, then append one independently owned buffer per Data frame.
 * Refusal leaves the parent FIFO unchanged. No callbacks or other wire
 * publication until the caller can account for the entire batch. */
WW_EXPORT mux_encode_result_t muxEncodeBatch(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid, bool prepend_open,
                                             mux_parent_output_t *output, size_t limit);
