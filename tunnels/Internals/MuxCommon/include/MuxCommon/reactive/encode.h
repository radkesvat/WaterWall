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

/* Use the current item on every attempt. WW may compact a held item.
 * Both measurements include ordinary fallback for splice. NULL measures
 * the client's lazy Open + Close pair. */
mux_encode_result_t muxMeasureInput(const buffer_pool_t *pool, const input_t *input, bool prepend_open,
                                    mux_encoding_t *encoding);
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

/* The caller admits the whole measured batch first. Each emit consumes
 * one frame without a callout, preserving order through the last piece. */
WW_EXPORT void muxEncodeBatch(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid, bool prepend_open,
                              const mux_encoding_t *geometry, void (*emit)(void *context, sbuf_t *frame),
                              void                 *context);
