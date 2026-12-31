#pragma once

#include "wwapi.h"

enum obfuscator_methods_e
{
    kObfuscatorMethodXor = kDvsFirstOption
};
enum obfuscator_skip_parts_e
{
    kObfuscatorSkipNone = kDvsFirstOption,
    kObfuscatorSkipIpv4,
    kObfuscatorSkipTransport
};
enum
{
    kObfuscatorTlsRecordHeaderSize = 5,
    kObfuscatorMaxRecordBytes      = UINT16_MAX + kObfuscatorTlsRecordHeaderSize
};
typedef enum
{
    kObfuscatorDecodeReady,
    kObfuscatorDecodeIncomplete,
    kObfuscatorDecodeInvalid,
    kObfuscatorDecodeFailed
} obfuscator_decode_result_t;

/* Ordinary buffers only. No line access, I/O, callbacks, or lifecycle actions. */
void obfuscatorXorByte(uint8_t *data, size_t size, uint8_t key);
void obfuscatorApplyXor(sbuf_t *buf, uint32_t skip, uint8_t key);
/* Takes buf on every result. NULL means its body exceeds the record length limit. */
sbuf_t *obfuscatorWrapRecord(buffer_pool_t *pool, sbuf_t *buf);
/* Keeps ownership. Invalid records remain unmodified. */
bool obfuscatorStripRecord(sbuf_t *buf);
/* Take one owned aggregate of whole records, including their headers in
 * the handoff limit. The caller owns *source until the last batch clears it. */
WW_MUST_USE sbuf_t *obfuscatorTakeEncodedBatch(buffer_pool_t *pool, sbuf_t **source, uint32_t skip, uint8_t key);
/* Extract complete records into one owned aggregate of at most 1 MiB.
 * The WW cursor keeps incomplete records. Failed means WW already aborted. */
obfuscator_decode_result_t obfuscatorDecodeStream(buffer_pool_t *pool, stream_input_t *stream, uint32_t skip,
                                                  uint8_t key, sbuf_t **out);
