#pragma once

#include "VmessCommon/crypto.h"

typedef enum vmess_record_status_e
{
    kVmessRecordNeedMore,
    kVmessRecordReady,
    kVmessRecordPayload,
    kVmessRecordEof,
    kVmessRecordLengthError,
    kVmessRecordBodyError,
    kVmessRecordLimitError,
} vmess_record_status_t;

typedef struct vmess_record_result_s
{
    vmess_record_status_t status;
    sbuf_t               *payload;
} vmess_record_result_t;

/* A complete length advances the codec exactly once. Its pending state
 * records how many body bytes are required, even if none have arrived.
 * Check for Ready before waiting on a destination. Repeating this check
 * after a yield reuses the pending length, including a zero-body EOF. */
vmess_record_status_t vmessRecordPrepare(vmess_body_ctx_t *crypto, stream_input_t *stream);

/* Requires Ready. Payload transfers a complete ordinary buffer with
 * onward padding. All errors and EOF are terminal. */
vmess_record_result_t vmessRecordTake(vmess_body_ctx_t *crypto, stream_input_t *stream, buffer_pool_t *pool);
