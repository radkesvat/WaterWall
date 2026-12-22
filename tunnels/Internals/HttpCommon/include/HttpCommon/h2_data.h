#pragma once

#include "nghttp2/nghttp2.h"
#include "wwapi.h"

typedef struct h2_data_item_s h2_data_item_t;

enum
{
    kH2DataPauseBytes   = 1024 * 1024,
    kH2DataResumeBytes  = 256 * 1024,
    kH2DataMinLimit     = 2 * 1024 * 1024,
    kH2DataDefaultLimit = 16 * 1024 * 1024
};

/* One stream's ordinary-buffer providers, confined to the pool's owner worker.
 * Initialize before use and keep this queue at a stable address until destruction:
 * nghttp2 borrows the queue through its provider source. The pool outlives it.
 * Fields are private to HttpCommon; callers use the operations below. */
typedef struct h2_data_queue_s
{
    h2_data_item_t *head, *tail, *active;
    buffer_pool_t  *pool;
    buffer_budget_t budget;
    uint32_t        max_read;
} h2_data_queue_t;

typedef enum h2_data_status_e
{
    H2_DATA_IDLE,
    H2_DATA_BLOCKED,
    H2_DATA_STARTED,
    H2_DATA_FAILED
} h2_data_status_t;

typedef struct h2_data_result_s
{
    h2_data_status_t status;
    int              nghttp2_error;
} h2_data_result_t;

/* The same byte limit applies separately to pending payload and retained charge. */
void h2DataInit(h2_data_queue_t *queue, buffer_pool_t *pool, uint32_t max_read, uint32_t limit);

/* Success takes ownership, including empty buffers. Refusal leaves the queue
 * unchanged and the caller owns the rejected payload. NULL is a zero-cost provider. */
bool h2DataTryAppend(h2_data_queue_t *queue, sbuf_t *payload, bool end_stream);

/* Finish on the last pending or partially read provider. False means no
 * remaining payload can carry END_STREAM. Do not append after success. */
bool h2DataEndOnLastPayload(h2_data_queue_t *queue);

/* The caller establishes stream/HEADERS readiness. Does not pump the session.
 * IDLE: active provider or empty queue. BLOCKED: DATA_EXIST, front unchanged.
 * STARTED: session borrows the active provider. FAILED: rejected item released;
 * remaining items still belong to the queue and must be destroyed on closure. */
h2_data_result_t h2DataTrySubmit(h2_data_queue_t *queue, nghttp2_session *session, int32_t stream_id);

/* Call from nghttp2's frame-send callback. Retires only the matching DATA
 * provider whose read reached EOF. True permits submission of the next item. */
bool h2DataOnFrameSent(h2_data_queue_t *queue, const nghttp2_frame *frame, int32_t stream_id);

/* Payload bytes not yet copied into DATA frames; flow control can hold them
 * indefinitely. The caller maps pressure to its producer. */
size_t h2DataPendingBytes(const h2_data_queue_t *queue);
/* Allocation charge remains until the provider releases its buffer, even when
 * a prefix has already been serialized. */
size_t h2DataRetainedCharge(const h2_data_queue_t *queue);

/* PRECONDITION: the session is absent/deleted and no library callback can use
 * this queue. Releases active and pending payloads on the pool's owner worker.
 * Also accepts an empty zeroed queue during line-state cleanup. */
void h2DataDestroyAfterSession(h2_data_queue_t *queue);

/* Keep unsent DATA with nghttp2. Stop only between complete library spans.
 * A wire can outlive its application. Only its own destructor cancels this
 * continuation. A transport Pause leaves it dormant until Resume. */
typedef struct h2_output_s
{
    tunnel_feedback_wait_t wake;
    bool                   waiting;
} h2_output_t;

bool h2OutputWait(h2_output_t *output, line_t *wire, bool upstream, bool paused, TunnelFeedbackFn resume,
                  void *userdata);

static inline bool h2DataShouldPauseSource(const h2_data_queue_t *queue)
{
    return h2DataPendingBytes(queue) > kH2DataPauseBytes;
}

/* DATA can leave the provider before its wire handoff settles. Recheck
 * this hold after linked feedback. Transport pressure stays node-local. */
static inline bool h2DataCanReleaseSource(const h2_data_queue_t *queue, const h2_output_t *output)
{
    return ! output->waiting && h2DataPendingBytes(queue) < kH2DataResumeBytes;
}
