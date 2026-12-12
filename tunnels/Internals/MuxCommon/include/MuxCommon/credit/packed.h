#pragma once

#include "buffer_queue.h"

enum
{
    kMuxPackedBlockBytes = 8192
};

/** Predict the charge for a dedicated block or contiguous extraction. */
bool muxPackedCharge(size_t bytes, uint16_t padding, size_t *charge);

/** Append exactly bytes from the front of source to a packed queue. All
 * insertions must use this operation with the same finalized padding. Bound
 * budgets use their normal inclusive limits. The per-queue charge must stay
 * strictly below exclusive_limit. Refusal preserves source and queued data.
 * The caller always owns source and must recycle it even when fully consumed. */
bool muxPackedAppend(buffer_queue_t *queue, sbuf_t *source, size_t bytes, uint16_t padding, size_t exclusive_limit);

/** As above, while a separately allocated whole first frame remains at the
 * front of the queue. Never fill alignment slack in that entry. Pop it whole
 * before using normal packed queue operations. */
bool muxPackedAppendAfterFirst(buffer_queue_t *queue, sbuf_t *source, size_t bytes, uint16_t padding,
                               size_t exclusive_limit);

/** Transfer an exact nonempty prefix up to the frame maximum. The caller
 * tracks the first frame's declared length separately and takes it whole.
 * Returns NULL without consumption for invalid lengths or padding. */
WW_MUST_USE sbuf_t *muxPackedTake(buffer_queue_t *queue, size_t bytes, uint16_t padding, buffer_pool_t *pool);
