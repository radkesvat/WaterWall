#pragma once

#include "buffer_pool.h"
#include "shiftbuffer.h"

/* Metadata and the pipe belong to this complete splice allocation for its lifetime.
 * Delivered payload is already in this allocation's pipe. */
typedef struct splice_buffer_metadata_s
{
    int      pipefd[2];
    uint32_t pipe_capacity; // Actual pipe capacity; zero after retirement.
} splice_buffer_metadata_t;
static_assert(sizeof(splice_buffer_metadata_t) <= SPLICE_BUFFER_STORAGE_SIZE,
              "splice metadata must fit control storage");

static inline splice_buffer_metadata_t sbufSpliceMetadata(const sbuf_t *buf)
{
    splice_buffer_metadata_t metadata;
    sbufByteCopy(&metadata, buf->head + buf->initial_headroom, sizeof(metadata));
    return metadata;
}
static inline void sbufSpliceSetMetadata(sbuf_t *buf, splice_buffer_metadata_t metadata)
{
    sbufByteCopy(buf->head + buf->initial_headroom, &metadata, sizeof(metadata));
}

/** Account for body bytes already removed from the private pipe by successful I/O.
 * Performs no I/O; reduces length and logical capacity without moving the cursor
 * into metadata or consuming any resident prefix. */
static inline void sbufSpliceConsumeBody(sbuf_t *buf, size_t bytes)
{
    assert(sbufIsSplice(buf));
    assert(bytes <= sbufGetLength(buf) - sbufGetResidentPrefixLength(buf));
    sbufReduceLength(buf, bytes);
    buf->capacity -= bytes;
}

/* Gather through the specified byte in the wrapper's real prefix space.
 * The logical front and length stay in place. The returned bytes occupy
 * headroom until consumed. Only the missing pipe bytes are read.
 * Requires resident_length < bytes <= min(initial_headroom, length). */
void sbufSpliceGatherPrefix(sbuf_t *buf, size_t bytes);

/* Copy a logical prefix without advancing a borrowed wrapper. A caller
 * using this path needs a temporary inventory lease for the requested
 * pipe bytes. Refusal leaves the source available for ordinary fallback. */
bool sbufSpliceTryPeek(buffer_pool_t *pool, const sbuf_t *source, void *target, size_t bytes);

/** Return ordinary input unchanged, or materialize the complete splice payload
 * (resident prefix followed by private-pipe body) into best-fit ordinary storage
 * with the pool's large-buffer padding. The caller must exclusively own buf and
 * owns only the returned buffer; a replaced splice wrapper is recycled through
 * pool. No callbacks occur. Allocation follows bufferpoolGetBestFit's fail-fast
 * contract; invalid splice contents are fatal invariants. */
WW_MUST_USE sbuf_t *sbufEnsureOrdinary(buffer_pool_t *pool, sbuf_t *buf);

/** Checked counterpart of sbufEnsureOrdinary(). Returns NULL for unrepresentable
 * destination geometry, leaving buf unchanged and caller-owned. Ordinary input
 * returns unchanged. Successful conversion consumes and recycles the splice
 * source. Allocation otherwise follows the pool's fail-fast contract. */
WW_MUST_USE sbuf_t *sbufTryEnsureOrdinary(buffer_pool_t *pool, sbuf_t *buf);

/** Return buf unchanged when it has at least need bytes of current headroom;
 * otherwise move its complete payload into storage with at least both need and
 * the pool's large-buffer padding. The caller exclusively owns buf and retains
 * only the returned buffer; a replaced source is recycled through pool.
 * Ordinary input stays ordinary. Splice input attempts a padded splice
 * destination, with complete ordinary fallback on pipe checkout/transfer refusal.
 * Payload bytes are preserved, not their resident/private-pipe split. The caller
 * establishes representable replacement geometry and owns the pool's worker
 * context. No callbacks occur. Allocation follows the pool's fail-fast contract. */
WW_MUST_USE sbuf_t *sbufEnsureHeadroom(buffer_pool_t *pool, sbuf_t *buf, uint16_t need);

/**
 * Replace an ordinary destination payload with the complete resident contents
 * of a splice wrapper. Real prefix bytes are copied before the private-pipe body.
 * The source must be exclusively owned and is recycled through pool on success.
 * The destination remains caller-owned with unchanged allocation geometry.
 * Invalid representation, bounds, pipe state, or incomplete pipe contents are
 * fatal invariants. Unsupported builds abort.
 */
sbuf_t *sbufSpliceMaterializeToBuffer(sbuf_t *buf, sbuf_t *dest, buffer_pool_t *pool);

/**
 * Append exactly bytes from a splice wrapper's logical front into ordinary dest.
 * Real prefix bytes are copied first, followed by body bytes from the private pipe.
 * Source length decreases by bytes; only consumed real prefix advances data,
 * while consumed pipe body reduces logical capacity so metadata remains fixed at
 * head + initial_headroom. Both buffers stay caller-owned. Invalid representation, bounds,
 * destination space, pipe state, or incomplete pipe contents are fatal invariants.
 * Unsupported builds abort.
 */
sbuf_t *sbufSpliceReadToBuffer(sbuf_t *buf, sbuf_t *dest, size_t bytes);

/** Append exactly bytes from owned source into destination, replacing destination
 * with complete ordinary storage on pipe pressure/unsupported destination. The
 * caller retains source (possibly empty) and owns only the returned destination;
 * a replaced destination is recycled. final_size is the total planned assembly
 * size and padding is required onward headroom, also when destination is NULL.
 * Both ordinary and splice sources are accepted.
 * Source range and destination geometry are preconditions. No callbacks occur. */
WW_MUST_USE sbuf_t *sbufMoveRangeTo(buffer_pool_t *pool, sbuf_t *source, sbuf_t *destination, size_t bytes,
                                    size_t final_size, uint16_t padding);

/** Consume exactly bytes into sufficient resident memory. Source remains
 * caller-owned. */
void sbufReadRangeToMemory(sbuf_t *source, void *destination, size_t bytes);

/** Discard exactly bytes from the front of an owned ordinary or splice buffer.
 * The caller keeps the source and its unread suffix. Missing pipe bytes are fatal. */
void sbufDiscardRange(sbuf_t *source, size_t bytes);
