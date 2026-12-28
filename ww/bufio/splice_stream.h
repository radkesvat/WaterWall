#pragma once

#include "buffer_queue.h"
#include "splice_buffer.h"

/* Fixed-header FIFO, serialized on the pool's owner worker. Fields are private
 * implementation state; queued buffers must never be mutated through aliases. */
typedef struct splice_stream_s
{
    buffer_pool_t *pool;
    buffer_queue_t pending;
    sbuf_t        *head;
    size_t         head_charge;
    size_t         total;
    size_t         charge;
    uint32_t       header_size;
    uint32_t       header_filled;
    int            discard_fd; // -1 unopened, -2 unavailable; otherwise an owned /dev/null descriptor.
    uint8_t        header[];
} splice_stream_t;

/* Returns NULL only for unrepresentable object/header geometry. Zero header size
 * is valid; heap allocation failure terminates the process.
 * The borrowed owner-worker pool must outlive destroy. */
splice_stream_t *splicestreamCreate(buffer_pool_t *pool, uint32_t header_size);
void             splicestreamDestroy(splice_stream_t *stream);

/* Borrowed owner-worker pool, also used to recycle input refused before Push. */
static inline buffer_pool_t *splicestreamGetPool(const splice_stream_t *stream)
{
    return stream->pool;
}

/* Takes input on every result. False recycles only this input and leaves existing
 * bytes/costs intact. Reserve precedes header consumption. Empty inputs recycle.
 * No callback or representation conversion occurs. */
bool splicestreamPush(splice_stream_t *stream, sbuf_t *input);

/* Conservative admission check against the current logical bytes and source
 * charge, before Push can merge entries or consume header bytes. Empty input
 * adds no charge. Equality is permitted; zero limits are literal zero bounds.
 * Borrows both arguments without mutation, I/O, allocation or reservation.
 * True does not guarantee Push succeeds; the caller still owns input. */
bool splicestreamCanAdmit(const splice_stream_t *stream, const sbuf_t *input, size_t max_bytes, size_t max_charge);

/* Non-consuming, no I/O/allocation. NULL until complete; borrowed until mutation. */
const uint8_t *splicestreamPeekHeader(const splice_stream_t *stream);
size_t         splicestreamBodyBytes(const splice_stream_t *stream);
size_t         splicestreamLength(const splice_stream_t *stream);
size_t         splicestreamCharge(const splice_stream_t *stream);

/* Explicit pressure relief. Combine remaining sources into one ordinary buffer
 * only if predicted charge is strictly smaller. Preserve cached header and total;
 * no callback or lifetime propagation. False leaves bytes and ownership intact. */
bool splicestreamCompact(splice_stream_t *stream);

/* Return whether source charge fits, attempting Compact once only when over
 * max_charge. Owner-worker mutation may allocate and materialize pipe bytes;
 * there are no callbacks. False may still have compacted the stream, preserving
 * its cached header and complete byte order. Zero is a literal zero bound. */
bool splicestreamSettleCharge(splice_stream_t *stream, size_t max_charge);

/* Discard exactly this range from the logical front of one owned ordinary
 * or splice buffer. The reader owns its lazy sink. Initialize it to -1,
 * reuse it across ranges, then close it once when the reader is done. */
void splicestreamDiscardRange(sbuf_t *source, size_t bytes, int *discard_fd);
void splicestreamCloseDiscard(int *discard_fd);

/* Consume the cached header AND exactly bytes body bytes (bytes excludes header).
 * Caller guarantees a complete header/body and an empty destination (Debug asserts).
 * The destination transfers ownership;
 * NULL requests ordinary fallback. Return is the sole owned result, which may
 * replace/recycle destination. Full pool onward padding is preserved. Next
 * header refills only after the body completes. bytes=0 still consumes a frame.
 * Resident-only body ranges return ordinary storage, including real prefixes
 * of splice wrappers; pipe bytes outside the requested range do not select splice.
 */
WW_MUST_USE sbuf_t *splicestreamMoveFrame(splice_stream_t *stream, sbuf_t *destination, uint32_t bytes);

/* Move exactly bytes available body bytes with the same ownership, destination
 * and representation rules as MoveFrame. A complete cached header is required,
 * but the entire declared frame body need not have arrived. Unless finish_frame
 * is true, keep that header cached and gather no following header. The caller
 * tracks the declared body length and marks only its final chunk complete.
 * Length continues to include the cached header until that final chunk.
 */
WW_MUST_USE sbuf_t *splicestreamMoveFrameChunk(splice_stream_t *stream, sbuf_t *destination, uint32_t bytes,
                                               bool finish_frame);

/* Same caller preconditions, into caller-owned sufficient empty ordinary storage.
 * Destination representation/space is checked fatally before consumption;
 * never grows/replaces destination.
 */
void splicestreamMoveFrameToOrdinary(splice_stream_t *stream, sbuf_t *destination, uint32_t bytes);

/* Consume the cached header AND exactly bytes body bytes without retaining output.
 * Same complete-header/body preconditions as MoveFrame. Resident bytes are skipped;
 * pipe bodies are discarded with nonblocking splice when available, otherwise
 * bounded scratch reads. Missing claimed pipe bytes remain fatal invariants.
 * Only after the complete body is consumed may the next header refill.
 */
void splicestreamDiscardFrame(splice_stream_t *stream, uint32_t bytes);

/* Discard available body bytes, retaining the cached header until finish_frame.
 * Same chunk-completion preconditions as MoveFrameChunk and discard behavior as
 * DiscardFrame. No following header is gathered before the final chunk.
 */
void splicestreamDiscardFrameChunk(splice_stream_t *stream, uint32_t bytes, bool finish_frame);
