#include "splice_stream.h"
#include "tunnel_dispatch_internal.h"

/* Larger peeks cannot invalidate a previously borrowed prefix. Keep
 * superseded scratch allocations until the next cursor mutation. */
typedef struct input_peek_s
{
    struct input_peek_s *previous;
    size_t               capacity;
    uint8_t              data[];
} input_peek_t;

/* A delivered suffix moves into the callback by value. The newest
 * segment needs no allocation unless it survives this turn. */
void dispatchInputOpen(input_t *view, tunnel_t *self, line_t *line, bool upstream, bool is_stream, sbuf_t *incoming,
                       uint64_t time_us, bool charged)
{
    *view = (input_t) {.self         = self,
                       .line         = line,
                       .upstream     = upstream,
                       .stream.owner = is_stream ? view : NULL,
                       .arrival      = {.buf = incoming, .time_us = time_us},
                       .charged      = charged,
                       .retry        = incoming == NULL,
                       .discard_fd   = -1};
    if (! line->is_packet_line)
    {
        tunnel_input_t *input = slotInput(line, self, upstream);
        if (input->delivered.first)
        {
            view->delivered  = input->delivered;
            input->delivered = (input_storage_t) {0};
        }
    }
    assert(! incoming || sbufGetLength(incoming) <= SIZE_MAX - view->delivered.bytes);
}

bool inputHasItem(const input_t *input)
{
    return input->delivered.first != NULL || input->arrival.buf != NULL;
}

bool inputIsRetry(const input_t *input)
{
    return input->retry;
}

static const input_segment_t *firstItem(const input_t *input)
{
    assert(inputHasItem(input));
    return input->delivered.first ? input->delivered.first : &input->arrival;
}

size_t inputLength(const input_t *input)
{
    return sbufGetLength(firstItem(input)->buf);
}

size_t inputHeadroom(const input_t *input)
{
    return sbufGetHeadroom(firstItem(input)->buf);
}

size_t inputCharge(const input_t *input)
{
    return sbufGetQueueCharge(firstItem(input)->buf);
}

size_t inputAllocationCharge(const input_t *input)
{
    return sbufGetAllocationCharge(firstItem(input)->buf);
}

uint64_t inputTimeUS(const input_t *input)
{
    return firstItem(input)->time_us;
}

uint64_t inputTimeMS(const input_t *input)
{
    return inputTimeUS(input) / 1000;
}

size_t tunnelInputSegmentSize(void)
{
    return sizeof(input_segment_t);
}

stream_input_t *inputStream(input_t *input)
{
    /* A selector can resolve an offer during the callback. */
    if (! input->stream.owner && ! input->line->is_packet_line &&
        lineInputIsStream(input->line, input->self, input->upstream))
        input->stream.owner = input;
    return input->stream.owner ? &input->stream : NULL;
}

size_t streamAvailable(const stream_input_t *stream)
{
    return dispatchInputBytes(stream->owner);
}

const sbuf_t *streamArrival(const stream_input_t *stream)
{
    return stream->owner->arrival.buf;
}

uint64_t streamArrivalTimeUS(const stream_input_t *stream)
{
    assert(streamArrival(stream));
    return stream->owner->arrival.time_us;
}

void streamSensitive(stream_input_t *stream)
{
    input_t *view = stream->owner;
    assert(! view->arrival.buf || ! sbufIsSplice(view->arrival.buf));
    view->delivered.sensitive = true;
    view->coalesce            = false;
}

static bool acquire(input_t *view, size_t bytes, size_t charge)
{
    return dispatchInputAcquire(view->line, view->upstream, (buffer_budget_cost_t) {bytes, charge});
}

static void release(input_t *view, size_t bytes, size_t charge)
{
    if (bytes || charge)
        dispatchInputRelease(view->line, view->upstream, (buffer_budget_cost_t) {bytes, charge});
}

static void cancelTake(input_t *view)
{
    release(view, 0, view->take_charge);
    view->take_charge = view->take_size = 0;
    view->take_pipe                     = false;
}

void streamCancelTake(stream_input_t *stream)
{
    cancelTake(stream->owner);
}

static void expirePeek(input_t *view)
{
    while (view->peek)
    {
        input_peek_t *peek   = view->peek;
        const size_t  charge = sizeof(*peek) + peek->capacity;
        view->peek           = peek->previous;
        if (view->delivered.sensitive)
            memorySecureZero(peek->data, peek->capacity);
        memoryFree(peek);
        release(view, 0, charge);
    }
    view->peek_size     = 0;
    view->borrowed_head = false;
}

static void beforeMutation(input_t *view)
{
    expirePeek(view);
    cancelTake(view);
}

static void recycle(line_t *line, sbuf_t *buf, bool sensitive)
{
    if (sensitive)
        memorySecureZero(sbufGetMutablePtr(buf), sbufGetLength(buf));
    lineReuseBuffer(line, buf);
}

void dispatchInputClear(line_t *line, bool upstream, input_storage_t *storage)
{
    while (storage->first)
    {
        input_segment_t *item = storage->first;
        storage->first        = item->next;
        recycle(line, item->buf, storage->sensitive);
        memoryFree(item);
    }
    if (storage->charge)
        dispatchInputRelease(line, upstream, (buffer_budget_cost_t) {storage->bytes, storage->charge});
    *storage = (input_storage_t) {0};
}

static sbuf_t *detachHead(input_t *view)
{
    input_storage_t *store = &view->delivered;
    input_segment_t *item  = store->first;
    if (! item)
    {
        sbuf_t *buf = view->arrival.buf;
        assert(buf);
        view->arrival.buf = NULL;
        if (view->charged)
            release(view, sbufGetLength(buf), sbufGetQueueCharge(buf));
        return buf;
    }

    sbuf_t      *buf    = item->buf;
    const size_t bytes  = sbufGetLength(buf);
    const size_t charge = sbufGetQueueCharge(buf) + sizeof(*item);
    store->first        = item->next;
    if (! store->first)
        store->last = NULL;
    store->bytes -= bytes;
    store->charge -= charge;
    memoryFree(item);
    release(view, bytes, charge);
    return buf;
}

sbuf_t *inputTake(input_t *input)
{
    beforeMutation(input);
    if (! input->line->is_packet_line)
        dispatchInputTime(input, inputTimeUS(input));
    return detachHead(input);
}

void inputForward(input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (input->upstream)
        tunnelNextUpstreamPayload(input->self, input->line, buf);
    else
        tunnelPrevDownstreamPayload(input->self, input->line, buf);
}

void inputDrop(input_t *input)
{
    beforeMutation(input);
    recycle(input->line, detachHead(input), input->delivered.sensitive);
}

void streamDiscardEmpty(stream_input_t *stream)
{
    input_t         *view  = stream->owner;
    input_storage_t *store = &view->delivered;
    beforeMutation(view);
    view->coalesce = ! store->sensitive;
    if (view->arrival.buf && ! sbufGetLength(view->arrival.buf))
    {
        if (view->charged)
            release(view, 0, sbufGetQueueCharge(view->arrival.buf));
        lineReuseBuffer(view->line, view->arrival.buf);
        view->arrival.buf = NULL;
    }
    if (! store->has_empty)
        return;

    /* An empty arrival can follow a partial header. Do not remove the
     * header or wait for a separate byte to get past each empty item. */
    input_segment_t **link = &store->first;
    store->last            = NULL;
    while (*link)
    {
        input_segment_t *item = *link;
        if (sbufGetLength(item->buf))
        {
            store->last = item;
            link        = &item->next;
            continue;
        }
        *link               = item->next;
        const size_t charge = sbufGetQueueCharge(item->buf) + sizeof(*item);
        lineReuseBuffer(view->line, item->buf);
        memoryFree(item);
        store->charge -= charge;
        release(view, 0, charge);
    }
    store->has_empty = false;
}

/* Consume a range across already visible segments. Moving between WW
 * allocations preserves the logical charge. The caller has reserved all
 * overlapping storage, including a possible ordinary fallback. */
static sbuf_t *moveFront(input_t *view, size_t bytes, sbuf_t *out, bool retain, size_t *folded)
{
    input_storage_t *store     = &view->delivered;
    buffer_pool_t   *pool      = lineGetBufferPool(view->line);
    size_t           remaining = bytes;
    const size_t     total     = bytes + (out ? sbufGetLength(out) : 0);
    while (remaining)
    {
        sbuf_t      *source = firstItem(view)->buf;
        const size_t count  = min(remaining, sbufGetLength(source));
        if (count)
        {
            const size_t charge = sbufGetQueueCharge(source);
            uint8_t     *clear  = store->sensitive ? sbufGetMutablePtr(source) : NULL;
            if (out)
                out = sbufMoveRangeTo(pool, source, out, count, total, bufferpoolGetLargeBufferPadding(pool));
            else
                splicestreamDiscardRange(source, count, &view->discard_fd);
            if (clear)
                memorySecureZero(clear, count);
            remaining -= count;
            const size_t saved = charge - sbufGetQueueCharge(source);
            if (store->first)
            {
                store->bytes -= count;
                store->charge -= saved;
            }
            if (store->first || view->charged)
                release(view, retain ? 0 : count, saved);
        }
        if (sbufGetLength(source) == 0)
        {
            lineReuseBuffer(view->line, detachHead(view));
            if (folded)
                ++*folded;
        }
    }
    return out;
}

void streamConsume(stream_input_t *stream, size_t n)
{
    assert(n && n <= streamAvailable(stream));
    beforeMutation(stream->owner);
    discard moveFront(stream->owner, n, NULL, false, NULL);
}

static bool ordinaryCharge(size_t bytes, uint16_t padding, size_t *charge)
{
    size_t capacity;
    return sbufTryComputeCapacity(bytes, padding, &capacity) && sbufTryComputeQueueCharge(capacity, charge);
}

static bool segmentCharge(size_t bytes, uint16_t padding, size_t *charge)
{
    if (! ordinaryCharge(bytes, padding, charge) || *charge > SIZE_MAX - sizeof(input_segment_t))
        return false;
    *charge += sizeof(input_segment_t);
    return true;
}

/* A tier's slack also counts against the hard limit. Use an exact
 * allocation for a tiny split when no tier has that geometry. */
static sbuf_t *ordinaryBuffer(buffer_pool_t *pool, size_t bytes, uint16_t padding)
{
    buffer_pool_fit_t fit;
    size_t            charge;
    if (bufferpoolQueryBestFit(pool, bytes, padding, &fit) && ordinaryCharge(bytes, padding, &charge) &&
        fit.allocation_charge == charge)
        return bufferpoolGetBestFit(pool, bytes, padding);
    return sbufCreateWithPadding(bytes, padding);
}

static const input_segment_t *nextItem(const input_t *view, const input_segment_t *item)
{
    if (item->next)
        return item->next;
    return item != &view->arrival && view->arrival.buf ? &view->arrival : NULL;
}

static bool hasPipeBody(const input_t *view, const input_segment_t *item, size_t bytes)
{
    while (bytes)
    {
        const size_t count = min(bytes, sbufGetLength(item->buf));
        if (count > sbufGetResidentPrefixLength(item->buf))
            return true;
        bytes -= count;
        item = nextItem(view, item);
    }
    return false;
}

static bool oversizedBacking(const sbuf_t *buf)
{
    return ! sbufIsSplice(buf) && sbufGetQueueCharge(buf) > 2U * kTunnelPayloadHandoffBytes &&
           sbufGetLength(buf) <= kTunnelPayloadHandoffBytes;
}

static bool canTransfer(const input_t *view, const sbuf_t *head, size_t bytes, uint16_t padding)
{
    if (sbufGetLength(head) != bytes || sbufGetHeadroom(head) < padding || oversizedBacking(head))
        return false;
    return ! sbufIsSplice(head) || (view->self->chain->supports_splice && sbufGetResidentPrefixLength(head) < bytes);
}

static bool pipeCharge(const buffer_pool_t *pool, size_t bytes, bool append, size_t *charge)
{
    // A new wrapper starts at its control-storage capacity. Appending to
    // a populated pipe only increases logical capacity by the moved bytes.
    if (! append)
        bytes = max(bytes, (size_t) SPLICE_BUFFER_STORAGE_SIZE);
    const uint64_t capacity = (uint64_t) bufferpoolGetSpliceBufferPadding(pool) + bytes;
    return capacity <= UINT32_MAX && sbufTryComputeQueueCharge((size_t) capacity, charge);
}

/* An attempted pipe assembly can run out of kernel slots after moving a
 * prefix. Reserve its overlapping ordinary fallback too. With only enough
 * room for an ordinary destination, choose that representation directly. */
static size_t pipeAssemblyCharge(const buffer_pool_t *pool, size_t bytes, size_t limit, bool append)
{
    buffer_pool_fit_t fit;
    size_t            charge;
    const uint16_t    padding = bufferpoolGetLargeBufferPadding(pool);
    if (bufferpoolGetSpliceBufferPadding(pool) < padding || ! pipeCharge(pool, bytes, append, &charge) ||
        ! bufferpoolQueryBestFit(pool, bytes, padding, &fit) || fit.allocation_charge > SIZE_MAX - charge ||
        max(charge, fit.allocation_charge) > limit)
        return 0;
    return charge + fit.allocation_charge;
}

bool streamReserveTake(stream_input_t *stream, size_t n)
{
    assert(n && n <= streamAvailable(stream));
    input_t *view = stream->owner;
    if (view->take_size == n)
        return true;
    cancelTake(view);
    const input_segment_t *head = firstItem(view);
    while (! sbufGetLength(head->buf))
        head = nextItem(view, head);

    buffer_pool_t *pool    = lineGetBufferPool(view->line);
    const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    if (! canTransfer(view, head->buf, n, padding))
    {
        size_t charge;
        if (! ordinaryCharge(n, padding, &charge))
        {
            dispatchAbort(view->line);
            return false;
        }
        if (view->self->chain->supports_splice && hasPipeBody(view, head, n))
        {
            const size_t assembly = pipeAssemblyCharge(pool, n, SIZE_MAX, false);
            if (assembly && acquire(view, 0, assembly))
            {
                view->take_pipe = true;
                charge          = assembly;
            }
        }
        if (! view->take_pipe && ! acquire(view, 0, charge))
        {
            dispatchAbort(view->line);
            return false;
        }
        view->take_charge = charge;
    }
    view->take_size = n;
    return true;
}

sbuf_t *streamTakeBytes(stream_input_t *stream, size_t n)
{
    input_t *view = stream->owner;
    expirePeek(view);
    if (! streamReserveTake(stream, n))
        return NULL;
    while (! inputLength(view))
        lineReuseBuffer(view->line, detachHead(view));
    if (! view->take_charge)
        return inputTake(view);

    dispatchInputTime(view, inputTimeUS(view));
    buffer_pool_t *pool = lineGetBufferPool(view->line);
    sbuf_t        *out  = view->take_pipe ? bufferpoolGetSpliceBuffer(pool) : NULL;
    if (! out)
        out = ordinaryBuffer(pool, n, bufferpoolGetLargeBufferPadding(pool));
    out = moveFront(view, n, out, false, NULL);
    cancelTake(view);
    return out;
}

static bool canExtend(const input_t *view, size_t n, size_t capacity)
{
    const sbuf_t *first = firstItem(view)->buf;
    return ! sbufIsSplice(first) && sbufGetLength(first) <= n && sbufGetWritableCapacity(first) >= capacity;
}

/* Gather only the requested prefix. Move the old logical charge with the
 * bytes and reserve any incoming, uncharged bytes plus new storage before
 * changing a source. Extending an ordinary first segment avoids copying
 * the entire header again on every one-byte arrival. */
static bool packPrefix(input_t *view, size_t n, size_t capacity, uint16_t padding, bool reuse, size_t *folded)
{
    input_storage_t *store   = &view->delivered;
    size_t           charge  = 0;
    size_t           covered = 0;
    if (reuse)
    {
        assert(canExtend(view, n, capacity));
        covered = inputLength(view);
        if (folded)
            *folded = 1;
        if (covered == n)
            return true;
    }
    else if (! segmentCharge(capacity, padding, &charge))
        return false;
    const size_t fresh = ! view->charged && n > store->bytes ? n - store->bytes : 0;
    if (! acquire(view, fresh, charge))
        return false;

    input_segment_t *head;
    if (reuse)
    {
        head         = store->first;
        store->first = head->next;
        if (! store->first)
            store->last = NULL;
        store->bytes -= covered;
    }
    else
    {
        head          = memoryAllocate(sizeof(*head));
        head->time_us = inputTimeUS(view);
        head->buf     = ordinaryBuffer(lineGetBufferPool(view->line), capacity, padding);
        assert(sbufGetQueueCharge(head->buf) + sizeof(*head) == charge);
    }
    head->buf    = moveFront(view, n - covered, head->buf, true, folded);
    head->next   = store->first;
    store->first = head;
    if (! store->last)
        store->last = head;
    store->bytes += n;
    store->charge += charge;
    return true;
}

size_t streamPrefixExtraCharge(const stream_input_t *stream, size_t n, size_t capacity)
{
    assert(stream->owner->delivered.sensitive && n && n <= streamAvailable(stream) && n <= capacity);
    if (canExtend(stream->owner, n, capacity))
        return 0;
    size_t charge;
    return segmentCharge(capacity, 0, &charge) ? charge : SIZE_MAX;
}

bool streamCompactPrefix(stream_input_t *stream, size_t n, size_t capacity, size_t *folded)
{
    input_t *view = stream->owner;
    assert(view->delivered.sensitive && n && n <= streamAvailable(stream) && n <= capacity);
    beforeMutation(view);
    *folded = 0;
    if (! packPrefix(view, n, capacity, 0, canExtend(view, n, capacity), folded))
    {
        dispatchAbort(view->line);
        return false;
    }
    return true;
}

/* Preserve an arrival boundary when the prefix cannot fit in a splice
 * wrapper's headroom. Byte-only readers can gather just the prefix instead. */
static bool makeResident(input_t *view, input_segment_t *item, size_t bytes)
{
    sbuf_t      *buf      = item->buf;
    const size_t old      = sbufGetQueueCharge(buf);
    const bool   retained = item != &view->arrival;
    const bool   charged  = retained || view->charged;
    size_t       replacement;
    if (bytes <= sbufGetInitialHeadroom(buf))
    {
        sbufSpliceGatherPrefix(buf, bytes);
        replacement = sbufGetQueueCharge(buf);
        if (charged)
            release(view, 0, old - replacement);
    }
    else
    {
        buffer_pool_t *pool    = lineGetBufferPool(view->line);
        const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
        const size_t   length  = sbufGetLength(buf);
        if (! ordinaryCharge(length, padding, &replacement) || ! acquire(view, charged ? 0 : length, replacement))
            return false;
        item->buf = ordinaryBuffer(pool, length, padding);
        sbufSpliceReadToBuffer(buf, item->buf, length);
        lineReuseBuffer(view->line, buf);
        if (charged)
            release(view, 0, old);
        else
            view->charged = true;
    }
    if (retained)
        view->delivered.charge = view->delivered.charge - old + replacement;
    return true;
}

/* A boundary-sensitive reader cannot split off an ordinary header.
 * Borrow a pipe for inspection only if the existing prefix space runs
 * out and an opaque suffix can remain untouched. */
static bool previewPipe(input_t *view, const sbuf_t *buf, size_t bytes, size_t offset)
{
    buffer_pool_t *pool = lineGetBufferPool(view->line);
    size_t         charge;
    if (! pipeCharge(pool, bytes - sbufGetResidentPrefixLength(buf), false, &charge) || ! acquire(view, 0, charge))
        return false;
    const bool copied = sbufSpliceTryPeek(pool, buf, view->peek->data + offset, bytes);
    release(view, 0, charge);
    return copied;
}

static const uint8_t *borrowHead(input_t *view)
{
    assert(sbufGetResidentPrefixLength(firstItem(view)->buf) == inputLength(view));
    view->borrowed_head = true;
    return sbufGetRawPtr(firstItem(view)->buf);
}

/* Grow geometrically for several increasingly long prefixes, but read
 * only the requested bytes. Try the exact request if slack cannot fit. */
static bool reservePeek(input_t *view, size_t n)
{
    input_peek_t *old = view->peek;
    if (old && old->capacity >= n)
        return true;
    const size_t limit = SIZE_MAX - sizeof(*old);
    if (n > limit)
        return false;
    size_t capacity = n;
    if (old && old->capacity <= limit / 2)
        capacity = min(dispatchInputBytes(view), max(n, old->capacity * 2));
    if (! acquire(view, 0, sizeof(*old) + capacity))
    {
        if (capacity == n || ! acquire(view, 0, sizeof(*old) + n))
            return false;
        capacity = n;
    }
    view->peek           = memoryAllocate(sizeof(*old) + capacity);
    view->peek->capacity = capacity;
    view->peek->previous = old;
    return true;
}

const uint8_t *streamPeek(stream_input_t *stream, size_t n)
{
    input_t *view = stream->owner;
    assert(n && n <= streamAvailable(stream));
    if (view->peek_size >= n)
        return view->peek->data;
    input_segment_t *item = view->delivered.first ? view->delivered.first : &view->arrival;
    sbuf_t          *head = item->buf;
    if (n <= sbufGetLength(head) && sbufGetResidentPrefixLength(head) == sbufGetLength(head))
        return borrowHead(view);

    cancelTake(view);
    /* A fully resident item cannot shift again during a longer peek.
     * The destination already supplies contiguous storage. */
    if (n == sbufGetLength(head))
    {
        if (! makeResident(view, item, n))
            goto fail;
        return borrowHead(view);
    }
    if (view->coalesce && canExtend(view, n, n) && packPrefix(view, n, n, 0, true, NULL))
        return borrowHead(view);
    if (view->coalesce && ! view->borrowed_head && hasPipeBody(view, firstItem(view), n) &&
        (n > sbufGetLength(head) || n > sbufGetInitialHeadroom(head)))
    {
        const uint16_t padding = bufferpoolGetLargeBufferPadding(lineGetBufferPool(view->line));
        if (packPrefix(view, n, n, padding, false, NULL))
            return borrowHead(view);
        /* A scratch peek can still fit when retaining the inline
         * arrival would exceed a separate logical byte allowance. */
    }
    /* A splice wrapper's prefix can shift when a longer prefix is
     * gathered in place. Expose a stable copy even for resident bytes. */
    if (! reservePeek(view, n))
        goto fail;
    view->peek_size = n;
    size_t copied   = 0;
    while (copied < n)
    {
        const size_t count = min(n - copied, sbufGetLength(item->buf));
        if (count > sbufGetResidentPrefixLength(item->buf))
        {
            if (count < sbufGetLength(item->buf) && count > sbufGetInitialHeadroom(item->buf) &&
                previewPipe(view, item->buf, count, copied))
                return view->peek->data;
            if (! makeResident(view, item, count))
                goto fail;
        }
        sbufByteCopy(view->peek->data + copied, sbufGetRawPtr(item->buf), count);
        copied += count;
        item = item->next ? item->next : &view->arrival;
    }
    return view->peek->data;

fail:
    dispatchAbort(view->line);
    return NULL;
}

enum
{
    kInputPackBytes = 64U * 1024U,
    kInputPackSlack = 4U * 1024U
};

/* A byte reader can merge tiny private bodies without reading them.
 * Append to an existing inventory pipe when possible. A short transfer
 * can replace that pipe, so cover both possible results in the owner's
 * limit and their simultaneous cost in the line budget. */
static bool packPipeTail(input_t *view, size_t combined, size_t fresh, size_t max_charge)
{
    input_storage_t *store = &view->delivered;
    sbuf_t          *tail  = store->last->buf;
    buffer_pool_t   *pool  = lineGetBufferPool(view->line);
    const size_t     old   = sbufGetQueueCharge(tail);
    const size_t     kept  = store->charge - old;
    if (kept > max_charge)
        return false;
    const bool   append   = sbufIsPooledSplice(tail) && ! sbufGetResidentPrefixLength(tail);
    const size_t assembly = pipeAssemblyCharge(pool, combined, max_charge - kept, append);
    if (! assembly)
        return false;
    const size_t reserve = assembly - (append ? old : 0);
    if (! acquire(view, fresh, reserve))
        return false;
    sbuf_t *out = append ? tail : bufferpoolGetSpliceBuffer(pool);
    if (! out)
    {
        release(view, fresh, reserve);
        return false;
    }
    const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    if (! append)
    {
        out = sbufMoveRangeTo(pool, tail, out, sbufGetLength(tail), combined, padding);
        lineReuseBuffer(view->line, tail);
    }
    sbuf_t *incoming    = view->arrival.buf;
    out                 = sbufMoveRangeTo(pool, incoming, out, sbufGetLength(incoming), combined, padding);
    const size_t charge = sbufGetQueueCharge(out);
    store->last->buf    = out;
    store->charge       = kept + charge;
    release(view, 0, old + reserve - charge);
    return true;
}

/* Reuse ordinary tail space, growing only the last segment geometrically.
 * The old tail and any charged arrival stay charged during replacement. */
static bool packOrdinaryTail(input_t *view, size_t combined, size_t fresh, size_t max_charge)
{
    input_storage_t *store    = &view->delivered;
    sbuf_t          *incoming = view->arrival.buf;
    sbuf_t          *tail     = store->last->buf;
    const size_t     bytes    = sbufGetLength(incoming);
    buffer_pool_t   *pool     = lineGetBufferPool(view->line);
    const uint16_t   padding  = bufferpoolGetLargeBufferPadding(pool);
    if (! sbufIsSplice(tail) && bytes <= sbufGetTailroom(tail))
    {
        if (store->charge > max_charge || ! acquire(view, fresh, 0))
            return false;
    }
    else
    {
        const size_t old  = sbufGetQueueCharge(tail);
        const size_t kept = store->charge - old;
        size_t       capacity =
            min((size_t) kInputPackBytes, min(combined + kInputPackSlack, max(combined, sbufGetLength(tail) * 2)));
        size_t charge;
        if (kept > max_charge || ! ordinaryCharge(capacity, padding, &charge) || charge > max_charge - kept ||
            ! acquire(view, fresh, charge))
        {
            if (capacity == combined || kept > max_charge || ! ordinaryCharge(combined, padding, &charge) ||
                charge > max_charge - kept || ! acquire(view, fresh, charge))
                return false;
            capacity = combined;
        }
        sbuf_t *larger = ordinaryBuffer(pool, capacity, padding);
        larger         = sbufMoveRangeTo(pool, tail, larger, sbufGetLength(tail), combined, padding);
        lineReuseBuffer(view->line, tail);
        tail          = larger;
        store->charge = kept + charge;
        release(view, 0, old);
    }

    store->last->buf = sbufMoveRangeTo(pool, incoming, tail, bytes, combined, padding);
    return true;
}

/* Bound the overhead of many small deliveries without flattening large streams. */
static bool packTail(input_t *view, size_t max_charge)
{
    input_storage_t *store    = &view->delivered;
    sbuf_t          *incoming = view->arrival.buf;
    sbuf_t          *tail     = store->last->buf;
    const size_t     bytes    = sbufGetLength(incoming);
    const size_t     combined = sbufGetLength(tail) + bytes;
    if (combined > kInputPackBytes)
        return false;
    /* Once segment overhead grows, fold small fragments so each byte
     * cannot pin another wrapper. */
    if ((sbufIsSplice(incoming) || sbufIsSplice(tail)) && store->charge - store->bytes <= kInputPackSlack)
        return false;

    const size_t fresh           = view->charged ? 0 : bytes;
    const size_t incoming_charge = view->charged ? sbufGetQueueCharge(incoming) : 0;
    const bool   pipe            = sbufIsSplice(tail) && sbufIsSplice(incoming) && view->self->chain->supports_splice &&
                      hasPipeBody(view, store->last, combined);
    if ((! pipe || ! packPipeTail(view, combined, fresh, max_charge)) &&
        ! packOrdinaryTail(view, combined, fresh, max_charge))
        return false;

    store->bytes += bytes;
    release(view, 0, incoming_charge);
    lineReuseBuffer(view->line, incoming);
    view->arrival.buf = NULL;
    return true;
}

/* A bounded decoder can yield many times on one allocation. Revisit
 * the charged head even on a retry without a new arrival. Halving bounds
 * the cumulative copies while a large batch drains packet by packet. */
static void compactHead(input_t *view)
{
    input_storage_t *store = &view->delivered;
    sbuf_t          *buf   = store->first->buf;
    const size_t     bytes = sbufGetLength(buf);
    if (sbufIsSplice(buf) || sbufGetHeadroom(buf) <= sbufGetInitialHeadroom(buf))
        return;
    const size_t capacity = sbufGetTotalCapacityNoPadding(buf);
    if (capacity <= kInputPackBytes || bytes > capacity / 2)
        return;
    const size_t   old     = sbufGetQueueCharge(buf);
    buffer_pool_t *pool    = lineGetBufferPool(view->line);
    const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    size_t         charge;
    if (! ordinaryCharge(bytes, padding, &charge) || charge >= old || ! acquire(view, 0, charge))
        return;
    sbuf_t *smaller = ordinaryBuffer(pool, bytes, padding);
    sbufMoveTo(smaller, buf, bytes);
    lineReuseBuffer(view->line, buf);
    store->first->buf = smaller;
    store->charge -= old - charge;
    release(view, 0, old);
}

static bool retainArrival(input_t *view, size_t max_charge)
{
    input_storage_t *store = &view->delivered;
    sbuf_t          *buf   = view->arrival.buf;
    if (view->coalesce && store->first)
        compactHead(view);
    if (! buf && store->charge <= max_charge)
        return true;
    if (buf && view->coalesce && store->last && packTail(view, max_charge))
        return true;

    const size_t bytes = buf ? sbufGetLength(buf) : 0;
    const size_t old   = buf ? sbufGetQueueCharge(buf) : 0;
    const size_t extra = sizeof(input_segment_t);
    const bool   fits =
        store->charge <= max_charge && extra <= max_charge - store->charge && old <= max_charge - store->charge - extra;
    const uint16_t padding = bufferpoolGetLargeBufferPadding(lineGetBufferPool(view->line));
    if (! fits && view->coalesce)
    {
        const size_t total = dispatchInputBytes(view);
        size_t       cost;
        if (! segmentCharge(total, padding, &cost) || cost > max_charge)
            return false;
        if (! packPrefix(view, total, total, padding, false, NULL))
        {
            dispatchAbort(view->line);
            return false;
        }
        return true;
    }
    if (! fits)
        return false;

    size_t     charge;
    const bool compact = view->stream.owner && ! store->sensitive && ! sbufIsSplice(buf) &&
                         segmentCharge(bytes, padding, &charge) && charge < old &&
                         (oversizedBacking(buf) || (view->coalesce && old + extra - charge > kInputPackSlack));
    const size_t fresh = view->charged ? 0 : bytes;
    if (compact && acquire(view, fresh, charge))
    {
        sbuf_t *smaller = ordinaryBuffer(lineGetBufferPool(view->line), bytes, padding);
        sbufMoveTo(smaller, buf, bytes);
        lineReuseBuffer(view->line, buf);
        if (view->charged)
            release(view, 0, old);
        buf = smaller;
    }
    else
    {
        charge = old + extra;
        if (! acquire(view, fresh, view->charged ? extra : charge))
        {
            dispatchAbort(view->line);
            return false;
        }
    }
    input_segment_t *item = memoryAllocate(sizeof(*item));
    *item                 = (input_segment_t) {.buf = buf, .time_us = view->arrival.time_us};
    if (store->last)
        store->last->next = item;
    else
        store->first = item;
    store->last = item;
    store->bytes += bytes;
    store->charge += charge;
    store->has_empty |= bytes == 0;
    view->arrival.buf = NULL;
    return true;
}

bool streamSettle(stream_input_t *stream, size_t max_charge)
{
    input_t *view = stream->owner;
    beforeMutation(view);
    return retainArrival(view, max_charge);
}

buffer_budget_cost_t streamRetainedCost(const stream_input_t *stream)
{
    const input_t *view = stream->owner;
    assert(! view->arrival.buf);
    return (buffer_budget_cost_t) {view->delivered.bytes, view->delivered.charge};
}

void dispatchInputClose(input_t *view, bool keep)
{
    beforeMutation(view);
    splicestreamCloseDiscard(&view->discard_fd);
    if (! inputHasItem(view))
        return;
    if (keep && retainArrival(view, SIZE_MAX))
    {
        bindDispatchSlot(view->line, view->self)->input[view->upstream].delivered = view->delivered;
        view->delivered                                                           = (input_storage_t) {0};
        return;
    }
    if (keep && ! view->line->aborting)
        dispatchAbort(view->line);
    while (inputHasItem(view))
        inputDrop(view);
}

bool tunnelInputRequiredCharge(size_t bytes, uint16_t padding, size_t *charge)
{
    if (! bytes)
    {
        *charge = 0;
        return true;
    }
    /* After the initial allowance for opaque pipe fragments, two
     * consecutive packed segments exceed kInputPackBytes. Include
     * segment overhead, growth slack and a possible partial final
     * cache line alongside one whole extraction. */
    size_t       result, overhead;
    const size_t packs = 1 + (bytes - 1) / (kInputPackBytes / 2);
    if (! ordinaryCharge(bytes, padding, &result) || ! segmentCharge(0, padding, &overhead) ||
        bytes > SIZE_MAX - result)
        return false;
    overhead += kInputPackSlack + kCpuLineCacheSizeMin1;
    if (SIZE_MAX - result - bytes < kInputPackSlack || packs > (SIZE_MAX - result - bytes - kInputPackSlack) / overhead)
        return false;
    *charge = result + bytes + kInputPackSlack + packs * overhead;
    return true;
}
