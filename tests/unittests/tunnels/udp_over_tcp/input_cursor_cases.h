#pragma once

#if WW_HAVE_SPLICE && ! defined(NDEBUG)
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#endif

/* Exercise WW's cursor on a stream-only path, using the same real private
 * pipes, read counters, worker and recycle ledger as the framing fixture.
 * The server build receives upstream. The client build receives downstream. */
static struct
{
    unsigned calls, forwards;
    uint64_t first_us, second_us;
    size_t   first_charge, split_charge;
    sbuf_t  *expected;
    bool     pipe, refuse, consume, borrow, discard_empty, append;
} cursor;

static void cursorInit(tunnel_t *self, line_t *l)
{
    discard self;
    discard l;
}

static input_result_t cursorSink(tunnel_t *self, line_t *l, input_t *view)
{
    discard self;
    twfRequire(inputStream(view) && inputLength(view) == 2 && inputTimeUS(view) == cursor.second_us,
               "forwarded suffix lost its arrival or boundary");
    sbuf_t *buf = inputTake(view);
    uint8_t bytes[2];
    twfRequire(buf == cursor.expected && sbufIsSplice(buf) == cursor.pipe, "forward replaced the remaining segment");
    sbufReadRangeToMemory(buf, bytes, sizeof(bytes));
    twfRequire(memcmp(bytes, "ef", sizeof(bytes)) == 0, "forward lost the unread suffix");
    lineReuseBuffer(l, buf);
    ++cursor.forwards;
    return kInputReady;
}

static void cursorSetup(TunnelFlowRoutinePayload receive, bool pipe)
{
    memoryZero(&cursor, sizeof(cursor));
    cursor.pipe = pipe;
    twfWorkerEnvSetupWithBufferSizes(&env, 8192, 1024, 128, 65536, 65536);
    prev = tunnelCreate(NULL, 0, 0);
    node = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    twfRequire(prev && node && next, "construct cursor fixture");
    tunnelBind(prev, node);
    tunnelBind(node, next);
    next->fnInitU    = cursorInit;
    node->fnPayloadU = node->fnPayloadD = receive;
    next->fnPayloadU = prev->fnPayloadD = cursorSink;
    tunnel_t *path[]                    = {prev, node, next};
    chain                               = twfChainCreate(path, ARRAY_SIZE(path), false);
    chain->supports_splice              = WW_HAVE_SPLICE;
    line                                = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(prev, line);
}

static void cursorTeardown(void)
{
    if (lineIsAlive(line))
        tunnelCloseFrom(prev, line);
    twfRequire(! lineInputCost(line, decode_upstream).charge && ! lineInputCost(line, decode_upstream).bytes,
               "cursor cleanup left input costs on the line");
    twfReleaseObservedLine(line);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(node);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    twfWorkerEnvTeardown(&env);
}

static input_result_t cursorSplit(tunnel_t *self, line_t *l, input_t *view)
{
    stream_input_t *stream = inputStream(view);
    twfRequire(stream && ! inputIsRetry(view) && inputLength(view) == 3, "missing fresh stream arrival");
    switch (++cursor.calls)
    {
    case 1:
        cursor.first_us     = inputTimeUS(view);
        cursor.first_charge = inputCharge(view) + tunnelInputSegmentSize();
        twfRequire(streamAvailable(stream) == 3 && ! lineInputCost(l, decode_upstream).charge,
                   "inline delivery allocated a queue record");
        return kInputReady;
    case 2:
        cursor.second_us = streamArrivalTimeUS(stream);
        twfRequire(streamArrival(stream) == cursor.expected && inputTimeUS(view) == cursor.first_us,
                   "arrival replaced an earlier segment");
        // A self submission waits behind this callback, even while we mutate the cursor.
        decode(self, l, ordinary("ghi", 3));
        twfRequire(lineQueuedPayloadCount(l, decode_upstream) == 1 && streamAvailable(stream) == 6,
                   "a queued submission became visible too early");
        break;
    default:
        twfRequire(cursor.calls == 3 && cursor.forwards == 1 && streamAvailable(stream) == 3,
                   "the third delivery overtook the suffix");
        const uint8_t *third = streamPeek(stream, 3);
        twfRequire(third && memcmp(third, "ghi", 3) == 0, "wrong final delivery");
        inputDrop(view);
        return kInputReady;
    }

    measuring           = true;
    measured_reads      = 0;
    const uint8_t *one  = streamPeek(stream, 1);
    twfRequire(one && *one == 'a', "wrong first byte");
    const uint8_t *four = streamPeek(stream, 4);
    twfRequire(four && ! memcmp(four, "abcd", 4), "gather lost the first byte");
    for (unsigned repeat = 0; repeat < 2; ++repeat)
    {
        const uint8_t *header = streamPeek(stream, 4);
        twfRequire(header && memcmp(header, "abcd", 4) == 0 && streamAvailable(stream) == 6 && inputLength(view) == 3,
                   "peek changed the cursor or the first boundary");
    }
    twfRequire(measured_reads == (cursor.pipe ? 3U : 0U), "repeated peek read past the requested prefix");
    const size_t   first_scratch = lineInputCost(l, decode_upstream).charge;
    const uint8_t *five          = streamPeek(stream, 5);
    twfRequire(five && ! memcmp(five, "abcde", 5) && measured_reads == (cursor.pipe ? 4U : 0U) &&
                   lineInputCost(l, decode_upstream).charge == first_scratch + 1,
               "growing a peek lost bytes or kept the previous scratch allocation");
    measuring = false;
    streamConsume(stream, 2);
    twfRequire(streamAvailable(stream) == 4 && inputLength(view) == 1 && inputTimeUS(view) == cursor.first_us,
               "consume lost the original arrival");
    const size_t cost = lineInputCost(l, decode_upstream).charge;
    twfRequire(streamReserveTake(stream, 2) && lineInputCost(l, decode_upstream).charge > cost,
               "a cross-segment split ran without overlap space");
    streamCancelTake(stream);
    twfRequire(lineInputCost(l, decode_upstream).charge == cost && streamAvailable(stream) == 4,
               "grant cancellation consumed input or leaked space");
    sbuf_t *piece = streamTakeBytes(stream, 2);
    uint8_t bytes[2];
    twfRequire(piece && sbufGetHeadroom(piece) >= 128 && sbufGetLength(piece) == 2, "short take or lost padding");
    sbufReadRangeToMemory(piece, bytes, sizeof(bytes));
    twfRequire(memcmp(bytes, "cd", 2) == 0 && streamAvailable(stream) == 2 && inputTimeUS(view) == cursor.second_us,
               "cross-segment extraction moved to the wrong position");
    lineReuseBuffer(l, piece);
    inputForward(view);
    twfRequire(! inputHasItem(view) && ! streamAvailable(stream), "unadmitted bytes leaked into the view");
    return kInputReady;
}

static input_result_t cursorEmpties(tunnel_t *self, line_t *l, input_t *view)
{
    discard         self;
    stream_input_t *stream = inputStream(view);
    if (++cursor.calls < 5)
        return kInputReady;
    twfRequire(inputHasItem(view) && ! inputLength(view) && streamAvailable(stream) == 4,
               "a byte count hid the leading empty arrival");
    const uint8_t *bytes = streamPeek(stream, 4);
    twfRequire(bytes && ! memcmp(bytes, "abcd", 4) && ! inputLength(view), "peek moved past a real empty item");
    if (cursor.discard_empty)
    {
        streamDiscardEmpty(stream);
        twfRequire(inputLength(view) == 2 && streamAvailable(stream) == 4, "empty retirement lost the header");
        inputDrop(view);
        twfRequire(inputLength(view) == 2 &&
                       lineInputCost(l, decode_upstream).charge == inputCharge(view) + tunnelInputSegmentSize(),
                   "interior empty item or scratch survived retirement");
        inputDrop(view);
        twfRequire(! inputHasItem(view), "empty arrival remained after retiring the stored empties");
        return kInputReady;
    }
    if (cursor.consume)
        streamConsume(stream, 3);
    else
    {
        sbuf_t *piece = streamTakeBytes(stream, 3);
        uint8_t output[3];
        twfRequire(piece && sbufGetLength(piece) == 3, "take stopped at an empty arrival");
        sbufReadRangeToMemory(piece, output, sizeof(output));
        twfRequire(! memcmp(output, "abc", 3), "take lost the bytes after an empty arrival");
        lineReuseBuffer(l, piece);
    }
    const uint8_t *last = streamPeek(stream, 1);
    twfRequire(last && *last == 'd' && inputLength(view) == 1, "wrong partial item after empty segments");
    streamConsume(stream, 1);
    twfRequire(inputHasItem(view) && ! inputLength(view) && ! streamAvailable(stream),
               "an exact byte consume discarded a later empty item");
    sbuf_t *end = inputTake(view);
    twfRequire(end == cursor.expected && ! inputHasItem(view), "end item changed identity or replayed");
    lineReuseBuffer(l, end);
    return kInputReady;
}

static input_result_t cursorOverlap(tunnel_t *self, line_t *l, input_t *view)
{
    discard self;
    ++cursor.calls;
    stream_input_t *stream = inputStream(view);
    twfRequire(stream && streamSettle(stream, SIZE_MAX), "retain split source");
    const size_t active = lineInputCost(l, decode_upstream).charge;
    twfRequire(active == cursor.first_charge, "wrong retained charge");
    if (cursor.refuse)
    {
        twfRequire(! streamTakeBytes(stream, 2) && l->aborting && streamAvailable(stream) == 6 &&
                       inputLength(view) == 6 && lineInputCost(l, decode_upstream).charge == active,
                   "failed split consumed bytes, leaked a reservation or missed Abort");
        return kInputReady;
    }
    twfRequire(streamReserveTake(stream, 2) && streamReserveTake(stream, 2) &&
                   lineInputCost(l, decode_upstream).charge == active + cursor.split_charge,
               "reserving an exact fit twice did not reuse the grant");
    sbuf_t *piece = streamTakeBytes(stream, 2);
    twfRequire(piece && ! sbufIsSplice(piece) && memcmp(sbufGetRawPtr(piece), "ab", 2) == 0,
               "a fitting ordinary split unexpectedly failed");
    lineReuseBuffer(l, piece);
    twfRequire(lineInputCost(l, decode_upstream).charge == active - (cursor.pipe ? 2 : 0) &&
                   lineInputCost(l, decode_upstream).bytes == 4,
               "partial consumption released the wrong storage");
    piece = streamTakeBytes(stream, 4);
    twfRequire(piece == cursor.expected && ! lineInputCost(l, decode_upstream).charge,
               "a whole segment transfer allocated, copied or leaked");
    lineReuseBuffer(l, piece);
    return kInputReady;
}

#if WW_HAVE_SPLICE
static input_result_t cursorReservedPipe(tunnel_t *self, line_t *l, input_t *view)
{
    discard         self;
    stream_input_t *stream = inputStream(view);
    const size_t    length = inputLength(view);
    twfRequire(streamSettle(stream, SIZE_MAX) && inputHeadroom(view) == 128 && streamReserveTake(stream, length) &&
                   ! l->aborting,
               "could not reserve a direct transfer with exact padding");
    if (++cursor.calls == 1)
    {
        sbuf_t *body = streamTakeBytes(stream, length);
        twfRequire(body == cursor.expected && ! inputHasItem(view), "matching take replaced the reserved pipe");
        lineReuseBuffer(l, body);
        return kInputReady;
    }

    /* A one-byte peek would leave only 127 of the required 128 bytes
     * of padding. Reject this order before touching the pipe. */
#ifndef NDEBUG
    pid_t child = fork();
    twfRequire(child >= 0, "could not isolate invalid peek");
    if (child == 0)
    {
        const struct rlimit no_core = {0, 0};
        twfRequire(setrlimit(RLIMIT_CORE, &no_core) == 0, "disable expected assertion core dump");
        discard streamPeek(stream, 1);
        _Exit(0);
    }
    int status;
    twfRequire(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT,
               "peek during a reservation did not assert");
    streamCancelTake(stream);
    const uint8_t *prefix = streamPeek(stream, 1);
    twfRequire(prefix && *prefix == wire[0] && inputHeadroom(view) == 127, "cancel did not permit a fresh peek");
    inputDrop(view);
#else
    twfRequire(! streamPeek(stream, 1) && l->aborting && inputHeadroom(view) == 128,
               "invalid peek consumed reserved padding or failed to abort");
#endif
    return kInputReady;
}

static void testCursorReservedPipe(void)
{
    twfSetCase("a direct take owns the pipe padding until transfer or cancellation");
    cursorSetup(cursorReservedPipe, true);
    buffer_budget_t budget;
    cursor.expected   = input(wire, 4096, true, 0);
    const size_t held = sbufGetQueueCharge(cursor.expected) + tunnelInputSegmentSize();
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {4096, held + 64});
    twfRequire(lineTryRebindBudget(prev, line, decode_upstream, &budget, SIZE_MAX), "bind direct take budget");
    decode(node, line, cursor.expected);
    twfRequire(! line->aborting && ! budget.used.charge, "reserved take did not settle");
    decode(node, line, input(wire, 4096, true, 0));
    twfRequire(cursor.calls == 2, "missed reserved pipe case");
    cursorTeardown();
    bufferbudgetAssertEmpty(&budget);
}

static input_result_t cursorMixed(tunnel_t *self, line_t *l, input_t *view)
{
    discard         self;
    stream_input_t *stream = inputStream(view);
    streamDiscardEmpty(stream);
    if (++cursor.calls == 1)
        return kInputReady;
    if (cursor.borrow)
    {
        const uint8_t *one = streamPeek(stream, 1);
        twfRequire(one && *one == 'a', "mixed gather lost the first byte");
    }
    const uint8_t *header = streamPeek(stream, 4);
    twfRequire(header && ! memcmp(header, "abcd", 4), "mixed gather lost the prefix or required retaining live input");
    /* A delimiter was found before the end of the peek. Preserve the
     * residual resident bytes and restore full padding on extraction. */
    streamConsume(stream, 2);
    sbuf_t *body = streamTakeBytes(stream, 3);
    twfRequire(body && sbufGetHeadroom(body) >= 128 && sbufGetLength(body) == 3,
               "a partial header consume lost onward padding");
    sbufReadRangeToMemory(body, plain, 3);
    twfRequire(! memcmp(plain, "cde", 3), "a partial header consume lost resident body bytes");
    lineReuseBuffer(l, body);
    return kInputReady;
}

static void testCursorMixed(void)
{
    for (unsigned borrow = 0; borrow <= 1; ++borrow)
    {
        twfSetCase("mixed prefix after an earlier peek or without logical retention space");
        cursorSetup(cursorMixed, true);
        cursor.borrow = borrow;
        buffer_budget_t budget;
        bufferbudgetInit(&budget, (buffer_budget_cost_t) {borrow ? 5 : 1, 8192});
        twfRequire(lineTryRebindBudget(prev, line, decode_upstream, &budget, SIZE_MAX), "bind mixed input budget");
        sbuf_t *first = ordinary("a", 1);
        if (borrow)
        {
            const size_t gap = sbufGetTailroom(first);
            sbufSetLength(first, gap + 1);
            sbufShiftRight(first, gap);
            sbufGetMutablePtr(first)[0] = 'a';
        }
        decode(node, line, first);
        decode(node, line, input("bcde", 4, true, 0));
        twfRequire(cursor.calls == 2 && ! line->aborting, "mixed gather failed the line");
        cursorTeardown();
        bufferbudgetAssertEmpty(&budget);
    }
}

static input_result_t cursorResidentRange(tunnel_t *self, line_t *l, input_t *view)
{
    discard         self;
    stream_input_t *stream = inputStream(view);
    const size_t    count  = ++cursor.calls;
    sbuf_t         *body   = streamTakeBytes(stream, count);
    twfRequire(body && sbufGetLength(body) == count && sbufGetHeadroom(body) >= 128 &&
                   sbufIsSplice(body) == (count > 4 && cursor.pipe),
               "range selection used bytes outside the request or lost onward padding");
    sbufReadRangeToMemory(body, plain, count);
    lineReuseBuffer(l, body);
    twfRequire(streamAvailable(stream) == 8 - count, "range consumed its suffix");
    sbuf_t *suffix = inputTake(view);
    twfRequire(suffix == cursor.expected, "split replaced the source pipe");
    sbufReadRangeToMemory(suffix, plain + count, 8 - count);
    twfRequire(! memcmp(plain, "abcdPIPE", 8), "resident split changed bytes");
    lineReuseBuffer(l, suffix);
    return kInputReady;
}

static void testCursorResidentRanges(void)
{
    twfSetCase("only pipe bytes in the requested range can select pipe output");
    cursorSetup(cursorResidentRange, true);
    for (unsigned count = 1; count <= 6; ++count)
    {
        cursor.expected                   = input("abcdPIPE", 8, true, 4);
        test_splice_inventory_hold_t held = {0};
        if (count == 6)
        {
            cursor.pipe = false;
            held        = testSpliceInventoryHoldAvailable(env.pool);
            twfRequire(! bufferpoolGetSpliceBuffer(env.pool), "expected pipe checkout refusal");
        }
        decode(node, line, cursor.expected);
        testSpliceInventoryReleaseHeld(&held);
        twfRequire(cursor.calls == count && ! line->aborting, "range did not complete");
    }
    cursorTeardown();
}

static input_result_t cursorSparse(tunnel_t *self, line_t *l, input_t *view)
{
    discard         self;
    stream_input_t *stream = inputStream(view);
    streamDiscardEmpty(stream);
    const size_t count = ++cursor.calls;
    twfRequire(streamAvailable(stream) == count && streamSettle(stream, SIZE_MAX),
               "retaining tiny byte fragments lost data");
    const buffer_budget_cost_t retained = streamRetainedCost(stream);
    twfRequire(retained.bytes == count && retained.charge < 8192 &&
                   retained.charge == lineInputCost(l, decode_upstream).charge,
               "tiny private pipes exhausted storage or lost a charge");
    if (count < 128)
        return kInputReady;
    sbuf_t *body = streamTakeBytes(stream, count);
    twfRequire(body && sbufGetLength(body) == count, "short take after coalescing private pipes");
    sbufReadRangeToMemory(body, plain, count);
    twfRequire(! memcmp(plain, wire, count), "coalescing changed the order of pipe bytes");
    lineReuseBuffer(l, body);
    return kInputReady;
}

static void testCursorSparse(void)
{
    for (unsigned mixed = 0; mixed < 2; ++mixed)
    {
        twfSetCase("byte reader bounds tiny private pipes and mixed tails");
        cursorSetup(cursorSparse, true);
        for (size_t i = 0; i < 128; ++i)
        {
            wire[i]          = (uint8_t) i;
            const bool queue = (i % 3) == 0;
            if (queue)
                tunnelHoldInput(node, line, decode_upstream);
            decode(node, line, input(wire + i, 1, ! mixed || i % 2, 0));
            if (queue)
            {
                twfRequire(lineQueuedPayloadCount(line, decode_upstream) == 1, "tiny pipe failed to queue");
                tunnelReleaseInput(node, line, decode_upstream);
            }
        }
        twfRequire(cursor.calls == 128 && ! lineInputCost(line, decode_upstream).charge,
                   "private pipe coalescing left input behind");
        cursorTeardown();
    }
}

static input_result_t cursorPipeTail(tunnel_t *self, line_t *l, input_t *view)
{
    discard         self;
    stream_input_t *stream = inputStream(view);
    if (++cursor.calls < 2U + cursor.append)
        return kInputReady;

    streamDiscardEmpty(stream);
    measuring      = true;
    measured_reads = 0;
    if (cursor.split_charge)
        twfRequire(! streamSettle(stream, cursor.split_charge - 1) && streamAvailable(stream) == 2 && ! l->aborting,
                   "protocol limit refusal consumed bytes or failed the line");
    twfRequire(streamSettle(stream, cursor.split_charge ? cursor.split_charge : SIZE_MAX),
               "tiny pipe tail could not settle");
    if (cursor.split_charge)
        twfRequire(streamRetainedCost(stream).charge == cursor.split_charge,
                   "tail did not settle at the exact protocol limit");
    measuring = false;
    if (cursor.append)
        inputDrop(view); // Leading item supplied only the packing pressure.
    const buffer_budget_cost_t cost = lineInputCost(l, decode_upstream);
    twfRequire(cost.bytes == 2 && cost.charge == inputCharge(view) + tunnelInputSegmentSize() &&
                   inputLength(view) == 2 && measured_reads == (cursor.pipe ? 0U : 2U),
               "pipe merge lost its charge, read a feasible body or missed ordinary fallback");
    sbuf_t *body = inputTake(view);
    twfRequire(sbufIsSplice(body) == cursor.pipe && ! inputHasItem(view) && ! lineInputCost(l, decode_upstream).charge,
               "merged tail had the wrong representation or retained a charge");
    sbufReadRangeToMemory(body, plain, 2);
    twfRequire(! memcmp(plain, "ab", 2), "pipe tail fallback reordered input");
    lineReuseBuffer(l, body);
    return kInputReady;
}

static void testCursorPipeTail(bool append)
{
    for (unsigned queued = 0; queued <= 1; ++queued)
    {
        for (unsigned mode = 0; mode < (append ? 3U : 4U); ++mode)
        {
            twfSetCase("pipe tail merge under line, inventory and protocol limits");
            cursorSetup(cursorPipeTail, mode == 0 || (append && mode == 2));
            cursor.append = append;
            // Padding alone puts this tiny source above the 4 KiB packing threshold.
            sbuf_t *first = twfTrackAcquired(testSpliceSourceBuffer(4096, 1));
            twfRequire(write(sbufSpliceMetadata(first).pipefd[1], "a", 1) == 1, "populate first pipe");
            first->capacity = first->initial_headroom + 1U;
            sbufSetLength(first, 1);
            decode(node, line, first);
            if (append)
                decode(node, line, input("a", 1, true, 0));
            sbuf_t           *second = input("b", 1, true, 0);
            buffer_pool_fit_t fit;
            twfRequire(bufferpoolQueryBestFit(env.pool, 2, 128, &fit), "pipe merge fallback geometry");
            if (mode == 3)
            {
                /* The line can cover both outcomes. The protocol can retain
                 * only an exact ordinary allocation plus the segment. */
                size_t capacity;
                twfRequire(sbufTryComputeCapacity(2, 128, &capacity) &&
                               sbufTryComputeQueueCharge(capacity, &cursor.split_charge) &&
                               cursor.split_charge < fit.allocation_charge,
                           "protocol ceiling must exclude the pooled fallback");
                cursor.split_charge += tunnelInputSegmentSize();
            }
            const size_t sources =
                lineInputCost(line, decode_upstream).charge + (queued ? sbufGetQueueCharge(second) : 0);
            const size_t    overlap = (append ? 1 : sbufGetAllocationCharge(second)) + fit.allocation_charge;
            buffer_budget_t budget;
            bufferbudgetInit(&budget, (buffer_budget_cost_t) {2U + append, sources + overlap - (mode == 1)});
            twfRequire(lineTryRebindBudget(prev, line, decode_upstream, &budget, SIZE_MAX), "bind pipe merge budget");
            test_splice_inventory_hold_t held = {0};
            if (mode == 2)
                held = testSpliceInventoryHoldAvailable(env.pool);
            if (queued)
                tunnelHoldInput(node, line, decode_upstream);
            decode(node, line, second);
            if (queued)
                tunnelReleaseInput(node, line, decode_upstream);
            testSpliceInventoryReleaseHeld(&held);
            twfRequire(cursor.calls == 2U + append && ! line->aborting, "pipe tail merge failed the line");
            cursorTeardown();
            bufferbudgetAssertEmpty(&budget);
        }
    }
}

static input_result_t cursorShortHeadroom(tunnel_t *self, line_t *l, input_t *view)
{
    discard         self;
    stream_input_t *stream   = inputStream(view);
    const bool      preserve = ++cursor.calls != 2;
    if (cursor.calls == 4)
    {
        streamDiscardEmpty(stream);
        const uint8_t *all = streamPeek(stream, 512);
        twfRequire(all && ! memcmp(all, wire, 512) && lineInputCost(l, decode_upstream).charge == cursor.split_charge,
                   "peeking a whole item required an extra copy or descriptor");
        inputDrop(view);
        return kInputReady;
    }
    if (! preserve)
        streamDiscardEmpty(stream);
    measured_reads = 0;
    measuring      = true;
    for (unsigned repeat = 0; repeat < 2; ++repeat)
    {
        const uint8_t *header = streamPeek(stream, 256);
        twfRequire(header && memcmp(header, wire, 256) == 0 && streamAvailable(stream) == 512,
                   "short headroom changed the requested header");
    }
    measuring = false;
#if WW_HAVE_TEE
    const bool retain_pipe = cursor.calls < 3;
#else
    const bool retain_pipe = ! preserve;
#endif
    twfRequire(measured_reads == (retain_pipe ? 256U : 512U),
               "unexpected body read while inspecting a short-headroom header");
    if (! preserve)
        streamConsume(stream, 256);
    const size_t offset = preserve ? 0 : 256;
    sbuf_t      *buf    = inputTake(view);
    twfRequire((! retain_pipe || buf == cursor.expected) && sbufGetLength(buf) == 512 - offset &&
                   sbufIsSplice(buf) == retain_pipe,
               "short headroom replaced the source pipe or broke its boundary");
    sbufReadRangeToMemory(buf, plain, 512 - offset);
    twfRequire(memcmp(plain, wire + offset, 512 - offset) == 0, "peek lost bytes from the private pipe");
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void testCursorShortHeadroom(void)
{
    twfSetCase("peek beyond wrapper headroom with and without arrival boundaries");
    cursorSetup(cursorShortHeadroom, true);
    for (size_t i = 0; i < 512; ++i)
        wire[i] = (uint8_t) (i ^ (i >> 8));
    test_splice_inventory_hold_t held = {0};
    buffer_budget_t              budget;
    for (unsigned i = 0; i < 4; ++i)
    {
        if (i == 2)
            held = testSpliceInventoryHoldAvailable(env.pool);
        if (i == 3)
        {
            testSpliceInventoryReleaseHeld(&held);
            size_t capacity;
            twfRequire(sbufTryComputeCapacity(512, 128, &capacity) &&
                           sbufTryComputeQueueCharge(capacity, &cursor.split_charge),
                       "whole peek geometry");
            bufferbudgetInit(&budget, (buffer_budget_cost_t) {512, cursor.split_charge});
            twfRequire(lineTryRebindBudget(prev, line, decode_upstream, &budget, SIZE_MAX), "bind whole peek budget");
        }
        sbuf_t *buf = twfTrackAcquired(testSpliceSourceBuffer(0, 512));
        twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], wire, 512) == 512, "populate short-headroom pipe");
        buf->capacity = 512;
        sbufSetLength(buf, 512);
        cursor.expected = buf;
        decode(node, line, buf);
    }
    twfRequire(cursor.calls == 4, "short-headroom input was not delivered");
    cursorTeardown();
    bufferbudgetAssertEmpty(&budget);
}
#endif

static void testInputCursor(void)
{
#if WW_HAVE_SPLICE
    testCursorReservedPipe();
    testCursorMixed();
    testCursorResidentRanges();
    testCursorSparse();
    testCursorPipeTail(false);
    testCursorPipeTail(true);
    testCursorShortHeadroom();
#endif
    for (unsigned pipe = 0; pipe <= WW_HAVE_SPLICE; ++pipe)
    {
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            twfSetCase("byte operations cross leading and interior empties or explicitly retire all empties");
            cursorSetup(cursorEmpties, pipe);
            cursor.consume       = mode == 1;
            cursor.discard_empty = mode == 2;
            decode(node, line, input("", 0, pipe, 0));
            decode(node, line, input("ab", 2, pipe, 0));
            decode(node, line, input("", 0, pipe, 0));
            decode(node, line, input("cd", 2, pipe, 0));
            cursor.expected = input("", 0, pipe, 0);
            decode(node, line, cursor.expected);
            twfRequire(cursor.calls == 5 && ! lineInputCost(line, decode_upstream).charge, "empty item left a charge");
            cursorTeardown();
        }
        twfSetCase("shared stream cursor, charged prefix and hidden third arrival");
        cursorSetup(cursorSplit, pipe);
        decode(node, line, input("abc", 3, pipe, 1));
        twfRequire(lineInputCost(line, decode_upstream).charge == cursor.first_charge &&
                       tunnelInputBytes(node, line, decode_upstream) == 3,
                   "retention lost its allocation or descriptor");
        cursor.expected = input("def", 3, pipe, 0);
        decode(node, line, cursor.expected);
        twfRequire(cursor.calls == 3 && cursor.forwards == 1 && ! lineInputCost(line, decode_upstream).charge,
                   "shared cursor missed a delivery or left data behind");
        cursorTeardown();
        for (unsigned refuse = 0; refuse <= 1; ++refuse)
        {
            twfSetCase("split overlap at exact charge and one byte short");
            cursorSetup(cursorOverlap, pipe);
            cursor.refuse       = refuse;
            cursor.expected     = input("abcdef", 6, pipe, 0);
            cursor.first_charge = sbufGetQueueCharge(cursor.expected) + tunnelInputSegmentSize();
            size_t capacity;
            twfRequire(sbufTryComputeCapacity(2, 128, &capacity) &&
                           sbufTryComputeQueueCharge(capacity, &cursor.split_charge),
                       "fixture split geometry");
            buffer_budget_t budget;
            bufferbudgetInit(&budget, (buffer_budget_cost_t) {6, cursor.first_charge + cursor.split_charge - refuse});
            twfRequire(lineTryRebindBudget(prev, line, decode_upstream, &budget, SIZE_MAX), "fixture overlap budget");
            decode(node, line, cursor.expected);
            twfRequire(cursor.calls == 1 && line->aborting == cursor.refuse, "wrong split admission outcome");
            cursorTeardown();
            bufferbudgetAssertEmpty(&budget);
        }
    }
}
