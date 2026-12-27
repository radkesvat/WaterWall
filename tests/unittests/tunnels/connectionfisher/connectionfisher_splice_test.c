/* Real private-pipe startup/relay, coalesced-body boundaries, queue admission,
 * retirement and reentrant close. Oracle reads are excluded from relay reads.
 * CTest: waterwall.connectionfisher{client,server}_{splice,no_splice}_unit
 */
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/splice_source.h"

#ifdef TEST_FISHER_SERVER
#include "ConnectionFisherServer/interface.h"
#include "ConnectionFisherServer/structure.h"
#define nodeGet     nodeConnectionFisherServerGet
#define nodeCreate  connectionfisherserverTunnelCreate
#define MAX_PENDING kConnectionFisherServerMaxPendingBytes
#define MAX_CHARGE  kConnectionFisherServerMaxPendingCharge
#define MARKER      "FISH?"
#else
#include "ConnectionFisherClient/interface.h"
#include "ConnectionFisherClient/structure.h"
#define nodeGet     nodeConnectionFisherClientGet
#define nodeCreate  connectionfisherclientTunnelCreate
#define MAX_PENDING kConnectionFisherMaxPendingUpBytes
#define MAX_CHARGE  kConnectionFisherMaxPendingCharge
#define MARKER      "FISH!"
#endif

#include <unistd.h>

static twf_worker_env_t env;
static tunnel_chain_t  *chain;
static node_t           metadata;
static tunnel_t        *node, *prev, *next;
static line_t          *main_line;
#ifndef TEST_FISHER_SERVER
static line_t *children[3];
static unsigned probes;
#endif
static uint8_t  output[2][3 * 1024 * 1024];
static size_t   lengths[2], reads;
static unsigned calls[2], pipe_calls[2], finishes[2], inits;
static bool     measuring, nested, close_output;
#ifdef TEST_FISHER_SERVER
static bool queue_during_init;
#else
static bool fail_queue;
#endif
static sbuf_t  *expected_identity;

ssize_t __real_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes)
{
    const ssize_t result = __real_read(fd, destination, bytes);
    if (measuring && result > 0)
        reads += (size_t) result;
    return result;
}

#ifndef TEST_FISHER_SERVER
bool __real_bufferqueueTryPushBack(buffer_queue_t *queue, sbuf_t **buf);
bool __wrap_bufferqueueTryPushBack(buffer_queue_t *queue, sbuf_t **buf);
bool __wrap_bufferqueueTryPushBack(buffer_queue_t *queue, sbuf_t **buf)
{
    return ! fail_queue && __real_bufferqueueTryPushBack(queue, buf);
}

#endif

sbuf_t *__real_sbufDuplicate(const sbuf_t *buf);
sbuf_t *__wrap_sbufDuplicate(const sbuf_t *buf);
sbuf_t *__wrap_sbufDuplicate(const sbuf_t *buf)
{
    return twfTrackAcquired(__real_sbufDuplicate(buf));
}

sbuf_t *__real_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second);
sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second);
sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second)
{
    sbuf_t *merged = __real_sbufAppendMerge(pool, first, second);
    /* Internal disposal in buffer_pool.c bypasses the reuse linker wrapper. */
    twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, second);
    twfLedgerRemember(g_twf_buffers.recycled, &g_twf_buffers.recycled_count, second, "too many merged buffers");
    if (merged != first)
    {
        twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, first);
        twfTrackAcquired(merged);
    }
    return merged;
}

static sbuf_t *input(const void *data, uint32_t length, bool pipe)
{
#if WW_HAVE_SPLICE
    if (pipe)
    {
        /* Keep the private body within one page, independent of host pipe size. */
        const uint32_t body = min(length, 2048U), prefix = length - body;
        sbuf_t        *buf;
        if (prefix <= 128)
            buf = bufferpoolGetSpliceBuffer(env.pool);
        else
        {
            buf = twfTrackAcquired(sbufCreateSplice((uint16_t) (prefix + 128)));
            twfRequire(testSpliceSourceInitPipe(buf) == 0, "create resident-prefix pipe");
            buf->flags |= kSbufFlagSplice;
        }
        twfRequire(buf != NULL && prefix <= UINT16_MAX - 128, "create exclusive splice input");
        twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], (const uint8_t *) data + prefix, body) == (ssize_t) body,
                   "populate private body");
        buf->capacity = buf->initial_headroom + body;
        sbufSetLength(buf, body);
        sbufShiftLeft(buf, prefix);
        memoryCopy(sbufGetMutablePtr(buf), data, prefix);
        return buf;
    }
#else
    discard pipe;
#endif
    sbuf_t *buf = bufferpoolGetBestFit(env.pool, length, 128);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    sbufSetLength(buf, length);
    return buf;
}

static void upstream(sbuf_t *buf)
{
    tunnelUpstreamPayload(node, main_line, buf);
}

static void downstream(sbuf_t *buf)
{
#ifdef TEST_FISHER_SERVER
    tunnelDownstreamPayload(node, main_line, buf);
#else
    tunnelDownstreamPayload(node, children[0], buf);
#endif
}

static void handshake(sbuf_t *buf)
{
#ifdef TEST_FISHER_SERVER
    upstream(buf);
#else
    downstream(buf);
#endif
}

static void finish(tunnel_t *t, line_t *l)
{
    ++finishes[t == prev ? 1 : 0];
    twfRequire(lineIsAlive(l), "retired peer received Finish");
}

static void noop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static void capture(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const unsigned side          = t == prev ? 1 : 0;
    const uint32_t length        = sbufGetLength(buf);
    line_t        *expected_line = main_line;
#ifndef TEST_FISHER_SERVER
    if (! side && probes < ARRAY_SIZE(children))
    {
        twfRequire(l == children[probes] && length == 5 && memoryCompare(sbufGetRawPtr(buf), "FISH?", 5) == 0,
                   "misdirected or malformed candidate probe");
        ++probes;
        lineReuseBuffer(l, buf);
        return;
    }
    if (! side)
        expected_line = children[0];
#endif
    twfRequire(l == expected_line, "payload crossed the wrong line role");
#ifdef TEST_FISHER_SERVER
    if (side && length == 5)
    {
        twfRequire(! sbufIsSplice(buf) && memcmp(sbufGetRawPtr(buf), "FISH!", 5) == 0, "probe reply changed");
        lineReuseBuffer(l, buf);
        if (nested)
        {
            nested = false;
            upstream(input("N", 1, WW_HAVE_SPLICE));
        }
        return;
    }
#endif
    if (expected_identity != NULL)
        twfRequire(buf == expected_identity, "ready relay replaced the owned payload");
    twfRequire(length <= sizeof(output[side]) - lengths[side], "capture overflow");
    ++calls[side];
    pipe_calls[side] += sbufIsSplice(buf);
    const bool saved = measuring;
    measuring        = false;
    sbufReadRangeToMemory(buf, output[side] + lengths[side], length);
    lineReuseBuffer(l, buf);
    measuring = saved;
    lengths[side] += length;
#ifndef TEST_FISHER_SERVER
    if (side && nested)
    {
        nested = false;
        downstream(input("N", 1, WW_HAVE_SPLICE));
    }
#endif
    if (close_output)
        tunnelCloseFrom(t, l);
}

#ifdef TEST_FISHER_SERVER
static sbuf_t *chargedInput(size_t charge)
{
    const uint16_t padding = 64 + (charge % 64);
    sbuf_t        *buf     = twfTrackAcquired(sbufCreateWithPadding(charge - 64 - padding, padding));
    sbufSetLength(buf, 1);
    sbufWrite(buf, "N", 1);
    twfRequire(sbufGetQueueCharge(buf) == charge, "charge fixture geometry changed");
    return buf;
}
#endif

static void init(tunnel_t *t, line_t *l)
{
#ifndef TEST_FISHER_SERVER
    twfRequire(inits < ARRAY_SIZE(children) && l != main_line, "unexpected child Init");
    children[inits] = l;
    lineRef(l);
#endif
    ++inits;
    tunnelPrevDownstreamEst(t, l);
#ifdef TEST_FISHER_SERVER
    if (queue_during_init)
    {
        sbuf_t *buf = bufferpoolGetBestFit(env.pool, kTunnelPayloadHandoffBytes, 128);
        sbufSetLength(buf, kTunnelPayloadHandoffBytes);
        memorySet(sbufGetMutablePtr(buf), 'B', kTunnelPayloadHandoffBytes);
        upstream(buf);
        upstream(chargedInput(MAX_CHARGE - MAX_PENDING));
        upstream(input("X", 1, WW_HAVE_SPLICE));
        twfRequire(lineCanStartWork(l, node) && ! calls[0], "queued input interrupted startup");
    }
#endif
}

static void setup(void)
{
    memoryZero(lengths, sizeof(lengths));
    memoryZero(calls, sizeof(calls));
    memoryZero(pipe_calls, sizeof(pipe_calls));
    memoryZero(finishes, sizeof(finishes));
    measuring = nested = close_output = false;
#ifdef TEST_FISHER_SERVER
    queue_during_init = false;
#else
    fail_queue = false;
#endif
    expected_identity                                              = NULL;
    reads = inits = 0;
    twfWorkerEnvSetup(&env, 8192, 128);
    metadata = nodeGet();
    twfRequire(metadata.flags == kNodeFlagSupportsSplice && metadata.required_padding_left == 0,
               "Fisher capability or padding changed");
    node = nodeCreate(&metadata);
    prev = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    twfRequire(node != NULL && prev != NULL && next != NULL, "construct Fisher fixture");
    tunnelBind(prev, node);
    tunnelBind(node, next);
    prev->fnFinishD = next->fnFinishU = finish;
    prev->fnEstD = prev->fnPauseD = prev->fnResumeD = next->fnPauseU = next->fnResumeU = noop;
    prev->fnPayloadD = next->fnPayloadU = capture;
    next->fnInitU                       = init;
    tunnel_t *path[]                    = {prev, node, next};
    chain                               = twfChainCreate(path, ARRAY_SIZE(path), false);
    chain->supports_splice              = WW_HAVE_SPLICE;
    main_line                           = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(main_line), IP_PROTO_TCP);
#ifndef TEST_FISHER_SERVER
    probes                              = 0;
    connectionfisherclient_tstate_t *ts = tunnelGetState(node);
    ts->simultaneous_tries_perline      = ARRAY_SIZE(children);
#endif
    tunnelNextUpstreamInit(prev, main_line);
#ifndef TEST_FISHER_SERVER
    twfRequire(probes == ARRAY_SIZE(children) && inits == ARRAY_SIZE(children),
               "startup did not submit every candidate and probe");
#endif
}

static void teardown(void)
{
#ifndef TEST_FISHER_SERVER
    fail_queue = false;
#endif
    if (lineIsAlive(main_line))
        tunnelCloseFrom(prev, main_line);
#ifndef TEST_FISHER_SERVER
    for (unsigned i = 0; i < ARRAY_SIZE(children); ++i)
        twfReleaseObservedLine(children[i]);
#endif
    twfReleaseObservedLine(main_line);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(node);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    memoryFree(metadata.type);
    twfWorkerEnvTeardown(&env);
}

static void checkRetired(void)
{
#ifdef TEST_FISHER_SERVER
    twfRequire(tunnelIsTransparentForLine(node, main_line), "server stayed active after startup replay");
    twfRequireLineStateZeroed(main_line, node, "server retained state after handoff");
#else
    connectionfisherclient_lstate_t *main_ls = lineGetState(main_line, node);
    connectionfisherclient_lstate_t *child   = lineGetState(children[0], node);
    twfRequire(main_ls->selected_child == children[0] && child->read_stream.pool == NULL &&
                   ww_sbuffer_queue_t_capacity(&main_ls->pending_up.q) == 0,
               "client retained setup storage");
    twfRequire(! lineIsAlive(children[1]) && ! lineIsAlive(children[2]), "selection retained losing children");
#endif
}

static void testStartupAndRelay(bool pipe)
{
    twfSetCase("fragmented probe, large coalesced body, nested FIFO, retirement and opaque relay");
    setup();
    uint8_t data[8197];
    memcpy(data, MARKER, 5);
    memset(data + 5, 'A', sizeof(data) - 5);
#ifndef TEST_FISHER_SERVER
    upstream(input("Q", 1, pipe));
#endif
    handshake(input(data, 2, pipe));
    nested = true;
    handshake(input(data + 2, sizeof(data) - 2, pipe));
#ifndef TEST_FISHER_SERVER
    discard wloopProcessEvents(env.loop, 0);
#endif
    const unsigned side =
#ifdef TEST_FISHER_SERVER
        0;
#else
        1;
#endif
    twfRequire(lengths[side] == 8193 && memcmp(output[side], data + 5, 8192) == 0 && output[side][8192] == 'N',
               "coalesced body or nested input changed order");
#ifdef TEST_FISHER_SERVER
    twfRequire(pipe_calls[0] == (unsigned) WW_HAVE_SPLICE, "server materialized post-probe nested input");
#else
    twfRequire(lengths[0] == 1 && output[0][0] == 'Q' && pipe_calls[0] == (unsigned) (pipe && WW_HAVE_SPLICE),
               "client lost or materialized queued application input");
#endif
    checkRetired();
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        sbuf_t *buf       = input("opaque body", 11, pipe);
        expected_identity = buf;
        measuring         = true;
        if (direction)
            downstream(buf);
        else
            upstream(buf);
        twfRequire(reads == 0, "ready relay read private body");
        measuring         = false;
        expected_identity = NULL;
    }
    uint8_t *large = memoryAllocate(MAX_PENDING + 32);
    memset(large, 'L', MAX_PENDING + 32);
    const size_t before = lengths[0];
    for (size_t offset = 0; offset < MAX_PENDING + 32;)
    {
        size_t length = MAX_PENDING + 32 - offset;
#ifndef TEST_FISHER_SERVER
        // The client crosses lines, so its upstream producer supplies
        // bounded pieces. The transparent server can deliver inline.
        length = min(length, (size_t) kTunnelPayloadHandoffBytes);
#endif
        expected_identity = input(large + offset, (uint32_t) length, false);
        upstream(expected_identity);
        offset += length;
    }
    twfRequire(lineIsAlive(main_line) && lengths[0] == before + MAX_PENDING + 32 &&
                   memcmp(output[0] + before, large, MAX_PENDING + 32) == 0,
               "ready payload was buffered under startup limit");
    memoryFree(large);
    teardown();
}

static void testLimitsAndClose(void)
{
    for (int extra = -1; extra < 2; ++extra)
    {
        twfSetCase("coalesced application body has an inclusive 2 MiB allowance separate from marker");
        setup();
        const uint32_t length = 5 + MAX_PENDING + extra;
        uint8_t       *data   = memoryAllocate(length);
        memcpy(data, MARKER, 5);
        memset(data + 5, 'A', length - 5);
        handshake(input(data, 4, false));
        handshake(input(data + 4, length - 4, false));
#ifdef TEST_FISHER_SERVER
        twfRequire(lineIsAlive(main_line) == (extra <= 0), "coalesced body boundary changed");
#else
        twfRequire(lineIsAlive(main_line) && lineIsAlive(children[0]) == (extra <= 0) &&
                       lengths[1] == (extra <= 0 ? length - 5U : 0U),
                   "coalesced body boundary changed or failed the entire race");
        if (extra > 0)
            twfRequire(lineIsAlive(children[1]) && lineIsAlive(children[2]) && ! finishes[0],
                       "over-limit reply closed a sibling or emitted Finish");
#endif
        if (extra <= 0)
            checkRetired();
        memoryFree(data);
        teardown();
    }
    twfSetCase("fragmented malformed probe closes and settles private buffers");
    setup();
    handshake(input("FI", 2, WW_HAVE_SPLICE));
    handshake(input("XXX", 3, WW_HAVE_SPLICE));
#ifdef TEST_FISHER_SERVER
    twfRequire(! lineIsAlive(main_line), "server accepted an invalid probe");
#else
    twfRequire(lineIsAlive(main_line) && ! lineIsAlive(children[0]) && lineIsAlive(children[1]) &&
                   lineIsAlive(children[2]) && ! finishes[0] && ! calls[1],
               "malformed reply failed a sibling, forwarded invalid data or completed normally");
    tunnelPrevDownstreamPayload(next, children[1], input("FISH!", 5, WW_HAVE_SPLICE));
    twfRequire(lineIsAlive(main_line) && ! lineIsAlive(children[2]), "a valid sibling could no longer win");
#endif
    teardown();
#ifdef TEST_FISHER_SERVER
    twfSetCase("queued input crosses transparent handoff without entering the handshake buffer");
    setup();
    queue_during_init = true;
    handshake(input("FISH?A", 6, WW_HAVE_SPLICE));
    twfRequire(calls[0] == 4 && lengths[0] == kTunnelPayloadHandoffBytes + 3 &&
                   pipe_calls[0] == (unsigned) WW_HAVE_SPLICE && output[0][0] == 'A' && output[0][1] == 'B' &&
                   output[0][kTunnelPayloadHandoffBytes] == 'B' && output[0][kTunnelPayloadHandoffBytes + 1] == 'N' &&
                   output[0][kTunnelPayloadHandoffBytes + 2] == 'X',
               "queued replay lost the original body, order or private pipe");
    checkRetired();
    teardown();
    twfSetCase("server bounds storage it retains while awaiting the probe");
    setup();
    handshake(chargedInput(MAX_CHARGE + 64));
    twfRequire(! lineIsAlive(main_line) && ! inits && finishes[1] == 1, "oversized probe storage was retained");
    teardown();
#else
    twfSetCase("oversize cross-line delivery retires the winner and its main line");
    setup();
    handshake(input(MARKER, 5, false));
    sbuf_t *large = bufferpoolGetBestFit(env.pool, MAX_CHARGE, 128);
    sbufSetLength(large, 1);
    upstream(large);
    twfRequire(! lineIsAlive(main_line) && ! lineIsAlive(children[0]) && ! calls[0],
               "overflow reached a receiver or left part of the pair alive");
    teardown();
    twfSetCase("queue refusal settles submitted private buffer");
    setup();
    fail_queue = true;
    upstream(input("Q", 1, WW_HAVE_SPLICE));
    twfRequire(! lineIsAlive(main_line), "queue refusal retained live line");
    teardown();
    twfSetCase("pending charge limit includes the body retained across Init");
    setup();
    sbuf_t *pending = twfTrackAcquired(sbufCreateWithPadding(MAX_CHARGE - 128, 64));
    sbufSetLength(pending, 1);
    sbufWrite(pending, "Q", 1);
    upstream(pending);
    twfRequire(lineIsAlive(main_line), "exact pending charge allowance rejected");
    upstream(input("X", 1, false));
    twfRequire(lineIsAlive(main_line) && tunnelReceiverPayloadPending(node, main_line, true),
               "late upload bypassed the full private queue");
    handshake(input(MARKER, 5, false));
    for (unsigned i = 0; i < 4; ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(lengths[0] == 2 && memcmp(output[0], "QX", 2) == 0, "parked byte displaced accepted input");
    teardown();
    setup();
    pending = twfTrackAcquired(sbufCreateWithPadding(MAX_CHARGE - 64, 64));
    sbufSetLength(pending, 1);
    upstream(pending);
    twfRequire(! lineIsAlive(main_line) && ! finishes[1], "oversized first charge completed normally");
    teardown();
#endif
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        twfSetCase("Finish during retired relay closes exact main and child roles");
        setup();
        handshake(input(MARKER, 5, false));
#ifdef TEST_FISHER_SERVER
        upstream(input("Q", 1, false));
#endif
        checkRetired();
        close_output = true;
        if (direction)
            downstream(input("body", 4, WW_HAVE_SPLICE));
        else
            upstream(input("body", 4, WW_HAVE_SPLICE));
        twfRequire(! lineIsAlive(main_line), "relay Finish retained live line");
        teardown();
    }
}

#ifndef TEST_FISHER_SERVER
static void testPausedBacklog(void)
{
    twfSetCase("selected child Pause retains private backlog until Resume and then retires its queue");
    setup();
    connectionfisherclient_lstate_t *child = lineGetState(children[0], node);
    tunnelPrevDownstreamPause(next, children[0]);
    upstream(input("Q", 1, WW_HAVE_SPLICE));
    handshake(input(MARKER, 5, WW_HAVE_SPLICE));
    connectionfisherclient_lstate_t *main_ls = lineGetState(main_line, node);
    twfRequire(calls[0] == 0 && bufferqueueGetEntryCount(&main_ls->pending_up) == 1 && child->read_stream.pool == NULL,
               "selection drained through Pause or retained the parser");
    tunnelPrevDownstreamResume(next, children[0]);
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(lengths[0] == 1 && output[0][0] == 'Q' && pipe_calls[0] == (unsigned) WW_HAVE_SPLICE,
               "Resume lost or materialized the queued private body");
    checkRetired();
    teardown();
}
#endif

int main(void)
{
    testStartupAndRelay(false);
#if WW_HAVE_SPLICE
    testStartupAndRelay(true);
#endif
    testLimitsAndClose();
#ifndef TEST_FISHER_SERVER
    testPausedBacklog();
#endif
    return 0;
}
