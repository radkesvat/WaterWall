/*
 * Covers: trojanclient splice; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: testOptionalSettings, testUdpTargetSnapshot, testDomainAddressOwnership, testTcp,
 * testRequestAndPause, testUdp, testSplits, testUdpPause, testMalformed and testLimits.
 * Checks: Assertion labels include: inventory exhaustion; TrojanClient destroyed a borrowed line;
 * Finish reached owner on carrier line; Finish sent on wrong transport
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.trojanclient_no_splice_unit; waterwall.trojanclient_splice_unit
 * Organization: Ordinary, prefix and pipe inputs reuse this side's protocol fixture, allocation/queue
 * fault seams and buffer-read/ownership oracle. The opposite side is compiled separately; the no-splice
 * variant runs the same named case list.
 */
#include "TrojanClient/interface.h"
#include "internal.h"
/* Keep the normal ownership ledger while refusing one first-output allocation. */
#define __wrap_bufferpoolTryGetBestFit trackedTryGetBestFit
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/protocols/splice_source.h"
#undef __wrap_bufferpoolTryGetBestFit

static bool     count_domain_allocations;
static unsigned domain_allocations;
void           *__real_memoryAllocate(size_t size);
void           *__wrap_memoryAllocate(size_t size);
void           *__wrap_memoryAllocate(size_t size)
{
    if (count_domain_allocations && size == UINT8_MAX + 1U)
        ++domain_allocations;
    return __real_memoryAllocate(size);
}

static bool fail_initial_allocation;
sbuf_t     *__wrap_bufferpoolTryGetBestFit(buffer_pool_t *pool, uint64_t size, uint16_t padding);
sbuf_t     *__wrap_bufferpoolTryGetBestFit(buffer_pool_t *pool, uint64_t size, uint16_t padding)
{
    if (fail_initial_allocation)
    {
        fail_initial_allocation = false;
        return NULL;
    }
    return trackedTryGetBestFit(pool, size, padding);
}
#include "wloop_internal.h"

static bool refuse_first_payload_reset;
bool        __real_wtimerReset(wtimer_t *, uint32_t);
bool        __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool        __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    return ! refuse_first_payload_reset && __real_wtimerReset(timer, timeout_ms);
}

#if WW_HAVE_SPLICE
#include <fcntl.h>
#include <unistd.h>
#endif

static bool     fail_queue;
static bool                         pressure, immediate_pressure;
static unsigned                     moves, pressure_refusals;
static test_splice_inventory_hold_t held_pipes;
static size_t   reads;
bool            __real_bufferqueueTryPushBack(buffer_queue_t *, sbuf_t **);
bool            __wrap_bufferqueueTryPushBack(buffer_queue_t *, sbuf_t **);
bool            __wrap_bufferqueueTryPushBack(buffer_queue_t *q, sbuf_t **n)
{
    if (fail_queue)
    {
        fail_queue = false;
        return false;
    }
    return __real_bufferqueueTryPushBack(q, n);
}
#if WW_HAVE_SPLICE
ssize_t __real_splice(int, off_t *, int, off_t *, size_t, unsigned);
ssize_t __wrap_splice(int, off_t *, int, off_t *, size_t, unsigned);
ssize_t __wrap_splice(int in, off_t *oi, int out, off_t *oo, size_t count, unsigned flags)
{
    /* Inject destination-pipe pressure, not refusal by the discard sink. */
    if ((pressure || immediate_pressure) && fcntl(out, F_GETPIPE_SZ) < 0)
        return __real_splice(in, oi, out, oo, count, flags);
    if (immediate_pressure)
    {
        ++pressure_refusals;
        errno = EAGAIN;
        return -1;
    }
    if (pressure && moves++ != 0)
    {
        errno = EAGAIN;
        return -1;
    }
    return __real_splice(in, oi, out, oo, pressure ? min(count, (size_t) 17) : count, flags);
}
ssize_t __real_read(int, void *, size_t);
ssize_t __wrap_read(int, void *, size_t);
ssize_t __wrap_read(int fd, void *out, size_t count)
{
    ssize_t n = __real_read(fd, out, count);
    if (n > 0)
        reads += (size_t) n;
    return n;
}
#endif

typedef struct fixture_s
{
    twf_worker_env_t env;
    twf_line_pool_t  lines;
    worker_t         workers[3];
    buffer_pool_t   *buffer_pools[2];
    generic_pool_t  *owner_pools[2];
    wloop_t         *loops[2];
    threadsafe_generic_pool_t *wios_pools[2];
    tunnel_chain_t  *chain;
    node_t           node;
    tunnel_t        *t, *prev, *next;
    line_t          *application, *carrier;
    twf_trace_t      trace;
    uint8_t          up[3 * 1024 * 1024], down[3 * 1024 * 1024];
    size_t           up_len, down_len, parser_reads;
    uint32_t                   deliveries_up, deliveries_down, requests, ests, finishes, transport_finishes, inits;
    uint32_t         pauses, resumes;
    unsigned         action, boundary;
    bool             udp, paused_up, paused_down, last_splice;
    bool                       expect_init_refusal;
    sbuf_t          *last, *nested;
    uint32_t         headroom;
} fixture_t;
static fixture_t f;
static wid_t     test_wid;
static sbuf_t   *bytes(const void *data, uint32_t len, bool pipe, uint16_t padding)
{
    sbuf_t *b;
#if WW_HAVE_SPLICE
    if (pipe)
    {
        const uint16_t source_padding = padding == 320 ? bufferpoolGetSpliceBufferPadding(f.env.pool) : padding;
        b                             = twfTrackAcquired(testSpliceSourceBuffer(source_padding, len));
        twfRequire(write(sbufSpliceMetadata(b).pipefd[1], data, len) == (ssize_t) len, "source exceeds pipe fixture");
        b->capacity = b->initial_headroom + len;
    }
    else
#endif
    {
        discard pipe;
        b = padding == 320 ? bufferpoolGetBestFit(f.env.pool, len, padding)
                           : twfTrackAcquired(sbufCreateWithPadding(len, padding));
        if (len != 0)
            sbufWrite(b, data, len);
    }
    sbufSetLength(b, len);
    return b;
}

static sbuf_t *oversizedBytes(const void *data, uint32_t len)
{
    sbuf_t *b = twfTrackAcquired(sbufCreateWithPadding(kTrojanClientMaxInputCharge + 1U, 352));
    sbufWrite(b, data, len);
    sbufSetLength(b, len);
    twfRequire(sbufGetQueueCharge(b) > kTrojanClientMaxInputCharge, "oversized input did not exceed charge limit");
    return b;
}

static void requireUdpRetention(void)
{
    twfRequire(lineIsAlive(f.application) && lineIsAlive(f.carrier), "UDP retention closed a valid association");
    trojanclient_lstate_t *ls = lineGetState(f.carrier, f.t);
    twfRequire(bufferreaderCharge(&ls->reader) <= kTrojanClientMaxInputCharge,
               "UDP retained input beyond storage compaction thresholds");
}

enum
{
    kActionApplicationFinish = 7,
    kActionTransportFinish,
};

static void finishFromApplication(void)
{
    tunnelNextUpStreamFinish(f.prev, f.application);
    twfRequire(lineIsAlive(f.application), "TrojanClient destroyed a borrowed line");
    if (f.udp)
        twfRequire(! lineIsAlive(f.carrier), "application Finish left the owned carrier alive on return");
    lineDestroy(f.application);
}

static void performAction(unsigned boundary)
{
    if (f.boundary != boundary)
        return;
    unsigned action = f.action;
    f.action        = 0;
    if (action == 1 || action == 2)
    {
        f.paused_up = true;
        tunnelDownStreamPause(f.t, f.carrier);
        if (action == 2)
        {
            f.paused_up = false;
            tunnelDownStreamResume(f.t, f.carrier);
        }
    }
    if (action == 3 || action == 4)
    {
        f.paused_down = true;
        tunnelUpStreamPause(f.t, f.application);
        if (action == 4)
        {
            f.paused_down = false;
            tunnelUpStreamResume(f.t, f.application);
        }
    }
    if (action == 5)
        tunnelUpStreamPayload(f.t, f.application, bytes("C", 1, false, 320));
    if (action == 6)
        tunnelDownStreamPayload(f.t, f.carrier, bytes("Z", 1, false, 320));
    if (action == kActionApplicationFinish)
        finishFromApplication();
    if (action == kActionTransportFinish)
    {
        tunnelPrevDownStreamFinish(f.next, f.carrier);
        if (f.udp)
            twfRequire(! lineIsAlive(f.carrier), "transport Finish left the owned carrier alive on return");
    }
    if (action == 9)
        tunnelDownStreamEst(f.t, f.carrier);
    if (action == 10)
        tunnelDownStreamPayload(f.t, f.carrier, bytes("\1\177\0\0\1\1\xbb\0\1\r\nC", 12, false, 320));
    if (action == 11 || action == 12)
    {
        trojanclient_lstate_t *ls = lineGetState(f.carrier, f.t);
        twfRequire(bufferreaderHeadLength(&ls->reader) != 0, "nested retention case lacks an older active suffix");
        sbuf_t *nested = f.nested;
        f.nested       = NULL;
        tunnelDownStreamPayload(f.t, f.carrier, nested);
        if (action == 11)
            requireUdpRetention();
        else
            twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier),
                       "nested compaction refusal left association alive");
    }
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    ++f.finishes;
    twfRequire(l == f.application, "Finish reached owner on carrier line");
    if (f.carrier != NULL && f.carrier != l)
        twfRequire(! lineIsAlive(f.carrier), "application owner notified before dependent carrier died");
    if (f.expect_init_refusal)
    {
        twfRequire(lineIsAlive(l), "Init refusal destroyed the borrowed line before notifying its owner");
        twfRequireLineStateZeroed(l, f.t, "Init refusal notified its owner before clearing local state");
        twfRequire(f.carrier != NULL && f.inits == 1 && f.transport_finishes == 1,
                   "timer refusal did not settle the initialized transport exactly once");
    }
    lineDestroy(l);
}
static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == f.carrier, "Finish sent on wrong transport");
    ++f.transport_finishes;
}
enum
{
    kInitSetCachedClock = 17,
    kInitRequestQuiesce,
    kInitEstWithPayload,
    kInitSetReceivePadding,
};
static const uint64_t first_payload_cached_us = UINT64_C(5000000000789);
static void nextInit(tunnel_t *t, line_t *l)
{
    ++f.inits;
    f.carrier = l;
    if (l != f.application)
        lineRef(l);
    twfRequire(lineGetDestinationAddressContext(l)->proto_tcp, "carrier is not TCP");
    switch (f.action)
    {
    case kActionApplicationFinish:
        f.boundary = 3;
        tunnelPrevDownStreamEst(t, l);
        break;
    case kInitSetCachedClock:
        twfRequire(wloopNTimers(f.env.loop) == 0, "first-payload timer armed inside next Init");
        f.env.loop->cur_hrtime = first_payload_cached_us;
        break;
    case kInitRequestQuiesce:
        wloopCloseNormalAdmission(f.env.loop);
        break;
    case kInitEstWithPayload:
        f.boundary = 3;
        f.action   = 5;
        tunnelDownStreamEst(f.t, l);
        break;
    case kInitSetReceivePadding:
        bufferpoolUpdateAllocationPaddings(f.env.pool, 352, 352, 352, 32);
        break;
    default:
        performAction(1);
        break;
    }
}
static void established(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == f.application, "Est used carrier");
    ++f.ests;
    performAction(3);
}
static void receive(tunnel_t *t, line_t *l, sbuf_t *b)
{
    bool up      = t == f.next;
    bool request = up && f.requests == 0;

    twfRequire(l == (up ? f.carrier : f.application), "Payload used wrong line");
    if (request)
    {
        twfRequire(tunnelIsActiveForLine(f.t, f.carrier) == f.udp && tunnelIsActiveForLine(f.t, f.application) == f.udp,
                   "TCP request did not publish bypass, or UDP association bypassed");
        if (! f.udp)
            twfRequireLineStateZeroed(f.application, f.t, "TCP request transferred before destroying state");
    }
    uint32_t n    = sbufGetLength(b);
    f.last        = b;
    f.last_splice = sbufIsSplice(b);
    f.headroom    = sbufGetHeadroom(b);
    f.parser_reads += reads;
    reads            = 0;
    uint8_t *capture = up ? f.up : f.down;
    size_t  *length  = up ? &f.up_len : &f.down_len;
    twfRequire(*length + n <= sizeof(f.up), "fixture capture overflow");
    sbufReadRangeToMemory(b, capture + *length, n);
    reads = 0; /* Exclude the sink's materialization. */
    *length += n;
    lineReuseBuffer(l, b);
    if (request)
    {
        ++f.requests;
        performAction(2);
    }
    else
    {
        if (up)
            ++f.deliveries_up;
        else
            ++f.deliveries_down;
        performAction(up ? 4 : 5);
    }
}
static void paused(tunnel_t *t, line_t *l)
{
    twfRequire(l == (t == f.prev ? f.application : f.carrier), "Pause used wrong line");
    ++f.pauses;
    performAction(6);
}
static void resumed(tunnel_t *t, line_t *l)
{
    twfRequire(l == (t == f.prev ? f.application : f.carrier), "Resume used wrong line");
    ++f.resumes;
    performAction(7);
}
static void requestQuiesce(unsigned mode)
{
    if (mode == 1)
        wloopCloseNormalAdmission(f.env.loop);
    else
    {
        assert(mode == 2);
        /* Inject the stop bit without creating or writing a wake channel. */
        atomicStoreExplicit(&f.env.loop->stop_requested, true, memory_order_relaxed);
    }
    twfRequire(wloopQuiesceRequested(f.env.loop), "fixture did not publish its stop request");
}

static void beginWithOptions(bool udp, const char *target, uint32_t pool_size, unsigned init_action, bool context,
                             unsigned admission, uint32_t timeout_ms)
{
    memoryZero(&f, sizeof(f));
    pressure = fail_queue = immediate_pressure = false;
    reads = moves = pressure_refusals               = 0;
    f.udp                                           = udp;
    twfWorkerEnvSetupWithBufferSizes(&f.env, pool_size, 512, 352, 8192, pool_size);
    if (test_wid != 0)
    {
        GSTATE.workers_count         = 2;
        f.workers[0]                 = f.env.worker;
        f.workers[1]                 = f.env.worker;
        f.workers[1].wid             = test_wid;
        f.buffer_pools[test_wid]     = f.env.pool;
        GSTATE.workers               = f.workers;
        GSTATE.shortcut_buffer_pools = f.buffer_pools;
        f.wios_pools[test_wid]       = f.env.wios_pool;
        GSTATE.shortcut_wios_pools   = f.wios_pools;
        f.loops[test_wid]            = f.env.loop;
        f.env.loop->wid              = test_wid;
        GSTATE.shortcut_loops        = f.loops;
        testWorkerBindWID(test_wid);
    }
    f.node = nodeTrojanClientGet();
    twfRequire(f.node.flags == kNodeFlagSupportsSplice && f.node.required_padding_left == 331 &&
                   f.node.layer_group == kNodeLayer4 && f.node.layer_group_next_node == kNodeLayer4Stream &&
                   f.node.layer_group_prev_node == kNodeLayer4,
               "client capability or layer metadata changed");
    f.node.node_settings_json = cJSON_CreateObject();
    cJSON_AddStringToObject(f.node.node_settings_json, "password", "test");
    cJSON_AddStringToObject(f.node.node_settings_json, "target-address", target);
    cJSON_AddNumberToObject(f.node.node_settings_json, "port", 443);
    cJSON_AddStringToObject(f.node.node_settings_json,
                            "protocol",
                            context ? "dest_context->protocol"
                            : udp   ? "udp"
                                    : "tcp");
    f.t = trojanclientTunnelCreate(&f.node);
    twfRequire(f.t != NULL, "client construction failed");
    twfRequire(((trojanclient_tstate_t *) tunnelGetState(f.t))->first_payload_timeout_ms == 400,
               "default timeout changed");
    ((trojanclient_tstate_t *) tunnelGetState(f.t))->first_payload_timeout_ms = timeout_ms;
    f.prev                                                                    = twfCreatePrevTunnel(&f.trace);
    f.next                                                                    = twfCreateNextTunnel(&f.trace);
    f.prev->chain_index                                                       = 0;
    f.t->chain_index                                                          = 1;
    f.next->chain_index                                                       = 2;
    tunnelBind(f.prev, f.t);
    tunnelBind(f.t, f.next);
    twfLinePoolSetup(&f.lines, f.t->lstate_size, 8);
    f.chain                       = memoryAllocateZero(sizeof(tunnel_chain_t) + 2 * sizeof(void *));
    f.chain->line_pools[0]        = f.lines.pools[0];
    f.chain->supports_splice      = WW_HAVE_SPLICE;
    f.t->chain                    = f.chain;
    f.owner_pools[0]              = f.lines.pools[0];
    f.owner_pools[test_wid]       = f.lines.pools[0];
    f.chain->line_pools[test_wid] = f.lines.pools[0];
    f.application                 = lineCreate(f.owner_pools, test_wid);
    lineRef(f.application);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.application), udp ? IP_PROTO_UDP : IP_PROTO_TCP);
    f.prev->fnFinD     = ownerFinish;
    f.next->fnFinU     = nextFinish;
    f.next->fnInitU    = nextInit;
    f.prev->fnEstD     = established;
    f.prev->fnPayloadD = f.next->fnPayloadU = receive;
    f.prev->fnPauseD = f.next->fnPauseU = paused;
    f.prev->fnResumeD = f.next->fnResumeU = resumed;
    f.boundary                            = 1;
    f.action                              = init_action;
    f.expect_init_refusal                 = admission != 0;
    if (admission != 0)
    {
        requestQuiesce(admission);
        wloopBeginQuiesce(f.env.loop);
    }
    tunnelUpStreamInit(f.t, f.application);
    if (udp && lineIsAlive(f.application))
        twfRequire(lineGetDestinationAddressContext(f.application)->proto_udp, "application context changed to TCP");
}
static void begin(bool udp, const char *target, uint32_t pool_size, unsigned init_action, bool context)
{
    beginWithOptions(udp, target, pool_size, init_action, context, 0, 400);
}
static void beginWithTimeout(bool udp, const char *target, uint32_t pool_size, unsigned init_action, bool context,
                             uint32_t timeout_ms)
{
    beginWithOptions(udp, target, pool_size, init_action, context, 0, timeout_ms);
}
static void end(void)
{
    if (! f.udp && f.requests != 0)
    {
        twfRequire(! tunnelIsActiveForLine(f.t, f.application) && wloopNTimers(f.env.loop) == 0,
                   "TCP bypass was undone or retained a timer");
        twfRequireLineStateZeroed(f.application, f.t, "returning TCP callback changed destroyed state");
    }
    if (lineIsAlive(f.application))
    {
        tunnelUpStreamFin(f.t, f.application);
        twfRequire(lineIsAlive(f.application), "client destroyed borrowed application");
        lineDestroy(f.application);
    }
    twfRequireLineStateZeroed(f.application, f.t, "application state leaked");
    if (f.carrier != NULL && f.carrier != f.application)
    {
        twfRequire(! lineIsAlive(f.carrier), "carrier survived teardown");
        twfRequireLineStateZeroed(f.carrier, f.t, "carrier state leaked");
        lineUnref(f.carrier);
    }
    lineUnref(f.application);
    twfLinePoolTeardown(&f.lines);
    f.t->onDestroy(f.t, wwLifecycleStartupRollback());
    tunnelDestroy(f.prev);
    tunnelDestroy(f.next);
    memoryFree(f.chain);
    cJSON_Delete(f.node.node_settings_json);
    memoryFree(f.node.type);
    if (test_wid != 0)
    {
        GSTATE.workers_count         = 1;
        GSTATE.workers               = &f.env.worker;
        GSTATE.shortcut_buffer_pools = f.env.pool_shortcut;
        GSTATE.shortcut_wios_pools   = f.env.wios_shortcut;
        GSTATE.shortcut_loops        = f.env.loop_shortcut;
        f.env.loop->wid              = 0;
        testWorkerBindWID(0);
    }
    testSpliceInventoryReleaseHeld(&held_pipes);
    twfWorkerEnvTeardown(&f.env);
}
static void establish(void)
{
    tunnelDownStreamEst(f.t, f.carrier);
    if (lineIsAlive(f.application))
        tunnelDownStreamEst(f.t, f.carrier);
}
static uint32_t frame(uint8_t *out, unsigned form, const void *body, uint32_t n)
{
    uint32_t h;
    memoryZero(out, 263);
    if (form == 0)
    {
        out[0] = 1;
        out[1] = 127;
        out[4] = 1;
        h      = 11;
    }
    else if (form == 1)
    {
        out[0]  = 4;
        out[16] = 1;
        h       = 23;
    }
    else
    {
        out[0] = 3;
        out[1] = form == 2 ? 1 : 255;
        memset(out + 2, 'a', out[1]);
        h = 8 + out[1];
    }
    out[h - 6] = 1;
    out[h - 5] = 187;
    out[h - 4] = (uint8_t) (n >> 8);
    out[h - 3] = (uint8_t) n;
    out[h - 2] = '\r';
    out[h - 1] = '\n';
    if (n != 0 && body != NULL)
        memoryCopy(out + h, body, n);
    return h + n;
}
static void testDomainAddressOwnership(void)
{
    twfSetCase("UDP source parsing performs no transient domain allocation");
    begin(true, "127.0.0.1", 128, 0, false);
    uint8_t  wire[320];
    uint32_t n         = frame(wire, 3, "X", 1);
    domain_allocations = 0;
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t *input            = bytes(wire, n, true, 320);
        count_domain_allocations = true;
        tunnelDownStreamPayload(f.t, f.carrier, input);
        count_domain_allocations = false;
    }
    printf("TrojanClient source-domain allocation calls: %u\n", domain_allocations);
    twfRequire(domain_allocations == 0 && f.deliveries_down == 2 && f.down_len == 2 && ! memcmp(f.down, "XX", 2),
               "source validation allocated a temporary domain or changed delivery");
    end();
}

static void testTcp(bool pipe)
{
    twfSetCase(pipe ? "TCP private pipes and establishment FIFO" : "TCP ordinary establishment FIFO");
    begin(false, "127.0.0.1", 65536, 0, true);
    for (unsigned repeat = 0; repeat < 2; ++repeat)
    {
        tunnelUpStreamResume(f.t, f.application);
        tunnelDownStreamResume(f.t, f.carrier);
    }
    for (unsigned repeat = 0; repeat < 2; ++repeat)
    {
        tunnelUpStreamPause(f.t, f.application);
        tunnelDownStreamPause(f.t, f.carrier);
    }
    for (unsigned repeat = 0; repeat < 2; ++repeat)
    {
        tunnelUpStreamResume(f.t, f.application);
        tunnelDownStreamResume(f.t, f.carrier);
    }
    twfRequire(f.pauses == 4 && f.resumes == 8 && f.requests == 0,
               "TCP suppressed repeatable advisory notifications or emitted an early request");
    tunnelUpStreamPayload(f.t, f.application, bytes("A", 1, pipe, 320));
    tunnelUpStreamPayload(f.t, f.application, bytes("B", 1, pipe, 320));
    tunnelDownStreamPayload(f.t, f.carrier, bytes("X", 1, pipe, 320));
    f.boundary = 3;
    f.action   = 5;
    establish();
    twfRequire(f.requests == 1 && f.ests == 2, "request repeated or repeatable Est suppressed");
    twfRequire(f.up_len == 71 && memcmp(f.up + 68, "ABC", 3) == 0, "reentrant Est overtook FIFO");
    twfRequire(f.down_len == 1 && f.down[0] == 'X', "server-first bytes lost");
    twfRequire(f.parser_reads == (pipe && WW_HAVE_SPLICE ? 1U : 0U), "first body not materialized exactly once");
    f.parser_reads = 0;
    for (unsigned up = 0; up < 2; ++up)
    {
        sbuf_t *b = bytes("direct", 6, pipe, 320);
        if (up)
            tunnelUpStreamPayload(f.t, f.application, b);
        else
            tunnelDownStreamPayload(f.t, f.application, b);
        twfRequire(f.last == b && f.last_splice == (pipe && WW_HAVE_SPLICE),
                   "opaque forwarding replaced representation");
    }
    twfRequire(f.parser_reads == 0, "TCP forwarding read the body");
    end();
}
static void testRequestAndPause(void)
{
    char domain[256];
    memset(domain, 'a', 255);
    domain[255] = 0;
    twfSetCase("maximum first combined request completes through Pause");
    begin(false, domain, 128, 1, false);
    tunnelUpStreamPayload(f.t, f.application, bytes("A", 1, false, 320));
    establish();
    twfRequire(f.requests == 1 && f.ests == 2 && f.up_len == 321, "combined request waited for Pause/Est");
    twfRequire(f.up[58] == 1 && f.up[59] == 3 && f.up[60] == 255 && f.up[318] == '\r' && f.up[319] == '\n',
               "request encoding changed");
    f.paused_up = false;
    tunnelDownStreamResume(f.t, f.carrier);
    twfRequire(f.requests == 1 && f.up_len == 321, "Resume duplicated request");
    end();
}
static void testUdpTargetSnapshot(void)
{
    twfSetCase("first and later datagrams use one independent carrier target");
    begin(true, "a", 512, 0, true);
    const trojanclient_lstate_t *application = lineGetState(f.application, f.t);
    const trojanclient_lstate_t *carrier     = lineGetState(f.carrier, f.t);
    address_context_t           *destination = lineGetDestinationAddressContext(f.application);
    twfRequire(! addresscontextIsValid(&application->target_addr) && addresscontextIsDomain(destination) &&
                   addresscontextIsDomain(&carrier->target_addr) && destination->domain != carrier->target_addr.domain,
               "application must retain its route and only the carrier should snapshot it");

    /* A later routing change must not alter either encoded destination. */
    twfRequire(addresscontextSetIpAddressPortProtocol(destination, "127.0.0.1", 53, IP_PROTO_UDP),
               "invalid replacement route");
    uint8_t  expected[320];
    uint32_t length = frame(expected, 2, "A", 1);
    length += frame(expected + length, 2, "B", 1);
    tunnelUpStreamPayload(f.t, f.application, bytes("A", 1, false, 352));
    tunnelUpStreamPayload(f.t, f.application, bytes("B", 1, false, 352));
    twfRequire(f.requests == 1 && f.deliveries_up == 1 && f.up_len == 68 + length &&
                   memoryEqual(f.up + 68, expected, length),
               "UDP target changed after Init");
    end();
}

static void testUdp(unsigned form, bool pipe)
{
    twfSetCase("UDP wire formats, sizes, padding and exact header reads");
    char domain[256];
    memset(domain, 'a', 255);
    domain[255]        = 0;
    const char *target = form == 0 ? "127.0.0.1" : form == 1 ? "::1" : form == 2 ? "a" : domain;
    uint8_t     payload[UINT16_MAX + 1U], wire[UINT16_MAX + kTrojanMaxUdpHeaderLen];
    for (unsigned i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t) (i * 17 + 3);
    const uint32_t sizes[] = {0, 1, 8192, 8193, UINT16_MAX, UINT16_MAX + 1U};
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
    {
        for (unsigned pad = 0; pad < 2; ++pad)
        {
            beginWithTimeout(true, target, 512, 0, true, 0);
            establish();
            twfRequire(f.up_len == 68 && f.up[58] == 3 && memcmp(f.up + 59, "\1\0\0\0\0\0\0", 7) == 0,
                       "UDP request changed");
            uint32_t n = sizes[i];
            /* Larger bodies are ordinary: receive tests assemble large bodies
             * from small pipes, without depending on privileged pipe growth. */
            tunnelUpStreamPayload(f.t, f.application, bytes(payload, n, pipe && n <= 4096, pad ? 320 : 0));
            if (n > UINT16_MAX)
            {
                twfRequire(f.deliveries_up == 0 && lineIsAlive(f.application),
                           "oversized local datagram killed association");
                tunnelUpStreamPayload(f.t, f.application, bytes(payload, 1, false, 320));
                uint32_t len = frame(wire, form, payload, 1);
                twfRequire(f.deliveries_up == 1 && f.up_len == 68 + len && memcmp(f.up + 68, wire, len) == 0,
                           "oversized local datagram corrupted the following datagram");
            }
            else
            {
                uint32_t len = frame(wire, form, payload, n);
                twfRequire(f.deliveries_up == 1 && f.up_len == 68 + len && memcmp(f.up + 68, wire, len) == 0,
                           "UDP send changed datagram");
                tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, len, pipe && len <= 4096, 320));
                twfRequire(f.deliveries_down == 1 && f.down_len == n && memcmp(f.down, payload, n) == 0,
                           "UDP receive changed datagram");
                twfRequire(f.headroom >= 320, "onward padding lost");
                twfRequire(f.parser_reads == (pipe && WW_HAVE_SPLICE && len <= 4096 ? len - n : 0),
                           "parser read unnecessary bytes");
            }
            end();
        }
    }
}

static void testUdpFirstPayloadBoundary(void)
{
    twfSetCase("oversized first UDP is dropped before request, then a maximum datagram is combined intact");
    uint8_t payload[UINT16_MAX + 1U], wire[UINT16_MAX + kTrojanMaxUdpHeaderLen];
    for (unsigned i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t) (i * 13 + 7);
    char domain[256];
    memset(domain, 'a', 255);
    domain[255]           = 0;
    const char *targets[] = {"127.0.0.1", "::1", "a", domain};
    for (unsigned form = 0; form < 4; ++form)
        for (unsigned padded = 0; padded < 2; ++padded)
        {
            begin(true, targets[form], 512, 0, true);
            tunnelUpStreamPayload(f.t, f.application, bytes(payload, sizeof(payload), false, 320));
            twfRequire(lineIsAlive(f.application) && f.requests == 0 && f.up_len == 0,
                       "oversized first datagram emitted a request or closed the association");
            tunnelUpStreamPayload(f.t, f.application, bytes(payload, UINT16_MAX, false, padded ? 352 : 0));
            uint32_t len = frame(wire, form, payload, UINT16_MAX);
            twfRequire(f.requests == 1 && f.deliveries_up == 0 && ! f.last_splice && f.up_len == 68 + len &&
                           memcmp(f.up + 68, wire, len) == 0,
                       "maximum first UDP datagram split, wrapped its length, or lost bytes");
            establish();
            twfRequire(f.requests == 1, "Est repeated the maximum first request");
            end();
        }
}
static void testSplits(unsigned form)
{
    twfSetCase("all UDP header splits, mixed bodies and partial next header");
    uint8_t  wire[1000];
    uint32_t first  = frame(wire, form, "ABC", 3);
    uint32_t second = frame(wire + first, 0, "DE", 2);
    uint32_t h      = first - 3;
    for (uint32_t split = 1; split < first; ++split)
    {
        begin(true, "127.0.0.1", 65536, 0, false);
        establish();
        tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, split, true, 320));
        twfRequire(f.deliveries_down == 0, "partial frame delivered");
        tunnelDownStreamPayload(f.t, f.carrier, bytes(wire + split, first + second - split - 1, true, 320));
        twfRequire(f.deliveries_down == 1, "frame boundary ignored");
        bool first_pipe = f.last_splice;
        tunnelDownStreamPayload(f.t, f.carrier, bytes(wire + first + second - 1, 1, false, 320));
        twfRequire(f.deliveries_down == 2 && memcmp(f.down, "ABCDE", 5) == 0, "split/coalesced payload changed");
        /* One-slot destination pipes may legitimately materialize the body.
         * Successful private-pipe extraction must read only headers. */
        size_t expected_reads = WW_HAVE_SPLICE ? h + 11 + (first_pipe ? 0 : 3) + (f.last_splice ? 0 : 1) : 0;
        twfRequire(f.parser_reads == expected_reads, "header reads crossed a preserved private body");
        end();
    }
}
static void testUdpPause(void)
{
    twfSetCase("admitted UDP batches complete through Pause with no decoded backlog");
    uint8_t wire[20000];
    for (unsigned close = 0; close < 2; ++close)
    {
        begin(true, "127.0.0.1", 128, 0, false);
        establish();

        unsigned length = 0;
        for (unsigned i = 0; i < 1500; ++i)
            length += frame(wire + length, 0, "x", 0);
        f.boundary = 5;
        f.action   = close ? kActionApplicationFinish : 3;
        tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, length, false, 320));
        twfRequire(f.deliveries_down == (close ? 1U : 1500U), "batch paused early or continued after Finish");
        if (! close)
        {
            trojanclient_lstate_t *ls = lineGetState(f.carrier, f.t);
            twfRequire(bufferreaderLength(&ls->reader) == 0 && bufferreaderEntryCount(&ls->reader) == 0,
                       "ready datagrams retained for Resume");
            f.paused_down = false;
            tunnelUpStreamResume(f.t, f.application);
            twfRequire(f.deliveries_down == 1500, "Resume replayed batch");
        }
        end();
    }
    begin(true, "127.0.0.1", 128, 0, false);
    establish();

    unsigned length = 0;
    length += frame(wire + length, 0, "A", 1);
    length += frame(wire + length, 0, "B", 1);
    f.boundary = 5;
    f.action   = 10;
    tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, length, false, 320));
    twfRequire(f.down_len == 3 && memcmp(f.down, "ABC", 3) == 0, "nested admitted batch overtook older input");
    end();
}
static void testMalformed(void)
{
    twfSetCase("malformed UDP is association-local");
    uint8_t wire[9000];
    for (unsigned fault = 0; fault < 3; ++fault)
    {
        begin(true, "127.0.0.1", 65536, 0, false);
        establish();
        uint32_t n = frame(wire, 0, "A", 1);
        if (fault == 0)
            wire[0] = 7;
        if (fault == 1)
        {
            wire[0] = 3;
            wire[1] = 0;
        }
        if (fault == 2)
            wire[10] = 'x';
        tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, n, true, 320));
        twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier) && f.deliveries_down == 0,
                   "malformed frame survived");
        end();
    }

    twfSetCase("zero UDP port is rejected for every address form and input representation");
    const uint32_t port_offsets[] = {5, 17, 3, 257}; /* IPv4, IPv6, one-byte and 255-byte domains. */
    for (unsigned form = 0; form < 4; ++form)
        for (unsigned pipe = 0; pipe < 2; ++pipe)
        {
            begin(true, "127.0.0.1", 65536, 0, false);
            establish();
            uint32_t n                   = frame(wire, form, "A", 1);
            wire[port_offsets[form]]     = 0;
            wire[port_offsets[form] + 1] = 0;
            tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, n, pipe != 0, 320));
            twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier) && f.deliveries_down == 0,
                       "zero-port frame survived");
            end();
        }
}
static void testLimits(uint32_t pool_size)
{
    twfSetCase("parser retained-byte equality and one-over refusal");
    for (unsigned udp = 1; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", pool_size, 0, false);
        trojanclient_lstate_t *ls    = lineGetState(f.carrier, f.t);
        size_t                 limit = kTrojanClientMaxUdpBufferedBytes;
        uint8_t               *data  = memoryAllocateZero(limit);
        /* Model nested input while an outer parser owns the cursor. No callbacks
         * may run until that admission returns to its real outer dispatch. */
        ls->receiving = true;
        tunnelDownStreamPayload(f.t, f.carrier, bytes(data, (uint32_t) limit, false, 320));
        twfRequire(lineIsAlive(f.application) && bufferreaderLength(&ls->reader) == limit,
                   "exact retained limit refused");
        tunnelDownStreamPayload(f.t, f.carrier, bytes("x", 1, false, 320));
        twfRequire(! lineIsAlive(f.application), "retained input overflow survived");
        memoryFree(data);
        end();
    }
}

static void testUdpRetention(void)
{
    uint8_t wire[UINT16_MAX + kTrojanMaxUdpHeaderLen], body[UINT16_MAX];
    for (unsigned i = 0; i < sizeof(body); ++i)
        body[i] = (uint8_t) (i * 17U + 3U);

    twfSetCase("incomplete UDP body releases oversized backing without losing metadata or bytes");
    begin(true, "127.0.0.1", 128, 0, false);
    uint32_t n = frame(wire, 0, body, 100);
    tunnelDownStreamPayload(f.t, f.carrier, oversizedBytes(wire, 12));
    requireUdpRetention();
    trojanclient_lstate_t *ls = lineGetState(f.carrier, f.t);
    twfRequire(f.deliveries_down == 0 && ls->header_ready && bufferreaderHeaderLength(&ls->reader) == 11 &&
                   bufferreaderLength(&ls->reader) == 12 && bufferreaderHeadLength(&ls->reader) == 1,
               "compaction changed cached metadata or retained-body accounting");
    tunnelDownStreamPayload(f.t, f.carrier, bytes(wire + 12, n - 12, false, 320));
    twfRequire(f.deliveries_down == 1 && f.down_len == 100 && memoryEqual(f.down, body, 100) && f.headroom >= 352,
               "compacted partial UDP body changed bytes or onward padding");
    end();

    twfSetCase("nested oversized UDP input settles before returning and preserves active-head FIFO");
    begin(true, "127.0.0.1", 128, 0, false);
    n = frame(wire, 0, "A", 1);
    n += frame(wire + n, 0, "B", 1);
    f.nested   = oversizedBytes("\1\177\0\0\1\1\xbb\0\1\r\nC", 12);
    f.boundary = 5;
    f.action   = 11;
    tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, n, false, 320));
    twfRequire(f.nested == NULL && f.deliveries_down == 3 && f.down_len == 3 && memoryEqual(f.down, "ABC", 3),
               "nested compaction reordered or lost admitted datagrams");
    requireUdpRetention();
    end();

    twfSetCase("nested UDP compaction refusal closes both lines and releases pending input");
    begin(true, "127.0.0.1", 2 * kTrojanClientMaxInputCharge, 0, false);
    const uint32_t nested_bytes = bufferpoolGetMediumBufferSize(f.env.pool) + 1U;
    uint8_t       *nested_data  = memoryAllocateZero(nested_bytes);
    f.nested                    = oversizedBytes(nested_data, nested_bytes);
    memoryFree(nested_data);
    f.boundary = 5;
    f.action   = 12;
    tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, n, false, 320));
    twfRequire(f.nested == NULL && f.deliveries_down == 1 && f.down_len == 1 && f.down[0] == 'A' && f.finishes == 1 &&
                   f.transport_finishes == 1,
               "retention refusal delivered later input or omitted association cleanup");
    end();

    twfSetCase("complete UDP input drains before retained charge refusal");
    begin(true, "127.0.0.1", 2 * kTrojanClientMaxInputCharge, 0, false);
    n = frame(wire, 0, body, sizeof(body));
    tunnelDownStreamPayload(f.t, f.carrier, oversizedBytes(wire, n));
    twfRequire(f.deliveries_down == 1 && f.down_len == sizeof(body) && memoryEqual(f.down, body, sizeof(body)),
               "complete UDP frame was subjected to retained storage limits before draining");
    requireUdpRetention();
    end();
}

static void testFailuresAndClose(void)
{
    twfSetCase("parser admission refusal and Finish at real callback boundaries");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        if (udp || false)
        {
            begin(udp, "127.0.0.1", 128, 0, false);
            fail_queue = true;
            tunnelDownStreamPayload(f.t, f.carrier, bytes("x", 1, true, 320));
            twfRequire(! lineIsAlive(f.application), "parser queue refusal left flow alive");
            end();
        }
        for (unsigned action = kActionApplicationFinish; action <= kActionTransportFinish; ++action)
            for (unsigned boundary = 1; boundary <= 7; ++boundary)
            {
                const bool next_callback = boundary == 2 || boundary == 4;
                const bool from_next     = action == kActionTransportFinish;
                /* Init can also reenter the application through Est. Other
                 * boundaries close from the peer receiving the callback. */
                if (boundary != 1 && next_callback != from_next)
                    continue;
                /* The later callback boundaries are exercised after request commitment. */
                beginWithTimeout(udp, "127.0.0.1", 128, boundary == 1 ? action : 0, false, boundary >= 4 ? 0 : 400);
                if (boundary != 1)
                {
                    if (boundary >= 4)
                        establish();
                    f.boundary = boundary;
                    f.action   = action;
                    if (boundary == 3)
                        establish();
                    if (boundary == 2 || boundary == 4)
                        tunnelUpStreamPayload(f.t, f.application, bytes("A", 1, true, 320));
                    if (boundary == 5)
                        tunnelDownStreamPayload(
                            f.t, f.carrier, bytes(udp ? "\1\177\0\0\1\1\xbb\0\1\r\nC" : "A", udp ? 12 : 1, true, 320));
                    if (boundary >= 6)
                    {
                        tunnelDownStreamPause(f.t, f.carrier);
                        if (boundary == 7)
                            tunnelDownStreamResume(f.t, f.carrier);
                    }
                }
                twfRequire(! lineIsAlive(f.application), "Finish callback did not close application");
                twfRequire(f.transport_finishes == (from_next ? 0U : 1U) && f.finishes == (from_next ? 1U : 0U),
                           "Finish was reflected or missed the opposite peer");
                end();
            }
    }
}
static void testFallback(void)
{
    twfSetCase("split pipe bodies and complete pressure fallback");
    uint8_t payload[UINT16_MAX], wire[UINT16_MAX + kTrojanMaxUdpHeaderLen];
    memset(payload, 'p', sizeof(payload));
    uint32_t n = frame(wire, 0, payload, sizeof(payload));
    for (unsigned fault = 0; fault < 4; ++fault)
    {
        begin(true, "127.0.0.1", 128, 0, false);
        establish();
        for (unsigned offset = 0; offset < n;)
        {
            unsigned size = min(2048U, n - offset);
            sbuf_t  *part = bytes(wire + offset, size, true, 320);
            if (offset + size == n)
            {
                if (fault == 1)
                    held_pipes = testSpliceInventoryHoldAvailable(getCurrentWorkerBufferPool());
                pressure           = fault == 2;
                immediate_pressure = fault == 3;
            }
            tunnelDownStreamPayload(f.t, f.carrier, part);
            offset += size;
        }
        twfRequire(f.deliveries_down == 1 && f.down_len == sizeof(payload) &&
                       memcmp(f.down, payload, sizeof(payload)) == 0,
                   "fallback lost partial pipe progress");
        twfRequire(f.headroom >= 320, "fallback lost onward padding");
#if WW_HAVE_SPLICE
        if (fault == 1)
            twfRequire(held_pipes.count != 0 && ! f.last_splice,
                       "exhausted inventory did not select ordinary fallback");
        if (fault == 2)
            twfRequire(moves >= 2 && ! f.last_splice, "partial transfer pressure did not select complete fallback");
        if (fault == 3)
            twfRequire(pressure_refusals != 0 && ! f.last_splice,
                       "immediate pipe pressure did not select ordinary fallback");
#endif
        end();
    }
}

static void testPrefixesAndFragments(void)
{
    twfSetCase("resident prefixes, mixed assembly, exact padding and unrestricted fragments");
    beginWithTimeout(true, "127.0.0.1", 128, 0, false, 0);
    establish();
    sbuf_t *b = bytes("body", 4, true, 320);
    sbufShiftLeft(b, 3);
    sbufWrite(b, "pre", 3);
    tunnelUpStreamPayload(f.t, f.application, b);
    twfRequire(f.up_len == 86 && memcmp(f.up + 79, "prebody", 7) == 0, "resident prefix was overwritten");
    twfRequire(f.parser_reads == 0, "padded UDP send read body");
    uint8_t  wire[2048];
    uint32_t n = frame(wire, 0, "prebody", 7);
    b          = bytes(wire + 11, 7, true, 320);
    sbufShiftLeft(b, 11);
    sbufWrite(b, wire, 11);
    tunnelDownStreamPayload(f.t, f.carrier, b);
    twfRequire((! WW_HAVE_SPLICE || f.last == b) && f.down_len == 7 && memcmp(f.down, "prebody", 7) == 0,
               "whole private body not transferred");
    twfRequire(f.parser_reads == 0, "resident header materialized pipe body");
    /* One ordinary body byte, two pipe bytes, one ordinary byte: assembly must
     * select a pipe before consuming the first source. */
    n = frame(wire, 0, "ABCD", 4);
    tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, 12, false, 320));
    tunnelDownStreamPayload(f.t, f.carrier, bytes(wire + 12, 2, true, 320));
    tunnelDownStreamPayload(f.t, f.carrier, bytes(wire + 14, 1, false, 320));
    twfRequire(memcmp(f.down + 7, "ABCD", 4) == 0, "mixed body bytes changed");
    twfRequire(f.last_splice ? f.parser_reads == 0 : f.parser_reads <= 4,
               "mixed extraction read beyond its body or materialized a preserved pipe");
    /* More than 1,024 fragments compact instead of rejecting a valid datagram. */
    memset(wire + 11, 'x', 1500);
    n = frame(wire, 0, NULL, 1500);
    memset(wire + 11, 'x', 1500);
    f.paused_down = true;
    tunnelUpStreamPause(f.t, f.application);
    for (unsigned i = 0; i < n; ++i)
    {
        tunnelDownStreamPayload(f.t, f.carrier, bytes(wire + i, 1, false, 320));
        requireUdpRetention();
    }
    twfRequire(lineIsAlive(f.application) && f.deliveries_down == 3, "valid fragment count rejected");
    f.paused_down = false;
    tunnelUpStreamResume(f.t, f.application);
    twfRequire(f.deliveries_down == 3 && f.down_len == 1511, "fragmented datagram boundary changed");
    end();

    /* Receive output needs more headroom than this source or the splice pool.
     * Shared helpers must return a sufficiently padded ordinary replacement. */
    beginWithTimeout(true, "127.0.0.1", 128, kInitSetReceivePadding, false, 0);
    establish();
    n = frame(wire, 0, "padded", 6);
    b = bytes(wire, n, true, 32);
    tunnelDownStreamPayload(f.t, f.carrier, b);
    twfRequire(f.headroom >= 352 && memcmp(f.down, "padded", 6) == 0, "receive replacement lost padding");
    b = bytes("send", 4, true, 0);
    tunnelUpStreamPayload(f.t, f.application, b);
    twfRequire(f.headroom >= 352 - 11 && memcmp(f.up + 79, "send", 4) == 0, "send replacement lost padding");
    end();
}

static void testReentrancy(void)
{
    twfSetCase("request and Est reentry publish before callbacks");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", 128, 0, false);
        f.boundary = 2;
        f.action   = 9;
        tunnelUpStreamPayload(f.t, f.application, bytes("A", 1, true, 320));
        establish();
        twfRequire(f.ests == (udp ? 1U : 3U) && f.requests == 1, "nested Est mapping or request count changed");
        end();
        begin(udp, "127.0.0.1", 128, 0, false);
        f.boundary = 3;
        f.action   = 5;
        establish();
        twfRequire(f.ests == (udp ? 1U : 2U) && f.requests == 1 && f.up_len == 68 + (udp ? 12 : 1),
                   "Est input was split from request");
        end();
        begin(udp, "127.0.0.1", 128, 0, false);
        f.boundary = 2;
        f.action   = 5;
        tunnelUpStreamPayload(f.t, f.application, bytes("A", 1, true, 320));
        twfRequire(f.requests == 1 && f.up[79 * udp + 68 * ! udp] == 'A' && f.up[f.up_len - 1] == 'C',
                   "nested payload overtook initial output");
        end();
    }
}

static void testSetupAndCallbackBudget(void)
{
    twfSetCase("failed setup and admission during Est");
    begin(false, "127.0.0.1", 128, 0, false);
    tunnelUpStreamFin(f.t, f.application);
    lineDestroy(f.application);
    lineUnref(f.application);
    f.application = f.carrier = twfLinePoolCreateLine(&f.lines);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.application), kAddressContextTransportTcp);
    lineRef(f.application);
    trojanclient_tstate_t *ts = tunnelGetState(f.t);
    ts->target_port_source    = kDvsFirstOption;
    tunnelUpStreamInit(f.t, f.application);
    twfRequire(! lineIsAlive(f.application) && f.finishes == 1 && f.transport_finishes == 1,
               "failed target setup finished an uninitialized next branch");
    end();
}

static void testFirstPayload(void)
{
    twfSetCase("ordinary first output materializes prefix and pipe before Est");
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned representation = 0; representation < 3; ++representation)
        {
            begin(udp, "127.0.0.1", 128, 1, true);
            twfRequire(f.requests == 0 && f.up_len == 0, "Init emitted request");
            sbuf_t *body = bytes("body", 4, representation != 0, 320);
            if (representation == 2)
            {
                sbufShiftLeft(body, 3);
                sbufWrite(body, "pre", 3);
            }
            unsigned length = representation == 2 ? 7 : 4;
            bool     ordinary         = ! sbufIsSplice(body);
            uint32_t expected_padding =
                ordinary ? sbufGetHeadroom(body) - 68 - (udp ? 11 : 0) : bufferpoolGetLargeBufferPadding(f.env.pool);
            tunnelUpStreamPayload(f.t, f.application, body);
            twfRequire(f.requests == 1 && f.deliveries_up == 0 && ! f.last_splice && f.headroom == expected_padding &&
                           (! ordinary || f.last == body),
                       "initial output split, splice-backed or missing padding");
            twfRequire(f.up_len == 68 + (udp ? 11 : 0) + length &&
                           memcmp(f.up + f.up_len - length, representation == 2 ? "prebody" : "body", length) == 0,
                       "combined first payload lost bytes");
            establish();
            twfRequire(f.ests == (udp ? 1U : 2U) && wloopNTimers(f.env.loop) == 0,
                       "pre-Est send created timer or changed Est mapping");
            end();
        }
    begin(false, "127.0.0.1", 128, 0, false);
    tunnelUpStreamPayload(f.t, f.application, bytes("", 0, false, 320));
    twfRequire(f.requests == 0, "empty TCP triggered request");
    end();
    begin(true, "127.0.0.1", 128, 0, false);
    tunnelUpStreamPayload(f.t, f.application, bytes("", 0, false, 320));
    twfRequire(f.requests == 1, "empty UDP policy changed");
    end();
}

static void testFirstPayloadReuse(void)
{
    twfSetCase("initial ordinary request reuses exact header padding and preserves the complete wire output");
    char domain[256];
    memorySet(domain, 'a', 255);
    domain[255]                  = 0;
    const char    *targets[]     = {"127.0.0.1", "::1", domain};
    const uint32_t tcp_headers[] = {68, 80, 320};
    const uint32_t udp_headers[] = {11, 23, 263};
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned form = 0; form < 3; ++form)
        {
            uint32_t headers = udp ? 68 + udp_headers[form] : tcp_headers[form];
            uint8_t  expected[512];
            for (unsigned space = 0; space < 3; ++space)
            {
                begin(udp, targets[form], 128, 0, false);
                uint32_t padding = space == 0 ? headers - 1 : headers + (space == 2 ? 19 : 0);
                sbuf_t  *body    = bytes("payload", 7, false, 512);
                sbufShiftLeft(body, sbufGetHeadroom(body) - padding);
                sbufSetLength(body, 7);
                sbufWrite(body, "payload", 7);
                tunnelUpStreamPayload(f.t, f.application, body);
                twfRequire(f.requests == 1 && f.up_len == headers + 7 && ! f.last_splice &&
                               memoryCompare(f.up + headers, "payload", 7) == 0,
                           "initial request split or corrupted the first body");
                if (space == 0)
                {
                    twfRequire(f.last != body && f.headroom >= bufferpoolGetLargeBufferPadding(f.env.pool),
                               "insufficient headroom did not use a padded replacement");
                    memoryCopy(expected, f.up, f.up_len);
                }
                else
                {
                    twfRequire(f.last == body && f.headroom == padding - headers &&
                                   memoryCompare(f.up, expected, f.up_len) == 0,
                               "ordinary prepend copied the payload or changed the wire encoding");
                }
                end();
            }
        }
}

static void testInitialAllocationRefusal(void)
{
    twfSetCase("unrepresentable first-output refusal settles source and waiting timer");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", 128, 0, false);
        establish();
        sbuf_t *body            = bytes("owned", 5, true, 0);
        fail_initial_allocation = true;
        tunnelUpStreamPayload(f.t, f.application, body);
        twfRequire(! lineIsAlive(f.application) && f.requests == 0 && wloopNTimers(f.env.loop) == 0,
                   "failed initial allocation leaked source, timer or association");
        end();
    }
}

static void testOptionalSettings(void)
{
    twfSetCase("optional client settings require a known protocol and boolean verbose");
    begin(false, "127.0.0.1", 128, 0, false);
    cJSON *settings = f.node.node_settings_json;
    cJSON_DeleteItemFromObject(settings, "protocol");
    tunnel_t *client = trojanclientTunnelCreate(&f.node);
    twfRequire(client != NULL, "omitted client settings rejected");
    const trojanclient_tstate_t *ts = tunnelGetState(client);
    twfRequire(ts->protocol == kProxyClientProtocolTcp && ! ts->verbose, "client defaults changed");
    client->onDestroy(client, wwLifecycleStartupRollback());

    static const char *const invalid[][2] = {
        {"protocol", "3"},
        {"protocol", "false"},
        {"protocol", "\"other\""},
        {"proto", "null"},
        {"proto", "\"\""},
        {"proto", "\"udp\\u0000more\""},
        {"verbose", "\"false\""},
        {"verbose", "1"},
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        const char *key = invalid[i][0];
        cJSON_AddItemToObject(settings, key, cJSON_Parse(invalid[i][1]));
        twfRequire(trojanclientTunnelCreate(&f.node) == NULL, "malformed client setting accepted");
        cJSON_DeleteItemFromObject(settings, key);
    }

    cJSON_AddStringToObject(settings, "proto", "Udp-Associate");
    cJSON_AddBoolToObject(settings, "verbose", true);
    client = trojanclientTunnelCreate(&f.node);
    twfRequire(client != NULL, "valid client settings rejected");
    ts = tunnelGetState(client);
    twfRequire(ts->protocol == kProxyClientProtocolUdp && ts->verbose, "protocol alias or verbose ignored");
    client->onDestroy(client, wwLifecycleStartupRollback());
    end();
}

static void testTimeoutConfiguration(void)
{
    twfSetCase("real constructor timeout range and invalid JSON values");
    const char *values[] = {"0", "17", "4294967295", "-1", "0.5", "null", "true", "\"17\"", "4294967296"};
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
    {
        begin(false, "127.0.0.1", 128, 0, false);
        cJSON_AddItemToObject(f.node.node_settings_json, "first-payload-timeout-ms", cJSON_Parse(values[i]));
        tunnel_t *other = trojanclientTunnelCreate(&f.node);
        twfRequire((other != NULL) == (i < 3), "constructor timeout acceptance changed");
        if (other != NULL)
        {
            uint32_t expected = i == 0 ? 0U : i == 1 ? 17U : UINT32_MAX;
            twfRequire(((trojanclient_tstate_t *) tunnelGetState(other))->first_payload_timeout_ms == expected,
                       "constructor truncated timeout");
            other->onDestroy(other, wwLifecycleStartupRollback());
        }
        end();
    }
}

static void testTimers(void)
{
    twfSetCase("first-payload deadline starts after next Init on the cached owner clock");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", 128, kInitSetCachedClock, false);
        trojanclient_lstate_t *ls = lineGetState(f.carrier, f.t);
        twfRequire(f.ests == 0 && f.requests == 0 && ls->first_payload.timer != NULL &&
                       ls->first_payload.deadline_us == first_payload_cached_us + 400000,
                   "first-payload deadline missed Init or sampled the wrong clock");
        end();
    }

    twfSetCase("TCP advisory Pause and UDP carrier control preserve idle-header deadlines");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        beginWithTimeout(udp, "127.0.0.1", 128, 1, false, 0);
        twfRequire(f.ests == 0 && f.requests == (udp ? 0U : 1U) && wloopNTimers(f.env.loop) == 0,
                   "zero timeout waited for Est or ignored the exact-line role");
        tunnelDownStreamResume(f.t, f.carrier);
        establish();
        twfRequire(f.requests == 1 && f.ests == (udp ? 1U : 2U), "Resume or Est stranded or repeated the request");
        end();
    }
    twfSetCase("Est and first payload during Init commit the combined request before the fallback");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        beginWithTimeout(udp, "127.0.0.1", 128, kInitEstWithPayload, false, 0);
        twfRequire(f.ests == 1 && f.requests == 1 && f.up_len == 68 + (udp ? 12 : 1) && f.up[f.up_len - 1] == 'C' &&
                       wloopNTimers(f.env.loop) == 0,
                   "Init reentry split the first payload or scheduled a duplicate request");
        end();
    }
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned mode = 0; mode < 9; ++mode)
        {
            begin(udp, "127.0.0.1", 128, 0, false);
            establish();
            trojanclient_lstate_t *ls = lineGetState(f.carrier, f.t);
            twfRequire(f.ests == (udp ? 1U : 2U) && f.requests == 0 && ls->first_payload.timer != NULL,
                       "idle deadline missing or header sent early");
            uint64_t deadline = ls->first_payload.deadline_us;
            establish();
            twfRequire(f.ests == (udp ? 1U : 4U) && ls->first_payload.deadline_us == deadline &&
                           wloopNTimers(f.env.loop) == 1,
                       "duplicate Est reset deadline or changed mapping");
            if (mode == 0)
            {
                tunnelUpStreamPayload(f.t, f.application, bytes("A", 1, true, 320));
                twfRequire(ls->first_payload.timer == NULL && wloopNTimers(f.env.loop) == 0 &&
                               f.up_len == 68 + (udp ? 11 + 1 : 1),
                           "data did not cancel timer");
            }
            else if (mode == 1)
            {
                wtimerTestMakePendingOneShot(ls->first_payload.timer);
                discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(f.requests == 0 && ls->first_payload.timer != NULL && wloopNTimers(f.env.loop) == 1,
                           "early rounded expiry violated absolute deadline");
            }
            else if (mode == 8)
            {
                refuse_first_payload_reset = true;
                wtimerTestMakePendingOneShot(ls->first_payload.timer);
                discard wloopProcessEvents(f.env.loop, 0);
                refuse_first_payload_reset = false;
                twfRequire(! lineIsAlive(f.application) && f.requests == 0 && wloopNTimers(f.env.loop) == 0,
                           "first-payload rearm refusal stranded the association");
            }
            else if (mode == 2)
            {
                wloopCloseNormalAdmission(f.env.loop);
                wloopQuiesceNormalWork(f.env.loop);
                twfRequire(ls->first_payload.timer->quiesced && f.requests == 0,
                           "quiescence emitted header or reclaimed owner's timer handle");
            }
            else if (mode == 3)
            {
                wtimerTestMakePendingOneShot(ls->first_payload.timer);
                tunnelDownStreamFin(f.t, f.carrier);
                discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(! lineIsAlive(f.application) && f.requests == 0, "canceled pending timer emitted header");
            }
            else
            {
                if (mode != 4)
                    tunnelDownStreamPause(f.t, f.carrier);
                ls->first_payload.deadline_us = getHRTimeUs() - 1;
                wtimerTestMakePendingOneShot(ls->first_payload.timer);
                if (mode == 4)
                {
                    f.boundary = 2;
                    f.action   = kActionTransportFinish;
                }
                discard wloopProcessEvents(f.env.loop, 0);
                if (mode == 4)
                    twfRequire(! lineIsAlive(f.application) && f.requests == 1, "timer callback Finish leaked line");
                else
                {
                    twfRequire(f.requests == (udp ? 0U : 1U) &&
                                   firstPayloadWindowIsDue(&ls->first_payload) == (udp != 0) &&
                                   ls->first_payload.timer == NULL,
                               "due header ignored the exact-line role or retained executing one-shot");
                    if (mode == 5)
                        tunnelDownStreamResume(f.t, f.carrier);
                    else if (mode == 6)
                        tunnelUpStreamPayload(f.t, f.application, bytes("A", 1, true, 320));
                    else
                    {
                        f.boundary = 7;
                        f.action   = 5;
                        tunnelDownStreamResume(f.t, f.carrier);
                    }
                    twfRequire(f.requests == 1 && ! firstPayloadWindowIsDue(&ls->first_payload) &&
                                   wloopNTimers(f.env.loop) == 0 &&
                                   f.up_len == 68 + (mode == 5 ? 0
                                                     : udp     ? 11 + 1
                                                               : 1),
                               "due header duplicated, failed to combine, or failed Resume");
                    tunnelDownStreamResume(f.t, f.carrier);
                    twfRequire(f.requests == 1, "duplicate Resume repeated request");
                }
            }
            end();
        }
    twfSetCase("stop request during Init permits the final-turn first-payload timer");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", 128, kInitRequestQuiesce, false);
        twfRequire(lineIsAlive(f.application) && f.requests == 0 && wloopNTimers(f.env.loop) == 1 &&
                       wloopQuiesceRequested(f.env.loop) && ! wloopIsQuiescing(f.env.loop),
                   "stop request interrupted first-payload timer creation in the final turn");
        wloopQuiesceNormalWork(f.env.loop);
        end();
    }
    twfSetCase("real-loop idle header expires with no Est");
    beginWithTimeout(false, "127.0.0.1", 128, 0, false, 1);
    uint64_t stop = getHRTimeUs() + 1000000;
    while (f.requests == 0 && getHRTimeUs() < stop)
        discard wloopProcessEvents(f.env.loop, 5);
    twfRequire(f.ests == 0 && f.requests == 1 && f.up_len == 68, "real-loop timer did not expire without Est");
    end();
}

static void testNestedClients(void)
{
    twfSetCase("nested clients combine a 1 MiB body before Est");
    char domain[256];
    memset(domain, 'a', 255);
    domain[255] = 0;
    begin(false, domain, 128, 0, false);
    tunnelUpStreamFin(f.t, f.application);
    lineDestroy(f.application);
    lineUnref(f.application);
    twfLinePoolTeardown(&f.lines);
    tunnel_t *inner = trojanclientTunnelCreate(&f.node);
    twfRequire(inner != NULL, "nested client construction failed");
    inner->chain_index   = 3;
    inner->lstate_offset = f.t->lstate_size;
    inner->chain         = f.chain;
    tunnelBind(f.t, inner);
    tunnelBind(inner, f.next);
    twfLinePoolSetup(&f.lines, f.t->lstate_size + inner->lstate_size, 8);
    f.chain->line_pools[0] = f.lines.pools[0];
    f.application = f.carrier = twfLinePoolCreateLine(&f.lines);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.application), IP_PROTO_TCP);
    lineRef(f.application);
    tunnelUpStreamInit(f.t, f.application);
    uint32_t length = 1024 * 1024;
    uint8_t *data   = memoryAllocate(length);
    memset(data, 'x', length);
    tunnelUpStreamPayload(f.t, f.application, bytes(data, length, false, 320));
    twfRequire(f.requests == 1 && f.deliveries_up == 0 && ! f.last_splice && f.up_len == length + 640 &&
                   memcmp(f.up + 640, data, length) == 0,
               "nested first requests split or truncated body");
    twfRequire(! tunnelIsActiveForLine(inner, f.application), "inner TCP client remained active");
    twfRequireLineStateZeroed(f.application, inner, "inner TCP client retained state");
    memoryFree(data);
    sbuf_t *later = bytes("later", 5, true, 320);
    tunnelUpStreamPayload(f.t, f.application, later);
    twfRequire(f.last == later && f.last_splice == (bool) WW_HAVE_SPLICE, "nested later TCP lost splice identity");
    end();
    inner->onDestroy(inner, wwLifecycleStartupRollback());
}

static void testTimerWorker(void)
{
    twfSetCase("timer uses exact nonzero carrier worker");
    test_wid = 1;
    begin(true, "127.0.0.1", 128, 0, false);
    establish();
    trojanclient_lstate_t *ls = lineGetState(f.carrier, f.t);
    twfRequire(lineGetWID(f.carrier) == 1 && ls->first_payload.timer != NULL &&
                   ls->first_payload.timer->loop == f.env.loop && ls->first_payload.timer->loop->wid == 1,
               "timer used foreign worker loop");
    end();
    test_wid = 0;
}

static void testInitAdmission(void)
{
    for (test_wid = 0; test_wid < 2; ++test_wid)
        for (unsigned udp = 0; udp < 2; ++udp)
            for (unsigned admission = 1; admission <= 2; ++admission)
            {
                twfSetCase(admission == 1 ? "TrojanClient timer setup refuses after the owner enters quiescence"
                                          : "TrojanClient timer setup refuses after quiescence without a wake");
                beginWithOptions(udp, "127.0.0.1", 128, 0, true, admission, 400);
                twfRequire(! lineIsAlive(f.application) && f.finishes == 1 && f.inits == 1 && f.carrier != NULL &&
                               f.transport_finishes == 1 && f.requests == 0 && wloopNTimers(f.env.loop) == 0,
                           "closed timer admission did not settle the transient transport and its application");
                twfRequireEqualU32(twfLineRefCount(f.application), 1, "Init refusal leaked a line reference");
                end();
            }
    test_wid = 0;
}

static void sendFinalAdmittedPayload(void *context)
{
    unsigned admission = *(unsigned *) context;
    twfRequire(wloopCurrentThreadInNormalCallback(f.env.loop), "final delivery lacks an admitted callback root");
    requestQuiesce(admission);
    tunnelUpStreamPayload(f.t, f.application, bytes("B", 1, false, 320));
    if (f.udp)
    {
        uint8_t  wire[264];
        uint32_t length = frame(wire, 0, "R", 1);
        tunnelDownStreamPayload(f.t, f.carrier, bytes(wire, length, false, 320));
    }
    else
        tunnelDownStreamPayload(f.t, f.carrier, bytes("R", 1, false, 320));
}

static void testExistingAssociationAfterAdmissionClose(void)
{
    twfSetCase("TrojanClient already-admitted TCP/UDP payloads finish while a stop request is pending");
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned admission = 1; admission <= 2; ++admission)
        {
            beginWithTimeout(udp, "127.0.0.1", 128, 0, true, 0);
            establish();
            size_t  prior_up = f.up_len;
            line_t *carrier  = f.carrier;
            twfRequire(f.requests == 1 && f.inits == 1, "fixture did not establish its original association");
            twfRequire(wloopInvokeNormalCallback(f.env.loop, sendFinalAdmittedPayload, &admission),
                       "fixture failed to admit its final callback root");
            twfRequire(lineIsAlive(f.application) && f.carrier == carrier && f.inits == 1 && f.finishes == 0 &&
                           f.transport_finishes == 0 && f.requests == 1 && f.up_len == prior_up + (udp ? 12 : 1) &&
                           f.up[f.up_len - 1] == 'B' && f.down_len == 1 && f.down[0] == 'R',
                       "pending stop request interrupted an existing association's final payloads");
            end();
        }
}

int main(void)
{
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "crypto initialization failed");
    testInitAdmission();
    testExistingAssociationAfterAdmissionClose();
    testDomainAddressOwnership();
    testUdpTargetSnapshot();
    testFirstPayload();
    testFirstPayloadReuse();
    testUdpFirstPayloadBoundary();
    testInitialAllocationRefusal();
    testOptionalSettings();
    testTimeoutConfiguration();
    testTimers();
    testTimerWorker();
    testNestedClients();
    testTcp(false);
    testTcp(true);
    testRequestAndPause();
    for (unsigned form = 0; form < 4; ++form)
    {
        testUdp(form, false);
        testUdp(form, true);
        testSplits(form);
    }
    testPrefixesAndFragments();
    testReentrancy();
    testUdpPause();
    testUdpRetention();
    testMalformed();
    testLimits(128);
    testLimits(128 * 1024);
    testFailuresAndClose();
    testFallback();
    testSetupAndCallbackBudget();
    puts("TrojanClient framing, splice, pressure, limits and lifetime tests passed");
    return 0;
}
