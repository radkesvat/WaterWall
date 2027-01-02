/* The previous mock owns the application. The client borrows it for TCP and owns
 * a separate carrier for UDP. Count parser reads before the sink inspects delivered bytes.
 * The no-splice target exercises ordinary fallback without the pipe wrappers.
 * CTest: waterwall.vlessclient_splice_unit and waterwall.vlessclient_no_splice_unit
 */
#include "VlessClient/interface.h"
#include "dns_strategy.h"
#include "fixtures/protocols/flow_probe.h"
#include "internal.h"
#include "loggers/network_logger.h"
#include "splice_buffer.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/proxy_client_faults.h"
#include "fixtures/protocols/proxy_deadline.h"
#include "fixtures/protocols/proxy_splice_faults.h"
#include "fixtures/protocols/splice_source.h"
#include "fixtures/worker_shutdown.h"

static test_splice_inventory_hold_t held_pipes;

typedef struct fixture_s
{
    twf_worker_env_t env;
    uint64_t                   init_time;
    worker_t         workers[3];
    buffer_pool_t   *buffer_pools[2];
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
    uint32_t         down_lengths[16];
    uint32_t         pauses, resumes;
    unsigned         action, boundary;
    bool             udp, paused_up, paused_down, last_splice;
    bool                       expect_init_refusal;
    bool             inject_extra;
    bool                       expect_active_request;
    bool             retention_pipe;
    unsigned                   retention_case, retention_size;
    sbuf_t          *last;
    uint32_t         headroom;
} fixture_t;
static fixture_t f;
static wid_t     test_wid;
static uint16_t  setup_padding = 320;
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
    sbuf_t *b = twfTrackAcquired(sbufCreateWithPadding(kLinePayloadLimit + 1024, 320));
    sbufWrite(b, data, len);
    sbufSetLength(b, len);
    twfRequire(sbufGetQueueCharge(b) > kLinePayloadLimit, "fixture did not exceed retained charge");
    return b;
}

static void requireUdpRetentionSettled(vlessclient_lstate_t *ls)
{
    size_t charge = lineInputCost(ls->line, false).charge;
    twfRequire(charge <= kLinePayloadLimit, "UDP retained input exceeded its charge threshold");
}

enum
{
    kActionApplicationFinish = 7,
    kActionTransportFinish,
};

enum
{
    kQueueFragments,
    kQueueLargeAllocation,
    kQueueChargeOverflow,
    kQueueEmptyBodies,
    kCloseBeforeDelivery
};

static void finishFromApplication(void)
{
    tunnelCloseFrom(f.prev, f.application);
    twfRequire(! lineCanStartWork(f.application, f.prev), "application still admits work after close");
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
        tunnelHoldPressure(f.next, f.carrier, true);
        if (action == 2)
        {
            f.paused_up = false;
            tunnelReleaseInput(f.next, f.carrier, true);
        }
    }
    if (action == 3 || action == 4)
    {
        f.paused_down = true;
        tunnelHoldPressure(f.prev, f.application, false);
        if (action == 4)
        {
            f.paused_down = false;
            tunnelReleaseInput(f.prev, f.application, false);
        }
    }
    if (action == 5)
        tunnelUpstreamPayload(f.t, f.application, bytes("C", 1, false, 320));
    if (action == 6)
        tunnelDownstreamPayload(f.t, f.carrier, bytes("Z", 1, false, 320));
    if (action == kActionApplicationFinish)
        finishFromApplication();
    if (action == kActionTransportFinish)
    {
        tunnelCloseFrom(f.next, f.carrier);
        twfRequire(! lineCanStartWork(f.carrier, f.next), "transport still admits work after close");
    }
    if (action == 9)
        tunnelDownstreamEst(f.t, f.carrier);
    if (action == 10)
        tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\1C", 3, false, 320));
    if (action == 11)
    {
        uint8_t *data = memoryAllocate((2 * kTunnelPayloadHandoffBytes));
        memset(data, 'r', (2 * kTunnelPayloadHandoffBytes));
        tunnelDownstreamPayload(f.t, f.carrier, bytes(data, (2 * kTunnelPayloadHandoffBytes), false, 320));
        if (f.inject_extra)
            tunnelDownstreamPayload(f.t, f.carrier, bytes("x", 1, false, 320));
        memoryFree(data);
    }
    if (action == 13)
        tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\0R", 3, false, 320));
    if (action == 14)
    {
        tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\0", 2, false, 320));
        tunnelUpstreamPayload(f.t, f.application, bytes("C", 1, false, 320));
    }
    if (action == 15)
    {
        tunnelDownstreamPayload(f.t, f.carrier, bytes("Z", 1, false, 320));
        tunnelUpstreamPayload(f.t, f.application, bytes("C", 1, false, 320));
        twfRequire(tunnelIsEnabledForLine(f.t, f.application),
                   "request retired the protocol while an older response body was queued");
    }
    if (action == 16)
    {
        vlessclient_lstate_t *ls = lineGetState(f.carrier, f.t);
        twfRequire(tunnelInputBytes(f.t, f.carrier, false) == 3 && f.down_len == 1,
                   "application callback entered an active parser or lost the incomplete suffix");
        requireUdpRetentionSettled(ls);
        tunnelDownstreamPayload(f.t, f.carrier, bytes("CD", 2, f.retention_pipe, 320));
        twfRequire(f.down_len == 1 && tunnelInputBytes(f.t, f.carrier, false) == 3,
                   "carrier input reentered across the application line");
    }
    if (action == 12)
    {
        uint8_t data[2048];
        const unsigned empty = f.retention_case == kQueueEmptyBodies ? 4096 : 0;
        for (unsigned i = 0; i < empty; ++i)
            tunnelDownstreamPayload(f.t, f.carrier, bytes("", 0, false, 320));
        const unsigned count = f.retention_case == kQueueLargeAllocation ? 1023U : 1024U;
        for (unsigned i = 0; i < count; ++i)
        {
            memset(data, (int) (i % 251), f.retention_size);
            tunnelDownstreamPayload(f.t, f.carrier, bytes(data, f.retention_size, f.retention_pipe, 384));
        }
        if (f.retention_case == kQueueLargeAllocation)
        {
            sbuf_t *last = twfTrackAcquired(sbufCreateWithPadding(4U << 20, 320));
            sbufSetLength(last, 1);
            sbufWriteUI8(last, 'x');
            tunnelDownstreamPayload(f.t, f.carrier, last);
        }
        twfRequire(lineCanStartWork(f.application, f.t) && f.down_len == 1 &&
                       lineRunnableEventCount(f.carrier) == empty + 1024U,
                   "dispatcher did not preserve all waiting body entries");
        if (f.retention_case == kQueueChargeOverflow)
        {
            tunnelDownstreamPayload(f.t, f.carrier, oversizedBytes("", 0));
            twfRequire(! lineCanStartWork(f.application, f.t), "oversized empty replay left admission open");
        }
        if (f.retention_case == kCloseBeforeDelivery)
            finishFromApplication();
    }
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    ++f.finishes;
    twfRequire(l == f.application, "Finish reached owner on carrier line");
    if (f.carrier != NULL && f.carrier != l)
    {
        const vlessclient_lstate_t *carrier = lineGetState(f.carrier, f.t);
        twfRequire(! lineCanStartWork(f.carrier, f.t) && carrier->peer == NULL,
                   "owner notification left the carrier attached to its application");
    }
    if (f.expect_init_refusal)
    {
        twfRequire(lineIsAlive(l), "Init refusal destroyed the borrowed line before notifying its owner");
        twfRequireLineStateZeroed(l, f.t, "Init refusal notified its owner before clearing local state");
        /* Same-line TCP Init ran directly. Effective loop quiescence
         * refuses the UDP carrier's cross-line Init before delivery. */
        const unsigned initialized = f.udp ? 0 : 1;
        twfRequire((f.carrier != NULL) == ! f.udp && f.inits == initialized && f.transport_finishes == initialized,
                   "timer refusal notified an uninitialized transport or missed an initialized one");
    }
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
    kInitQueuedCarrier,
};
static const uint64_t first_payload_cached_us = UINT64_C(5000000000789);
static void           paused(tunnel_t *t, line_t *l);
static void           resumed(tunnel_t *t, line_t *l);
static void nextInit(tunnel_t *t, line_t *l)
{
    static twf_flow_probe_t sink;
    if (tunnelCanSend(t, l, false))
        twfProbeFlow(&sink, t, l, false, paused, resumed);
    ++f.inits;
    if (l != f.application && f.carrier != l)
        lineRef(l);
    f.carrier = l;
    twfRequire(lineGetWID(l) == test_wid && lineGetWID(f.application) == test_wid, "carrier changed owner worker");
    twfRequire(lineGetDestinationAddressContext(l)->proto_tcp, "carrier is not TCP");
    switch (f.action)
    {
    case kActionApplicationFinish:
        f.boundary = 3;
        tunnelPrevDownstreamEst(t, l);
        break;
    case kInitSetCachedClock:
        twfRequire(twfComponentTimers(f.env.loop) == (unsigned) f.udp,
                   "deadline did not follow the direct or queued Init submission");
        f.env.loop->cur_hrtime = first_payload_cached_us;
        break;
    case kInitRequestQuiesce:
        wloopRequestQuiesce(f.env.loop);
        break;
    case kInitEstWithPayload:
        f.boundary = 3;
        f.action   = 5;
        tunnelDownstreamEst(f.t, l);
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
static input_result_t receive(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b       = inputTake(input);
    bool up      = t == f.next;
    bool request = up && f.requests == 0;

    twfRequire(l == (up ? f.carrier : f.application), "Payload used wrong line");
    if (request)
        twfRequire(tunnelStreamBufferFits(b), "first request exceeded the stream handoff limit");
    if (request && f.expect_active_request)
    {
        vlessclient_lstate_t *ls = lineGetState(l, f.t);
        twfRequire(tunnelIsEnabledForLine(f.t, l) && ls->request_sent && ls->response_complete,
                   "request handed off after retirement or before publishing admission");
    }
    uint32_t n    = sbufGetLength(b);
    f.last        = b;
    f.last_splice = sbufIsSplice(b);
    f.headroom    = sbufGetHeadroom(b);
    f.parser_reads += splice_faults.reads;
    splice_faults.reads = 0;
    uint8_t *capture = up ? f.up : f.down;
    size_t  *length  = up ? &f.up_len : &f.down_len;
    twfRequire(*length + n <= sizeof(f.up), "fixture capture overflow");
    sbufReadRangeToMemory(b, capture + *length, n);
    splice_faults.reads = 0; /* Exclude the sink's materialization. */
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
        {
            if (f.deliveries_down < ARRAY_SIZE(f.down_lengths))
                f.down_lengths[f.deliveries_down] = n;
            ++f.deliveries_down;
        }
        performAction(up ? 4 : 5);
    }
    return kInputReady;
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
        wloopRequestQuiesce(f.env.loop);
    else
    {
        assert(mode == 2);
        /* Inject the stop bit without creating or writing a wake channel. */
        atomicStoreExplicit(&f.env.loop->stop_requested, true, memory_order_relaxed);
    }
    twfRequire(wloopQuiesceRequested(f.env.loop), "fixture did not publish its stop request");
}

static unsigned queued_before_init;

/* A caller in an upstream frame queues reverse filler, then starts the
 * application. The new carrier must keep its prepared state until Init,
 * even when a close is already queued behind the first request. */
static input_result_t queueCarrier(tunnel_t *owner, line_t *application, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(application, trigger);
    for (unsigned i = 0; i < queued_before_init; ++i)
        tunnelDownstreamEst(owner, application);
    tunnelNextUpstreamInit(owner, application);
    vlessclient_lstate_t *app = lineGetState(application, f.t);
    f.carrier                 = app->peer;
    twfRequire(f.carrier != NULL && f.inits == 0 && ! lineTunnelIsAttached(f.carrier, f.next),
               "carrier Init entered the application traversal");
    lineRef(f.carrier);
    tunnelNextUpstreamPayload(owner, application, bytes("A", 1, false, 320));
    finishFromApplication();
    const vlessclient_lstate_t *carrier = lineGetState(f.carrier, f.t);
    twfRequire(carrier->request_sent && ! lineCanStartWork(f.carrier, f.t) && f.requests == 0,
               "queued carrier close lost startup state or reopened its timer");
    return kInputReady;
}

static void beginWithOptions(bool udp, const char *target, uint32_t pool_size, unsigned init_action, bool context,
                             unsigned admission, uint32_t timeout_ms)
{
    memoryZero(&f, sizeof(f));
    memoryZero(&splice_faults, sizeof(splice_faults));
    f.udp                                           = udp;
    twfWorkerEnvSetupWithBufferSizes(&f.env, pool_size, 512, setup_padding, 8192, pool_size);
    if (test_wid != 0)
    {
        GSTATE.workers_count         = 2;
        f.workers[0]                 = f.env.worker;
        f.workers[1]                 = f.env.worker;
        f.workers[1].wid             = test_wid;
        f.buffer_pools[0] = f.buffer_pools[1] = f.env.pool;
        GSTATE.workers               = f.workers;
        GSTATE.shortcut_buffer_pools = f.buffer_pools;
        f.wios_pools[test_wid]       = f.env.wios_pool;
        GSTATE.shortcut_wios_pools   = f.wios_pools;
        f.loops[test_wid]            = f.env.loop;
        f.env.loop->wid              = test_wid;
        GSTATE.shortcut_loops        = f.loops;
        testWorkerBindWID(test_wid);
    }
    f.node = nodeVlessClientGet();
    twfRequire(f.node.flags == kNodeFlagSupportsSplice && f.node.required_padding_left == 280 &&
                   f.node.layer_group == kNodeLayer4 && f.node.layer_group_next_node == kNodeLayer4Stream &&
                   f.node.layer_group_prev_node == kNodeLayer4,
               "client capability or layer metadata changed");
    f.node.node_settings_json = cJSON_CreateObject();
    cJSON_AddStringToObject(f.node.node_settings_json, "uuid", "5783a3e7-e373-51cd-8642-c83782b807c5");
    cJSON_AddStringToObject(f.node.node_settings_json, "target-address", target);
    cJSON_AddNumberToObject(f.node.node_settings_json, "port", 443);
    cJSON_AddStringToObject(f.node.node_settings_json,
                            "protocol",
                            context ? "dest_context->protocol"
                            : udp   ? "udp"
                                    : "tcp");
    f.t = vlessclientTunnelCreate(&f.node);
    twfRequire(f.t != NULL, "client construction failed");
    twfRequire(((vlessclient_tstate_t *) tunnelGetState(f.t))->first_payload_timeout_ms == 400,
               "default timeout changed");
    ((vlessclient_tstate_t *) tunnelGetState(f.t))->first_payload_timeout_ms = timeout_ms;
    f.prev                                                                   = twfCreatePrevTunnel(&f.trace);
    f.next                                                                   = twfCreateNextTunnel(&f.trace);
    tunnelBind(f.prev, f.t);
    tunnelBind(f.t, f.next);
    tunnel_t *path[]         = {f.prev, f.t, f.next};
    f.chain                  = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, getWorkersCount());
    f.chain->supports_splice = WW_HAVE_SPLICE;
    f.application            = twfObservedLine(f.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.application), udp ? IP_PROTO_UDP : IP_PROTO_TCP);
    f.prev->fnFinishD  = ownerFinish;
    f.next->fnFinishU  = nextFinish;
    f.next->fnInitU    = nextInit;
    f.prev->fnEstD     = established;
    f.prev->fnPayloadD = f.next->fnPayloadU = receive;
    f.boundary                              = 1;
    f.action                              = init_action;
    f.expect_init_refusal                 = admission != 0;
    if (admission != 0)
    {
        requestQuiesce(admission);
        wloopBeginQuiesce(f.env.loop);
    }
    f.init_time = wloopNowLoopRunTime(f.env.loop);
    if (init_action == kInitQueuedCarrier)
    {
        f.prev->fnPayloadU = queueCarrier;
        tunnelUpstreamPayload(f.prev, f.application, bufferpoolGetSmallBuffer(lineGetBufferPool(f.application)));
    }
    else
        tunnelNextUpstreamInit(f.prev, f.application);
    static twf_flow_probe_t source;
    twfProbeFlow(&source, f.prev, f.application, true, paused, resumed);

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
static void requireTcpTransparent(void)
{
    twfRequire(tunnelIsTransparentForLine(f.t, f.application) && ! lineCanStartWork(f.application, f.t),
               "completed TCP setup did not leave an attached transparent relay");
    twfRequireLineStateZeroed(f.application, f.t, "TCP protocol cleanup retained or resurrected state");
    twfRequire(twfComponentTimers(f.env.loop) == 0, "TCP protocol cleanup retained a first-payload timer");
}
static void end(void)
{
    if (lineIsAlive(f.application))
    {
        if (f.udp)
            twfRequire(tunnelIsEnabledForLine(f.t, f.application) && tunnelIsEnabledForLine(f.t, f.carrier),
                       "UDP application or owned carrier lost its protocol");
        else if (! tunnelIsEnabledForLine(f.t, f.application))
            requireTcpTransparent();
        else
        {
            vlessclient_lstate_t *ls = lineGetState(f.application, f.t);
            twfRequire(! (ls->request_sent && ls->response_complete), "TCP setup left the protocol active");
        }
    }
    if (lineIsAlive(f.application))
    {
        finishFromApplication();
    }
    twfRequireLineStateZeroed(f.application, f.t, "application state leaked");
    if (f.carrier != NULL && f.carrier != f.application)
    {
        twfRequire(! lineIsAlive(f.carrier), "carrier survived teardown");
        twfRequireLineStateZeroed(f.carrier, f.t, "carrier state leaked");
        twfReleaseObservedLine(f.carrier);
    }
    twfReleaseObservedLine(f.application);
    twfChainDestroy(f.chain);
    f.t->onDestroy(f.t, wwLifecycleStartupRollback());
    tunnelDestroy(f.prev);
    tunnelDestroy(f.next);
    cJSON_Delete(f.node.node_settings_json);
    memoryFree(f.node.type);
    if (test_wid != 0)
    {
        tunnelDispatchQuiesce(&f.workers[test_wid]);
        tunnelDispatchDrain(&f.workers[test_wid]);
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
    tunnelDownstreamEst(f.t, f.carrier);
    if (lineIsAlive(f.application))
        tunnelDownstreamEst(f.t, f.carrier);
}
static void testBaseline(void)
{
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        twfSetCase("VLESS early Est and pre-response outbound progress");
        begin(udp, "127.0.0.1", 65536, 0, true);
        tunnelUpstreamPayload(f.t, f.application, bytes("A", 1, false, 320));
        f.boundary = 3;
        f.action   = 5;
        establish();
        const uint8_t expected[] = {0,    0x57, 0x83, 0xa3, 0xe7, 0xe3, 0x73, 0x51, 0xcd, 0x86, 0x42, 0xc8, 0x37,
                                    0x82, 0xb8, 0x07, 0xc5, 0,    1,    1,    0xbb, 1,    127,  0,    0,    1};
        twfRequire(f.requests == 1 && f.ests == (udp ? 1U : 2U), "request repeated or TCP Est suppressed");
        twfRequire(memcmp(f.up, expected, 18) == 0 && f.up[18] == (udp ? 2 : 1) &&
                       memcmp(f.up + 19, expected + 19, 7) == 0,
                   "wire request changed");
        twfRequire(f.up_len == (udp ? 32 : 28), "outbound waited for response");
        twfRequire(memcmp(f.up + 26, udp ? "\0\1A\0\1C" : "AC", udp ? 6 : 2) == 0, "Est FIFO changed");
        end();
    }
}

static void response(void)
{
    tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\0", 2, false, 320));
}
static uint32_t frame(uint8_t *out, const void *body, uint32_t n)
{
    out[0] = (uint8_t) (n >> 8);
    out[1] = (uint8_t) n;
    if (n != 0 && body != NULL)
        memoryCopy(out + 2, body, n);
    return n + 2;
}
static void testResponse(bool pipe)
{
    twfSetCase("response splits, addons, opaque TCP and UDP transition");
    uint8_t  wire[300];
    unsigned addons[] = {0, 1, 255};
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned a = 0; a < 3; ++a)
        {
            unsigned header = 2 + addons[a];
            wire[0]         = 0;
            wire[1]         = (uint8_t) addons[a];
            memset(wire + 2, 0xff, addons[a]);
            unsigned total = header + (udp ? frame(wire + header, "ABC", 3) : 3);
            if (! udp)
                memcpy(wire + header, "ABC", 3);
            for (unsigned split = 0; split <= total; ++split)
            {
                beginWithTimeout(udp, "127.0.0.1", 128, 0, false, 0);
                establish();
                tunnelDownstreamPayload(f.t, f.carrier, bytes(wire, split, pipe, 320));
                if (split < header || (udp && split < total))
                    twfRequire(f.down_len == 0, "metadata or partial datagram leaked");
                if (! udp && split < header)
                    twfRequire(tunnelIsEnabledForLine(f.t, f.application),
                               "incomplete response header retired the protocol");
                tunnelDownstreamPayload(f.t, f.carrier, bytes(wire + split, total - split, pipe, 320));
                twfRequire(f.down_len == 3 && memcmp(f.down, "ABC", 3) == 0, "response consumed body");
                twfRequire(! udp || f.deliveries_down == 1, "UDP response boundary lost");
                if (! udp)
                    requireTcpTransparent();
                if (pipe && WW_HAVE_SPLICE && (! udp || f.last_splice))
                    /* Addons can go directly from the pipe to the discard
                     * sink. Only the response and length may leave the pipe. */
                    twfRequire(f.parser_reads + splice_faults.discarded == header + (udp ? 2 : 0),
                               "parser read or discarded pipe body");
                end();
            }
        }
}
static void testTcp(bool pipe)
{
    twfSetCase("opaque TCP identity, early FIFO and nested receive");
    begin(false, "127.0.0.1", 65536, 0, true);
    for (unsigned repeat = 0; repeat < 2; ++repeat)
    {
        tunnelReleaseInput(f.prev, f.application, false);
        tunnelReleaseInput(f.next, f.carrier, true);
    }
    for (unsigned repeat = 0; repeat < 2; ++repeat)
    {
        tunnelHoldPressure(f.prev, f.application, false);
        tunnelHoldPressure(f.next, f.carrier, true);
    }
    for (unsigned repeat = 0; repeat < 2; ++repeat)
    {
        tunnelReleaseInput(f.prev, f.application, false);
        tunnelReleaseInput(f.next, f.carrier, true);
    }
    twfRequire(f.pauses == 2 && f.resumes == 2 && f.requests == 0,
               "duplicate TCP holds changed permission twice or emitted an early request");
    tunnelUpstreamPayload(f.t, f.application, bytes("A", 1, pipe, 320));
    tunnelUpstreamPayload(f.t, f.application, bytes("B", 1, pipe, 320));
    tunnelDownstreamPayload(f.t, f.application, bytes("\0\0X", 3, false, 320));
    requireTcpTransparent();
    f.boundary = 3;
    f.action   = 5;
    establish();
    twfRequire(f.up_len == 29 && memcmp(f.up + 26, "ABC", 3) == 0 && f.down_len == 1, "early FIFO changed");
    f.parser_reads = 0;
    for (unsigned up = 0; up < 2; ++up)
    {
        sbuf_t *b = bytes("direct", 6, pipe, 320);
        if (up)
            tunnelUpstreamPayload(f.t, f.application, b);
        else
            tunnelDownstreamPayload(f.t, f.application, b);
        twfRequire(f.last == b && f.last_splice == (pipe && WW_HAVE_SPLICE), "opaque forwarding replaced buffer");
    }
    twfRequire(f.parser_reads == 0, "opaque TCP materialized");
    end();
}
static void testRequests(void)
{
    twfSetCase("all destination encodings, fixed/context protocols, paused early Est");
    char domain[256];
    memset(domain, 'a', 255);
    domain[255]              = 0;
    const char    *targets[] = {"127.0.0.1", "::1", "a", domain};
    const unsigned lengths[] = {26, 38, 24, 278};
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned context = 0; context < 2; ++context)
            for (unsigned form = 0; form < 4; ++form)
            {
                begin(udp, targets[form], 128, 1, context);
                tunnelUpstreamPayload(f.t, f.application, bytes("A", 1, false, 320));
                f.boundary = 3;
                f.action   = 9;
                establish();
                twfRequire(f.ests == (udp ? 1U : 3U) && f.requests == 1, "combined send or early Est gated by Pause");
                f.paused_up = false;
                tunnelReleaseInput(f.next, f.carrier, true);
                twfRequire(f.requests == 1 && f.up_len == lengths[form] + (udp ? 3 : 1), "request size changed");
                twfRequire(f.up[18] == (udp ? 2 : 1) && f.up[19] == 1 && f.up[20] == 187, "command/port changed");
                if (form == 0)
                    twfRequire(memcmp(f.up + 21, "\1\177\0\0\1", 5) == 0, "IPv4 changed");
                else if (form == 1)
                {
                    uint8_t ip[17] = {3};
                    ip[16]         = 1;
                    twfRequire(memcmp(f.up + 21, ip, sizeof(ip)) == 0, "IPv6 changed");
                }
                else
                    twfRequire(f.up[21] == 2 && f.up[22] == strlen(targets[form]) &&
                                   memcmp(f.up + 23, targets[form], strlen(targets[form])) == 0,
                               "domain changed");
                end();
            }
}
static void testUdp(bool pipe)
{
    twfSetCase("UDP length boundaries, padding and invalid local drops");
    uint8_t payload[65536], wire[65537];
    for (unsigned i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t) (i * 17 + 3);
    unsigned sizes[] = {0, 1, 65535, 65536};
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned pad = 0; pad < 2; ++pad)
        {
            beginWithTimeout(true, "127.0.0.1", 128, 0, false, 0);
            establish();
            unsigned n = sizes[i];
            tunnelUpstreamPayload(f.t, f.application, bytes(payload, n, pipe && n <= 4096, pad ? 320 : 0));
            if (n > 65535)
                twfRequire(f.deliveries_up == 0 && lineIsAlive(f.application), "invalid local UDP closed association");
            else
            {
                unsigned len = frame(wire, payload, n);
                twfRequire(f.up_len == 26 + len && memcmp(f.up + 26, wire, len) == 0, "UDP framing changed");
                response();
                for (unsigned offset = 0; offset < len;)
                {
                    unsigned chunk = min(2048U, len - offset);
                    tunnelDownstreamPayload(f.t, f.carrier, bytes(wire + offset, chunk, pipe, 320));
                    offset += chunk;
                }
                twfRequire(f.deliveries_down == 1 && f.down_len == n && memcmp(f.down, payload, n) == 0,
                           "UDP assembly changed");
                twfRequire(f.headroom >= 320, "onward padding lost");
            }
            end();
        }
}
static void testEmptyUdp(bool pipe)
{
    twfSetCase("empty UDP requests and replies preserve datagrams and association");
    for (unsigned pad = 0; pad < 2; ++pad)
        for (unsigned after_est = 0; after_est < 2; ++after_est)
        {
            begin(true, "127.0.0.1", 128, 0, false);
            if (after_est)
                establish();
            vlessclient_lstate_t *ls = lineGetState(f.carrier, f.t);
            twfRequire(tunnelWakePending(&ls->first_payload.wake), "Init did not arm the idle request timer");
            tunnelUpstreamPayload(f.t, f.application, bytes("", 0, pipe, pad ? 320 : 0));
            twfRequire(f.requests == 1 && f.up_len == 28 && f.up[18] == 2 && f.up[26] == 0 && f.up[27] == 0 &&
                           ! f.last_splice && ls->request_sent && ! tunnelWakePending(&ls->first_payload.wake) &&
                           ! firstPayloadWindowIsDue(&ls->first_payload) && twfComponentTimers(f.env.loop) == 0,
                       "first empty UDP did not send one ordinary request/frame or cancel idle wait");
            establish();
            tunnelUpstreamPayload(f.t, f.application, bytes("", 0, pipe, pad ? 320 : 0));
            twfRequire(f.requests == 1 && f.deliveries_up == 1 && f.up_len == 30 && f.up[28] == 0 && f.up[29] == 0,
                       "later empty UDP was dropped or repeated request");
            end();
        }
    begin(true, "127.0.0.1", 128, 0, false);
    f.boundary = 2;
    f.action   = 5;
    tunnelUpstreamPayload(f.t, f.application, bytes("", 0, pipe, 0));
    twfRequire(f.requests == 1 && f.deliveries_up == 1 && f.up_len == 31 && memcmp(f.up + 26, "\0\0\0\1C", 5) == 0,
               "nested payload overtook first empty UDP or repeated request");
    end();
    for (unsigned mixed = 0; mixed < 2; ++mixed)
    {
        uint8_t  wire[32] = {0, 0};
        unsigned length   = 2;
        length += frame(wire + length, NULL, 0);
        length += frame(wire + length, NULL, 0);
        if (mixed)
        {
            length += frame(wire + length, "A", 1);
            length += frame(wire + length, NULL, 0);
            length += frame(wire + length, "BC", 2);
            length += frame(wire + length, NULL, 0);
        }
        for (unsigned split = 0; split <= length; ++split)
        {
            begin(true, "127.0.0.1", 128, 0, false);
            establish();
            tunnelDownstreamPayload(f.t, f.carrier, bytes(wire, split, pipe, 320));
            twfRequire(lineIsAlive(f.application) && lineIsAlive(f.carrier), "empty UDP prefix closed association");
            tunnelDownstreamPayload(f.t, f.carrier, bytes(wire + split, length - split, pipe, 320));
            twfRequire(lineIsAlive(f.application) && lineIsAlive(f.carrier) && f.finishes == 0 &&
                           f.transport_finishes == 0,
                       "empty UDP frame closed association");
            const uint32_t expected[] = {0, 0, 1, 0, 2, 0};
            unsigned       count      = mixed ? 6 : 2;
            twfRequire(f.deliveries_down == count && f.down_len == (mixed ? 3U : 0U) &&
                           memcmp(f.down_lengths, expected, count * sizeof(*expected)) == 0 &&
                           memcmp(f.down, "ABC", f.down_len) == 0,
                       "empty UDP lost datagrams or changed frame order");
            vlessclient_lstate_t *ls = lineGetState(f.carrier, f.t);
            twfRequire(ls->response_complete && ! tunnelInputHasItem(f.t, f.carrier, false) &&
                           ! lineInputCost(f.carrier, false).charge,
                       "empty UDP retained framing or parser accounting");
            tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\1D", 3, pipe, 320));
            twfRequire(f.deliveries_down == count + 1 && f.down_lengths[count] == 1 &&
                           f.down_len == (mixed ? 4U : 1U) && f.down[f.down_len - 1] == 'D',
                       "empty UDP stranded later input");
            end();
        }
    }
}
static void testPressure(void)
{
    twfSetCase("admitted UDP batches complete through Pause with no decoded backlog");
    uint8_t wire[50000];
    for (unsigned close = 0; close < 4; ++close)
    {
        begin(true, "127.0.0.1", 128, 0, false);
        establish();
        response();
        unsigned length = 0;
        const unsigned frames = close ? 1500 : 4097;
        for (unsigned i = 0; i < frames; ++i)
            length += frame(wire + length, i % 2 ? "x" : NULL, i % 2);
        f.boundary = 5;
        f.action   = close == 1 ? kActionApplicationFinish : close == 0 ? 3 : 0;
        tunnelDownstreamPayload(f.t, f.carrier, bytes(wire, length, false, 320));
        const unsigned first = f.deliveries_down;
        twfRequire(close == 1 ? first == 1 : first && first < frames,
                   "large admitted batch missed its first dispatch yield");
        twfRequire(close == 1
                       ? ! lineIsAlive(f.carrier) && ! lineInputCost(f.carrier, false).charge
                       : tunnelInputAwaitingResume(f.t, f.carrier, false) && tunnelInputHasItem(f.t, f.carrier, false),
                   "carrier did not retain its suffix until application closure");
        if (close == 2)
            f.action = kActionApplicationFinish;
        if (close == 3)
        {
            wloopRequestQuiesce(f.env.loop);
            wloopQuiesceNormalWork(f.env.loop);
            twfRequire(! wloopDeferPending(&f.env.worker.dispatch.wake), "Stop left a runnable parser");
            finishFromApplication();
        }
        for (unsigned turn = 0; turn < 100 && wloopDeferPending(&f.env.worker.dispatch.wake); ++turn)
            discard wloopProcessEvents(f.env.loop, 0);
        const unsigned expected = close == 1 ? 1 : close == 2 ? first + 1 : close == 3 ? first : frames;
        twfRequire(f.deliveries_down == expected && lineIsAlive(f.application) == ! close,
                   "batch paused early, continued after Finish, or lost its application");
        if (! close)
        {
            twfRequire(! tunnelInputHasItem(f.t, f.carrier, false) && ! lineInputCost(f.carrier, false).charge,
                       "ready datagrams retained for Resume");
            f.paused_down = false;
            tunnelReleaseInput(f.prev, f.application, false);
            twfRequire(f.deliveries_down == frames, "Resume replayed batch");
        }
        end();
    }
    begin(true, "127.0.0.1", 128, 0, false);
    establish();
    response();
    unsigned length = 0;
    length += frame(wire + length, NULL, 0);
    length += frame(wire + length, "A", 1);
    length += frame(wire + length, "B", 1);
    f.boundary = 5;
    f.action   = 10;
    tunnelDownstreamPayload(f.t, f.carrier, bytes(wire, length, false, 320));
    twfRequire(f.deliveries_down == 4 && f.down_lengths[0] == 0 && f.down_len == 3 && memcmp(f.down, "ABC", 3) == 0,
               "nested admitted batch overtook empty or older input");
    end();

    twfSetCase("empty datagrams at a blocked application count across wire reads");
    begin(true, "127.0.0.1", 128, 0, false);
    establish();
    response();
    tunnelHoldDownstreamInput(f.prev, f.application);
    uint8_t empty[2 * kVlessUdpBurst] = {0};
    tunnelDownstreamPayload(f.t, f.carrier, bytes(empty, sizeof(empty), false, 320));
    length = frame(wire, "Z", 1);
    tunnelDownstreamPayload(f.t, f.carrier, bytes(wire, length, false, 320));
    discard                     wloopProcessEvents(f.env.loop, 0);
    twfRequire(lineQueuedPayloadCount(f.application, false) == kVlessUdpBurst && ! f.deliveries_down &&
                   tunnelInputBytes(f.t, f.carrier, false) == length &&
                   tunnelNotifyPending(f.t, f.application, false, kNotifyCapacity) &&
                   tunnelInputAwaitingResume(f.t, f.carrier, false) && ! wloopDeferPending(&f.env.worker.dispatch.wake),
               "reader ignored empty parked datagrams or polled the gate");
    tunnelReleaseDownstreamInput(f.prev, f.application);
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(f.deliveries_down == kVlessUdpBurst + 1 && f.down_len == 1 && f.down[0] == 'Z' &&
                   ! tunnelInputBytes(f.t, f.carrier, false) &&
                   ! tunnelNotifyPending(f.t, f.application, false, kNotifyCapacity),
               "capacity return lost the reserved suffix or reordered the final datagram");
    end();
}
static void testLargeDatagramRun(bool blocked)
{
    twfSetCase("a fitting carrier read can exceed one application dispatch allowance");
    begin(true, "127.0.0.1", 128, 0, false);
    /* Room for all 33 frame headers, with more than 2 MiB of decoded data. */
    enum
    {
        count     = 33,
        body_size = UINT16_MAX - 16
    };
    static_assert(count * body_size > 2 * kTunnelPayloadHandoffBytes, "test must cross a dispatch allowance");
    uint8_t *wire   = memoryAllocate(count * (body_size + 2));
    uint32_t length = 0;
    establish();
    response();
    for (unsigned i = 0; i < count; ++i)
    {
        wire[length++] = (uint8_t) (body_size >> 8);
        wire[length++] = (uint8_t) body_size;
        memorySet(wire + length, i, body_size);
        length += body_size;
    }
    if (blocked)
        tunnelHoldDownstreamInput(f.prev, f.application);
    tunnelDownstreamPayload(f.t, f.carrier, bytes(wire, length, false, 320));
    memoryFree(wire);
    twfRequire(lineIsAlive(f.application) && (blocked ? tunnelInputAwaitingResume(f.t, f.carrier, false) : true) &&
                   (blocked ? ! f.deliveries_down : f.deliveries_down > 0) && f.down_len <= count * body_size,
               "large coalesced datagrams exceeded a turn or closed the application");
    if (blocked)
    {
        const size_t held = tunnelInputBytes(f.t, f.carrier, false);
        for (unsigned i = 0; i < 3; ++i)
            twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "could not settle carrier feedback");
        twfRequire(held && lineIsAlive(f.application) && tunnelInputAwaitingResume(f.t, f.carrier, false) &&
                       ! wloopDeferPending(&f.env.worker.dispatch.wake) &&
                       tunnelInputBytes(f.t, f.carrier, false) == held,
                   "parser polled or consumed a blocked datagram suffix");
        tunnelReleaseDownstreamInput(f.prev, f.application);
    }
    for (unsigned i = 0; i < count && f.deliveries_down < count; ++i)
        twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "UDP parser continuation");
    twfRequire(f.deliveries_down == count && f.down_len == count * body_size,
               "a delayed datagram stalled, split or disappeared");
    for (unsigned i = 0; i < f.down_len; ++i)
        twfRequire(f.down[i] == i / body_size, "coalesced datagrams changed order or bytes");
    end();
}

static void testUdpRetention(bool pipe)
{
    twfSetCase("UDP incomplete body compacts excessive fragments without rejecting the datagram");
    begin(true, "127.0.0.1", 128, 0, false);
    establish();
    response();
    uint8_t payload[1026];
    uint8_t header[2];
    for (unsigned i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t) (i % 251);
    frame(header, NULL, sizeof(payload));
    tunnelDownstreamPayload(f.t, f.carrier, bytes(header, sizeof(header), pipe, 320));
    for (unsigned i = 0; i + 1 < sizeof(payload); ++i)
        tunnelDownstreamPayload(f.t, f.carrier, bytes(payload + i, 1, pipe, 320));
    twfRequire(lineIsAlive(f.application) && lineIsAlive(f.carrier) && f.deliveries_down == 0,
               "valid fragmented UDP body was rejected or delivered incomplete");
    vlessclient_lstate_t *ls = lineGetState(f.carrier, f.t);
    requireUdpRetentionSettled(ls);
    twfRequire(tunnelInputBytes(f.t, f.carrier, false) == sizeof(payload) + 1 &&
                   lineInputCost(f.carrier, false).bytes == sizeof(payload) + 1,
               "fragment compaction changed parser accounting");
    tunnelDownstreamPayload(f.t, f.carrier, bytes(payload + sizeof(payload) - 1, 1, pipe, 320));
    twfRequire(f.deliveries_down == 1 && f.down_len == sizeof(payload) &&
                   memcmp(f.down, payload, sizeof(payload)) == 0 && f.headroom >= 320,
               "fragment compaction lost FIFO bytes or onward padding");
    end();

    twfSetCase("UDP complete batch drains before compacting an oversized incomplete suffix");
    begin(true, "127.0.0.1", 128, 0, false);
    establish();
    response();
    tunnelDownstreamPayload(f.t, f.carrier, oversizedBytes("\0\1A\0\3B", 6));
    twfRequire(lineIsAlive(f.application) && lineIsAlive(f.carrier) && f.down_len == 1 && f.down[0] == 'A',
               "oversized backing prevented complete UDP delivery");
    ls = lineGetState(f.carrier, f.t);
    requireUdpRetentionSettled(ls);
    twfRequire(tunnelInputBytes(f.t, f.carrier, false) == 3 && lineInputCost(f.carrier, false).bytes == 3,
               "suffix compaction changed cached header or body length");
    tunnelDownstreamPayload(f.t, f.carrier, bytes("CD", 2, pipe, 320));
    twfRequire(f.deliveries_down == 2 && f.down_len == 4 && memcmp(f.down, "ABCD", 4) == 0,
               "suffix compaction lost the incomplete datagram");
    end();

    twfSetCase("queued UDP input follows the compacted active suffix and preserves FIFO");
    begin(true, "127.0.0.1", 128, 0, false);
    establish();
    response();
    f.boundary       = 5;
    f.action         = 16;
    f.retention_pipe = pipe;
    tunnelDownstreamPayload(f.t, f.carrier, oversizedBytes("\0\1A\0\3B", 6));
    twfRequire(f.deliveries_down == 2 && f.down_len == 4 && memcmp(f.down, "ABCD", 4) == 0,
               "nested retention settlement reordered or lost datagrams");
    end();
}

static void testUdpRetentionRefusal(void)
{
    twfSetCase("UDP carrier overflow at a blocked application releases retained input");
    begin(true, "127.0.0.1", 2 * kLinePayloadLimit, 0, false);
    establish();
    response();
    tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\1A", 3, false, 320));
    /* A partial length still admits its second byte. Only the complete
     * empty frame parks, so the oversized delivery must then queue. */
    tunnelHoldDownstreamInput(f.prev, f.application);
    uint8_t burst[2U * kVlessUdpBurst + 1] = {0};
    tunnelDownstreamPayload(f.t, f.carrier, bytes(burst, sizeof(burst), false, 320));
    twfRequire(tunnelInputBytes(f.t, f.carrier, false) == 1 && ! tunnelInputAwaitingResume(f.t, f.carrier, false) &&
                   ! tunnelNotifyPending(f.t, f.application, false, kNotifyCapacity),
               "partial UDP length waited for application capacity");
    tunnelDownstreamPayload(f.t, f.carrier, bytes("\0", 1, true, 320));
    twfRequire(tunnelInputBytes(f.t, f.carrier, false) == 2 && tunnelInputAwaitingResume(f.t, f.carrier, false) &&
                   tunnelNotifyPending(f.t, f.application, false, kNotifyCapacity),
               "completed UDP frame did not park behind the full application");
    const uint32_t length    = kVlessMaxUdpBody + 4;
    uint8_t       *wire      = memoryAllocate(length);
    memset(wire, 'C', length);
    wire[0] = wire[1] = UINT8_MAX;
    wire[length - 2] = wire[length - 1] = 0;
    tunnelDownstreamPayload(f.t, f.carrier, oversizedBytes(wire, length));
    memoryFree(wire);
    twfRequire(f.carrier->aborting && f.application->aborting && ! f.finishes && ! f.transport_finishes &&
                   f.deliveries_down == 1 && f.down[0] == 'A',
               "queued carrier overflow delivered retained input after closure");
    end();
}

/* A protected source closes on its own line while an earlier event on
 * the other line still waits for the outer callback to return. */
static void detachWithQueuedPeerEvent(void *closing)
{
    const bool application = closing == f.application;
    line_t    *peer        = application ? f.carrier : f.application;
    if (application)
        tunnelDownstreamEst(f.t, peer);
    else
        tunnelUpstreamPayload(f.t, peer, bytes("A", 1, false, 320));
    twfRequire(lineRunnableEventCount(peer) != 0, "peer event was not queued");
    tunnelCloseFrom(application ? f.prev : f.next, closing);

    const vlessclient_lstate_t *ls = lineGetState(peer, f.t);
    twfRequire(ls->peer == NULL &&
                   ls->kind == (application ? kVlessClientLineKindUdpCarrier : kVlessClientLineKindUdpApplication),
               "detached UDP peer lost its role or retained its link before queued delivery");
}

static void testDetachedUdpPeer(void)
{
    for (unsigned app = 0; app < 2; ++app)
    {
        twfSetCase(app ? "UDP application closes before queued carrier Est"
                       : "UDP carrier closes before queued upload");
        begin(true, "127.0.0.1", 128, 0, false);
        line_t *closing = app ? f.application : f.carrier;
        twfRequire(tunnelRunRoot(app ? f.prev : f.next, closing, detachWithQueuedPeerEvent, closing),
                   "UDP owner callback refused");
        twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier) && ! f.requests && ! f.ests &&
                       f.finishes == ! app && f.transport_finishes == app && twfComponentTimers(f.env.loop) == 0,
                   "detached UDP peer leaked work or missed the opposite Finish");
        end();
    }
}

static void testIncompleteTcpResponseFinish(void)
{
    twfSetCase("direct TCP EOF during VLESS response metadata");
    for (unsigned length = 1; length <= 3; length += 2)
    {
        begin(false, "127.0.0.1", 128, 0, false);
        tunnelUpstreamPayload(f.t, f.application, bytes("A", 1, false, 320));
        tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\2x", length, false, 320));
        twfRequire(tunnelInputBytes(f.t, f.carrier, false) == length, "partial response was not retained");
        tunnelCloseFrom(f.next, f.carrier);
        twfRequire(! lineIsAlive(f.application) && f.application->aborting && ! f.finishes && ! f.down_len,
                   "incomplete TCP response passed as orderly Finish");
        end();
    }
}

static void testCarrierFinish(void)
{
    uint8_t wire[1024];
    twfSetCase("carrier EOF drains a final empty UDP frame parked behind application capacity");
    begin(true, "127.0.0.1", 128, 0, false);
    establish();
    response();
    tunnelHoldDownstreamInput(f.prev, f.application);
    uint32_t length = 0;
    for (unsigned i = 0; i < kVlessUdpBurst; ++i)
        length += frame(wire + length, "x", 1);
    length += frame(wire + length, "", 0);
    tunnelDownstreamPayload(f.t, f.carrier, bytes(wire, length, true, 320));
    twfRequire(! f.deliveries_down && tunnelInputAwaitingResume(f.t, f.carrier, false),
               "the application did not hold the final frame");
    tunnelCloseFrom(f.next, f.carrier);
    twfRequire(tunnelFinishIsDeferred(f.t, f.carrier) && tunnelInputHasItem(f.t, f.carrier, false),
               "carrier Finish skipped the delivered suffix");
    tunnelReleaseDownstreamInput(f.prev, f.application);
    for (unsigned turn = 0; turn < 16 && lineIsAlive(f.application); ++turn)
        discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier) && ! f.carrier->aborting &&
                   f.deliveries_down == kVlessUdpBurst + 1 && f.down_len == kVlessUdpBurst &&
                   ! lineInputCost(f.carrier, false).charge,
               "carrier Finish lost or repeated a complete datagram");
    end();

    twfSetCase("carrier EOF rejects a short header or missing UDP body");
    for (unsigned body = 0; body < 2; ++body)
    {
        begin(true, "127.0.0.1", 128, 0, false);
        establish();
        response();
        const uint32_t size = frame(wire, "Z", 1);
        tunnelDownstreamPayload(f.t, f.carrier, bytes(wire, body ? size - 1 : 1, true, 320));
        twfRequire(tunnelInputHasItem(f.t, f.carrier, false) && ! tunnelInputHeld(f.t, f.carrier, false),
                   "partial UDP frame blocked its only producer");
        tunnelCloseFrom(f.next, f.carrier);
        twfRequire(! lineIsAlive(f.application) && f.application->aborting && ! lineIsAlive(f.carrier) &&
                       f.carrier->aborting && ! f.deliveries_down && ! lineInputCost(f.carrier, false).charge,
                   "truncated UDP frame reached an application or completed normally");
        end();
    }
}

static void testLimits(uint32_t pool_size)
{
    twfSetCase("WW charges a retained prefix at the exact byte limit and aborts one over");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", pool_size, 0, false);
        buffer_budget_t budget;
        bufferbudgetInit(&budget, (buffer_budget_cost_t) {1, kLinePayloadLimit});
        twfRequire(lineTryRebindBudget(f.t, f.carrier, false, &budget, SIZE_MAX), "bind carrier budget");
        tunnelDownstreamPayload(f.t, f.carrier, bytes("\0", 1, false, 320));
        twfRequire(lineIsAlive(f.application) && tunnelInputBytes(f.t, f.carrier, false) == 1 &&
                       bufferbudgetGetUsage(&budget).bytes == 1 && ! tunnelInputHeld(f.t, f.carrier, false),
                   "partial header missed its charge or stalled the next fragment");
        tunnelDownstreamPayload(f.t, f.carrier, bytes("\1", 1, false, 320));
        twfRequire(! lineIsAlive(f.application) && f.carrier->aborting && f.application->aborting,
                   "retained input overflow survived");
        bufferbudgetAssertEmpty(&budget);
        end();
    }
}
static void testNestedTcpRetention(void)
{
    twfSetCase("body-only input queued during response handoff keeps FIFO order");
    for (unsigned extra = 0; extra < 2; ++extra)
    {
        begin(false, "127.0.0.1", 128, 0, false);
        tunnelUpstreamPayload(f.t, f.application, bytes("request", 7, false, 320));
        f.inject_extra = extra != 0;
        f.boundary     = 5;
        f.action       = 11;
        tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\0A", 3, false, 320));
        /* A full 2 MiB replay yields before the second record. */
        if (extra)
            twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "could not run the remaining TCP delivery");
        twfRequire(lineIsAlive(f.application) && f.down_len == 1U + (2 * kTunnelPayloadHandoffBytes) + extra &&
                       f.down[0] == 'A' && f.down[(2 * kTunnelPayloadHandoffBytes)] == 'r' &&
                       (! extra || f.down[f.down_len - 1] == 'x'),
                   "queued body bytes were lost or reordered");
        requireTcpTransparent();
        end();
    }
    twfSetCase("TCP handoff preserves queued fragments, large allocations and Finish");
    for (unsigned pipe = 0; pipe < 2; ++pipe)
        for (unsigned size = 1; size <= 2048; size *= 2048)
            for (unsigned mode = kQueueFragments; mode <= kCloseBeforeDelivery; ++mode)
            {
                begin(false, "127.0.0.1", 128, 0, false);
                tunnelUpstreamPayload(f.t, f.application, bytes("request", 7, false, 320));
                f.retention_pipe  = pipe != 0;
                f.retention_case  = mode;
                f.retention_size  = size;
                f.boundary        = 5;
                f.action          = 12;
                tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\0A", 3, pipe != 0, 320));
                const size_t turns = lineRunnableEventCount(f.carrier) / kTunnelDispatchQuantum + 2;
                for (size_t turn = 0; turn < turns && lineRunnableEventCount(f.carrier) != 0; ++turn)
                    discard wloopProcessEvents(f.env.loop, 0);
                const bool   closed     = mode == kCloseBeforeDelivery || mode == kQueueChargeOverflow;
                const size_t body_bytes = (mode == kQueueLargeAllocation ? 1023U : 1024U) * size;
                twfRequire(lineRunnableEventCount(f.carrier) == 0 && lineIsAlive(f.application) == ! closed,
                           "retained TCP settlement changed");
                twfRequire(f.down_len == (closed ? 1U : 1U + body_bytes + (mode == kQueueLargeAllocation)),
                           "nested TCP delivery count changed");
                if (! closed)
                {
                    for (unsigned i = 0; i < body_bytes; ++i)
                        twfRequire(f.down[1 + i] == (i / size) % 251, "nested TCP FIFO bytes changed");
                    if (mode == kQueueLargeAllocation)
                        twfRequire(f.down[f.down_len - 1] == 'x', "lost last byte in a large allocation");
                    requireTcpTransparent();
                }
                end();
            }
}

static void testFailuresAndClose(void)
{
    twfSetCase("parser admission refusal and Finish at real callback boundaries");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        {
            begin(udp, "127.0.0.1", 128, 0, false);
            twfRequire(lineTryRebindBudget(f.t, f.carrier, false, NULL, 0), "bind zero carrier ceiling");
            tunnelDownstreamPayload(f.t, f.carrier, bytes("x", 1, true, 320));
            twfRequire(! lineIsAlive(f.application) && f.application->aborting &&
                           ! lineInputCost(f.carrier, false).charge,
                       "retained parser charge refusal left flow alive");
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
                    if (boundary == 5)
                        tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\0", 2, false, 320));
                    f.boundary = boundary;
                    f.action   = action;
                    if (boundary == 3)
                        establish();
                    if (boundary == 2 || boundary == 4)
                        tunnelUpstreamPayload(f.t, f.application, bytes("A", 1, true, 320));
                    if (boundary == 5)
                        tunnelDownstreamPayload(f.t, f.carrier, bytes(udp ? "\0\1C" : "A", udp ? 3 : 1, true, 320));
                    if (boundary >= 6)
                    {
                        tunnelHoldPressure(f.next, f.carrier, true);
                        if (boundary == 7)
                            tunnelReleaseInput(f.next, f.carrier, true);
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
    uint8_t payload[8192], wire[9000];
    memset(payload, 'p', sizeof(payload));
    uint32_t n = frame(wire, payload, sizeof(payload));
    for (unsigned fault = 0; fault < 4; ++fault)
    {
        begin(true, "127.0.0.1", 128, 0, false);
        establish();
        response();
        for (unsigned offset = 0; offset < n;)
        {
            unsigned size = min(2048U, n - offset);
            sbuf_t  *part = bytes(wire + offset, size, true, 320);
            if (offset + size == n)
            {
                if (fault == 1)
                    held_pipes = testSpliceInventoryHoldAvailable(getCurrentWorkerBufferPool());
                splice_faults.pressure           = fault == 2;
                splice_faults.immediate_pressure = fault == 3;
            }
            tunnelDownstreamPayload(f.t, f.carrier, part);
            offset += size;
        }
        twfRequire(f.deliveries_down == 1 && f.down_len == 8192 && memcmp(f.down, payload, 8192) == 0,
                   "fallback lost partial pipe progress");
        twfRequire(f.headroom >= 320, "fallback lost onward padding");
#if WW_HAVE_SPLICE
        if (fault == 1)
            twfRequire(held_pipes.count != 0 && ! f.last_splice,
                       "exhausted inventory did not select ordinary fallback");
        if (fault == 2)
            twfRequire(splice_faults.moves >= 2 && ! f.last_splice,
                       "partial transfer pressure did not select complete fallback");
        if (fault == 3)
            twfRequire(splice_faults.pressure_refusals != 0 && ! f.last_splice,
                       "immediate pipe pressure did not select ordinary fallback");
#endif
        end();
    }
}

static void testSetupAndCallbackBudget(void)
{
    twfSetCase("failed setup and admission during Est");
    begin(false, "127.0.0.1", 128, 0, false);
    finishFromApplication();
    twfReleaseObservedLine(f.application);
    f.application = f.carrier = twfObservedLine(f.prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.application), kAddressContextTransportTcp);
    vlessclient_tstate_t *ts = tunnelGetState(f.t);
    ts->target_port_source   = kDvsFirstOption;
    tunnelUpstreamInit(f.t, f.application);
    twfRequire(! lineIsAlive(f.application) && f.finishes == 1 && f.transport_finishes == 1,
               "failed target setup finished an uninitialized next branch");
    end();
}

static void testPrefixes(void)
{
    twfSetCase("prefixes, mixed sources, full padding and unrestricted UDP fragments");
    beginWithTimeout(true, "127.0.0.1", 128, 0, false, 0);
    establish();
    sbuf_t *b = bytes("\0\0\1A\0\0", 6, true, 320);
    sbufShiftLeft(b, 3);
    sbufWrite(b, "\0\0\0", 3);
    tunnelDownstreamPayload(f.t, f.carrier, b);
    const uint32_t expected_lengths[] = {0, 1, 0};
    twfRequire(lineIsAlive(f.application) && lineIsAlive(f.carrier) && f.deliveries_down == 3 && f.down_len == 1 &&
                   f.down[0] == 'A' && memcmp(f.down_lengths, expected_lengths, sizeof(expected_lengths)) == 0,
               "empty UDP across resident prefix and pipe changed later frame");
    twfRequire(! WW_HAVE_SPLICE || f.parser_reads + splice_faults.reads == 5, "empty UDP materialized a pipe body");
    twfRequire(! tunnelInputHasItem(f.t, f.carrier, false) && ! lineInputCost(f.carrier, false).charge,
               "empty UDP prefix retained input");
    end();
    beginWithTimeout(true, "127.0.0.1", 128, 0, false, 0);
    establish();
    response();
    b = bytes("body", 4, true, 320);
    sbufShiftLeft(b, 3);
    sbufWrite(b, "pre", 3);
    tunnelUpstreamPayload(f.t, f.application, b);
    twfRequire(memcmp(f.up + 26, "\0\7prebody", 9) == 0 && f.parser_reads == 0, "prefix overwritten or materialized");
    b = bytes("body", 4, true, 320);
    sbufShiftLeft(b, 2);
    sbufWrite(b, "\0\4", 2);
    tunnelDownstreamPayload(f.t, f.carrier, b);
    twfRequire((! WW_HAVE_SPLICE || f.last == b) && f.parser_reads == 0, "whole body lost identity");
    tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\4A", 3, false, 320));
    tunnelDownstreamPayload(f.t, f.carrier, bytes("BC", 2, true, 320));
    tunnelDownstreamPayload(f.t, f.carrier, bytes("D", 1, false, 320));
    twfRequire(f.down_len == 8 && memcmp(f.down, "bodyABCD", 8) == 0, "mixed assembly changed");
    f.paused_down = true;
    tunnelHoldPressure(f.prev, f.application, false);
    tunnelDownstreamPayload(f.t, f.carrier, bytes("\5\334", 2, false, 320));
    for (unsigned i = 0; i < 1500; ++i)
        tunnelDownstreamPayload(f.t, f.carrier, bytes("X", 1, false, 320));
    twfRequire(lineIsAlive(f.application), "wire fragments consumed output-entry budget");
    f.paused_down = false;
    tunnelReleaseInput(f.prev, f.application, false);
    twfRequire(f.deliveries_down == 3 && f.down_len == 1508, "fragment boundaries lost");
    end();
    /* A queued carrier Init can already have an initial request behind it.
     * Reserve the onward padding before any buffer checkout. */
    setup_padding = 352;
    beginWithTimeout(true, "127.0.0.1", 128, 0, false, 0);
    setup_padding = 320;
    establish();
    response();
    tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\6padded", 8, true, 32));
    twfRequire(f.headroom >= 352 && memcmp(f.down, "padded", 6) == 0, "receive padding lost");
    tunnelUpstreamPayload(f.t, f.application, bytes("send", 4, true, 0));
    twfRequire(f.headroom >= 350 && memcmp(f.up + 28, "send", 4) == 0, "send padding lost");
    end();
}
static void testMalformed(void)
{
    twfSetCase("invalid response closes only association");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", 128, 0, false);
        establish();
        tunnelDownstreamPayload(f.t, f.carrier, bytes("\1\0", 2, true, 320));
        twfRequire(! lineIsAlive(f.application) && f.down_len == 0, "invalid response survived");
        end();
    }
}

static void testNested(void)
{
    twfSetCase("request and Est reentry publish before callbacks");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", 128, 0, false);
        f.boundary = 2;
        f.action   = 9;
        tunnelUpstreamPayload(f.t, f.application, bytes("A", 1, true, 320));
        establish();
        twfRequire(f.ests == (udp ? 1U : 3U) && f.requests == 1, "nested Est mapping or request count changed");
        end();
        begin(udp, "127.0.0.1", 128, 0, false);
        f.boundary = 3;
        f.action   = 5;
        establish();
        twfRequire(f.ests == (udp ? 1U : 2U) && f.requests == 1 && f.up_len == 26 + (udp ? 3 : 1),
                   "Est input was split from request");
        end();
        begin(udp, "127.0.0.1", 128, 0, false);
        f.boundary = 2;
        f.action   = 5;
        tunnelUpstreamPayload(f.t, f.application, bytes("A", 1, true, 320));
        twfRequire(f.requests == 1 && f.up[28 * udp + 26 * ! udp] == 'A' && f.up[f.up_len - 1] == 'C',
                   "nested payload overtook initial output");
        end();
    }
}
static void testTcpTransparentTransitions(void)
{
    twfSetCase("TCP request/response completion in either order and inside live callbacks");
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        begin(false, "127.0.0.1", 128, mode == 0 ? 13 : 0, false);
        if (mode == 0)
        {
            twfRequire(f.down_len == 1 && tunnelIsEnabledForLine(f.t, f.application),
                       "response from Init retired the client before the request existed");
            f.expect_active_request = true;
            f.boundary              = 2;
            f.action                = 9;
            tunnelUpstreamPayload(f.t, f.application, bytes("C", 1, false, 320));
        }
        else if (mode == 1)
        {
            f.expect_active_request = true;
            f.boundary              = 3;
            f.action                = 14;
            establish();
            twfRequire(f.ests == 2, "transparent transition during Est suppressed the repeated notification");
        }
        else if (mode == 2)
        {
            f.boundary = 5;
            f.action   = 15;
            tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\0AB", 4, false, 320));
            twfRequire(f.down_len == 3 && memcmp(f.down, "ABZ", 3) == 0,
                       "request completion lost or reordered retained response input");
        }
        else
        {
            f.boundary = 2;
            f.action   = 13;
            tunnelUpstreamPayload(f.t, f.application, bytes("C", 1, false, 320));
            twfRequire(f.down_len == 1 && f.down[0] == 'R', "inline request response lost its body");
        }
        twfRequire(f.requests == 1 && f.up_len == 27 && f.up[26] == 'C', "transition duplicated or lost request data");
        requireTcpTransparent();
        end();
    }
}

static address_context_t *beginPreparedDestination(bool udp)
{
    begin(udp, "example.test", 128, 0, true);
    finishFromApplication();
    twfReleaseObservedLine(f.application);
    if (udp)
        twfReleaseObservedLine(f.carrier);
    f.application = f.carrier    = twfObservedLine(f.prev);
    vlessclient_tstate_t *ts     = tunnelGetState(f.t);
    ts->dns_policy.resolve       = true;
    ts->first_payload_timeout_ms = 0;
    return lineGetDestinationAddressContext(f.application);
}

static void testInheritedResolvedDestination(bool udp, bool ipv6)
{
    twfSetCase("a previously resolved domain keeps the selected IP on the wire");
    address_context_t    *target = beginPreparedDestination(udp);
    vlessclient_tstate_t *ts     = tunnelGetState(f.t);
    ts->target_addr_source       = kDvsFirstOption;
    addresscontextDomainSetByString(target, "inherited.test");
    addresscontextSetOnlyProtocol(target, udp ? IP_PROTO_UDP : IP_PROTO_TCP);
    ip_addr_t selected;
    twfRequire(ipaddr_aton(ipv6 ? "2001:db8::2" : "192.0.2.2", &selected), "resolved IP setup failed");
    target->ip_address      = selected;
    target->domain_resolved = true;

    twfRequire(vlessclientDomainResolverPrepare(NULL, f.t, f.application, NULL), "inherited destination refused");
    tunnelUpstreamInit(f.t, f.application);
    twfRequire(f.up_len == (ipv6 ? 38U : 26U) && f.up[18] == (udp ? 2 : 1) && f.up[19] == 1 && f.up[20] == 187 &&
                   f.up[21] == (ipv6 ? 3 : 1) && memoryEqual(f.up + 22, &selected.u_addr, ipv6 ? 16 : 4),
               "request did not encode the already-resolved IP and configured port");
    twfRequire(addresscontextIsDomain(target) && addresscontextIsDomainResolved(target) &&
                   stringCompare(target->domain, "inherited.test") == 0,
               "request encoding replaced the original destination context");
    end();
}

static void testPreparedDestination(void)
{
    twfSetCase("prepare before DNS, resolved destination preserved and UUID aliases");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        address_context_t *target = beginPreparedDestination(udp);
        addresscontextSetOnlyProtocol(target, udp ? IP_PROTO_UDP : IP_PROTO_TCP);
        twfRequire(vlessclientDomainResolverPrepare(NULL, f.t, f.application, NULL), "prepare refused");
        twfRequire(addresscontextIsDomain(target) && target->port == 443 && target->proto_udp == udp,
                   "target was not prepared before DNS");
        sockaddr_u resolved;
        twfRequire(sockaddrSetIpAddressPort(&resolved, "127.0.0.2", 443) == 0, "resolved address setup failed");
        dns_resolved_addr_t answer = {.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)};
        memcpy(&answer.addr, &resolved, answer.addrlen);
        twfRequire(dnsstrategyApplyResolvedAddress(target, &answer), "DNS application failed");
        tunnelUpstreamInit(f.t, f.application);
        establish();
        twfRequire(f.up_len == 26 && f.up[18] == (udp ? 2 : 1) && f.up[25] == 2,
                   "Init reapplied configured domain after DNS");
        end();
    }
    const char *aliases[] = {"uuid", "id", "user-id"};
    for (unsigned i = 0; i < 3; ++i)
    {
        begin(false, "127.0.0.1", 128, 0, false);
        cJSON_DeleteItemFromObject(f.node.node_settings_json, "uuid");
        cJSON_AddStringToObject(f.node.node_settings_json, aliases[i], "5783a3e7e37351cd8642c83782b807c5");
        tunnel_t *other = vlessclientTunnelCreate(&f.node);
        twfRequire(other != NULL && memcmp(((vlessclient_tstate_t *) tunnelGetState(other))->uuid,
                                           ((vlessclient_tstate_t *) tunnelGetState(f.t))->uuid,
                                           16) == 0,
                   "UUID alias changed bytes");
        other->onDestroy(other, wwLifecycleStartupRollback());
        end();
    }
}
static void testOwnerDrain(void)
{
    twfSetCase("nonzero worker dependent carrier drain at every barrier");
    test_wid = 1;
    for (unsigned stage = 0; stage < 4; ++stage)
    {
        begin(true, "127.0.0.1", 128, 0, true);
        tunnelUpstreamPayload(f.t, f.application, bytes("queued", 6, true, 320));
        if (stage)
            establish();
        if (stage == 2)
            tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\377partial", 9, true, 320));
        if (stage == 3)
        {
            response();
            f.paused_down = true;
            tunnelHoldPressure(f.prev, f.application, false);
            tunnelDownstreamPayload(f.t, f.carrier, bytes("\0\7partial", 9, true, 320));
        }
        end();
    }
    test_wid = 0;
}
static void testQueuedCarrierStartup(void)
{
    const unsigned counts[] = {
        kTunnelDispatchQuantum - 1, kTunnelDispatchQuantum, kTunnelDispatchQuantum + 1, 4 * kTunnelDispatchQuantum + 1};
    for (size_t i = 0; i < ARRAY_SIZE(counts); ++i)
    {
        twfSetCase("carrier startup across one or many dispatch turns");
        queued_before_init = counts[i];
        begin(true, "127.0.0.1", 128, kInitQueuedCarrier, false);
        twfRequire(f.inits == 1 && f.requests == 1, "application backlog stalled an independently runnable carrier");
        for (unsigned turn = 0;
             turn <= counts[i] / kTunnelDispatchQuantum + 2 && (lineIsAlive(f.application) || lineIsAlive(f.carrier));
             ++turn)
            discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier) && twfComponentTimers(f.env.loop) == 0,
                   "queued close stranded a carrier, application or timer");
        twfRequire(f.inits == 1 && f.requests == 1 && f.finishes == 0 && f.transport_finishes == 1 && f.up_len == 29 &&
                       f.up[28] == 'A',
                   "queued Init/body/Finish ordering changed");
        end();
    }
}

static input_result_t queueCarrierPressure(tunnel_t *owner, line_t *application, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(application, trigger);
    discard owner;
    discard application;
    for (unsigned i = 0; i < 3 * kTunnelDispatchQuantum; ++i)
        tunnelDownstreamEst(f.t, f.carrier);
    tunnelHoldPressure(f.next, f.carrier, true);
    return kInputReady;
}

static void testQueuedCarrierTimer(void)
{
    twfSetCase("carrier idle timer respects reverse feedback waiting beyond the worker turn");
    begin(true, "127.0.0.1", 128, 0, false);
    f.prev->fnPayloadU = queueCarrierPressure;
    tunnelUpstreamPayload(f.prev, f.application, bufferpoolGetSmallBuffer(lineGetBufferPool(f.application)));
    vlessclient_lstate_t *ls = lineGetState(f.carrier, f.t);
    twfRequire(lineRunnableEventCount(f.carrier) > kTunnelDispatchQuantum && tunnelConsumerPaused(f.t, f.carrier, true),
               "pressure fixture did not cross a turn");
    ls->first_payload.deadline_us = getHRTimeUs() - 1;
    wtimerTestMakePendingOneShot(ls->first_payload.wake.timer);
    for (unsigned turn = 0; turn < 6; ++turn)
        discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(f.ests == 1 && f.pauses == 1 && f.requests == 0 && firstPayloadWindowIsDue(&ls->first_payload),
               "idle header overtook queued pressure or lost the elapsed timer");
    tunnelReleaseInput(f.next, f.carrier, true);
    twfRequire(f.requests == 1 && f.up_len == 26 && ! firstPayloadWindowIsDue(&ls->first_payload),
               "carrier failed to deliver the due idle header once");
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
            unsigned length   = representation == 2 ? 7 : 4;
            bool     ordinary = ! sbufIsSplice(body);
            uint32_t expected_padding =
                ordinary ? sbufGetHeadroom(body) - 26 - (udp ? 2 : 0) : bufferpoolGetLargeBufferPadding(f.env.pool);
            tunnelUpstreamPayload(f.t, f.application, body);
            twfRequire(f.requests == 1 && f.deliveries_up == 0 && ! f.last_splice && f.headroom == expected_padding &&
                           (! ordinary || f.last == body),
                       "initial output split, splice-backed or missing padding");
            twfRequire(f.up_len == 26 + (udp ? 2 : 0) + length &&
                           memcmp(f.up + f.up_len - length, representation == 2 ? "prebody" : "body", length) == 0,
                       "combined first payload lost bytes");
            twfRequire(tunnelIsEnabledForLine(f.t, f.application),
                       "request retired the protocol before response completion");
            establish();
            twfRequire(f.ests == (udp ? 1U : 2U) && twfComponentTimers(f.env.loop) == 0,
                       "pre-Est send created timer or changed Est mapping");
            end();
        }
    begin(false, "127.0.0.1", 128, 0, false);
    tunnelUpstreamPayload(f.t, f.application, bytes("", 0, false, 320));
    twfRequire(f.requests == 0, "empty TCP triggered request");
    end();
    begin(true, "127.0.0.1", 128, 0, false);
    tunnelUpstreamPayload(f.t, f.application, bytes("", 0, false, 320));
    twfRequire(f.requests == 1 && f.up_len == 28 && f.up[26] == 0 && f.up[27] == 0,
               "first empty UDP datagram was dropped");
    end();

    twfSetCase("a full first body without headroom leaves an ordered suffix after the header");
    begin(false, "127.0.0.1", 128, 0, false);
    uint8_t *data = memoryAllocate(kTunnelPayloadHandoffBytes);
    for (size_t i = 0; i < kTunnelPayloadHandoffBytes; ++i)
        data[i] = (uint8_t) (i % 251);
    tunnelUpstreamPayload(f.t, f.application, bytes(data, kTunnelPayloadHandoffBytes, false, 0));
    for (unsigned i = 0; i < 4 && ! f.deliveries_up; ++i)
        discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(f.requests == 1 && f.deliveries_up == 1 && f.up_len == 26 + kTunnelPayloadHandoffBytes &&
                   memoryEqual(f.up + 26, data, kTunnelPayloadHandoffBytes),
               "framing repeated the header or lost the end of the first body");
    memoryFree(data);
    end();
}

static void testFirstPayloadReuse(void)
{
    twfSetCase("initial ordinary request reuses exact header padding and preserves the complete wire output");
    char domain[256];
    memorySet(domain, 'a', 255);
    domain[255]                  = 0;
    const char    *targets[]     = {"127.0.0.1", "::1", domain};
    const uint32_t tcp_headers[] = {26, 38, 278};
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned form = 0; form < 3; ++form)
        {
            uint32_t headers = tcp_headers[form] + (udp ? 2 : 0);
            uint8_t  expected[512];
            for (unsigned space = 0; space < 3; ++space)
            {
                begin(udp, targets[form], 128, 0, false);
                uint32_t padding = space == 0 ? headers - 1 : headers + (space == 2 ? 19 : 0);
                sbuf_t  *body    = bytes("payload", 7, false, 512);
                sbufShiftLeft(body, sbufGetHeadroom(body) - padding);
                sbufSetLength(body, 7);
                sbufWrite(body, "payload", 7);
                tunnelUpstreamPayload(f.t, f.application, body);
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
        tunnelUpstreamPayload(f.t, f.application, body);
        twfRequire(! lineIsAlive(f.application) && f.application->aborting == ! udp && f.transport_finishes == udp &&
                       ! f.requests && ! twfComponentTimers(f.env.loop),
                   "failed initial allocation leaked a timer or used orderly Finish for lost stream data");
        end();
    }
}

static void testOptionalSettings(void)
{
    twfSetCase("missing optional fields use defaults, present values require their documented types");
    begin(false, "127.0.0.1", 128, 0, false);
    cJSON *settings = f.node.node_settings_json;
    cJSON_DeleteItemFromObject(settings, "protocol");
    tunnel_t *other = vlessclientTunnelCreate(&f.node);
    twfRequire(other != NULL, "omitting optional settings failed");
    const vlessclient_tstate_t *ts = tunnelGetState(other);
    twfRequire(ts->protocol == kProxyClientProtocolTcp && ! ts->verbose, "client defaults changed");
    other->onDestroy(other, wwLifecycleStartupRollback());

    static const char *const invalid[][2] = {
        {"protocol", "17"},
        {"protocol", "false"},
        {"proto", "null"},
        {"proto", "\"\""},
        {"proto", "\"udp\\u0000more\""},
        {"verbose", "\"false\""},
        {"verbose", "1"},
        {"verbose", "null"},
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        const char *key = invalid[i][0];
        cJSON_AddItemToObject(settings, key, cJSON_Parse(invalid[i][1]));
        twfRequire(vlessclientTunnelCreate(&f.node) == NULL, "invalid optional setting silently fell back to default");
        cJSON_DeleteItemFromObject(settings, key);
    }

    cJSON_AddStringToObject(settings, "proto", "uDp-AsSoCiAtE");
    cJSON_AddBoolToObject(settings, "verbose", true);
    other = vlessclientTunnelCreate(&f.node);
    twfRequire(other != NULL, "valid client settings refused");
    ts = tunnelGetState(other);
    twfRequire(ts->protocol == kProxyClientProtocolUdp && ts->verbose, "valid client settings ignored");
    other->onDestroy(other, wwLifecycleStartupRollback());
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
        tunnel_t *other = vlessclientTunnelCreate(&f.node);
        twfRequire((other != NULL) == (i < 3), "constructor timeout acceptance changed");
        if (other != NULL)
        {
            uint32_t expected = i == 0 ? 0U : i == 1 ? 17U : UINT32_MAX;
            twfRequire(((vlessclient_tstate_t *) tunnelGetState(other))->first_payload_timeout_ms == expected,
                       "constructor truncated timeout");
            other->onDestroy(other, wwLifecycleStartupRollback());
        }
        end();
    }
}

static void testTimers(void)
{
    twfSetCase("expired UDP application suppresses the carrier idle header before the closing sweep");
    twfSetTimeMS(twfRealTimeMS());
    beginWithTimeout(true, "127.0.0.1", 128, 0, false, 1);
    twfExpireProxyInput(f.prev, f.t, f.application, true);
    twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0 && ! f.requests && ! f.transport_finishes &&
                   f.application->aborting && f.carrier->aborting && ! lineIsAlive(f.application) &&
                   ! lineIsAlive(f.carrier),
               "idle timer sent a request or left an expired UDP association alive");
    end();
    twfSetTimeMS(0);

    twfSetCase("first-payload deadline starts after next Init on the cached owner clock");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", 128, kInitSetCachedClock, false);
        vlessclient_lstate_t *ls = lineGetState(f.carrier, f.t);
        twfRequire(f.ests == 0 && f.requests == 0 && tunnelWakePending(&ls->first_payload.wake) &&
                       ls->first_payload.deadline_us == (udp ? f.init_time : first_payload_cached_us) + 400000,
                   "first-payload deadline missed Init or sampled the wrong clock");
        end();
    }

    twfSetCase("TCP advisory Pause and UDP carrier control preserve idle-header deadlines");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        beginWithTimeout(udp, "127.0.0.1", 128, 1, false, 0);
        twfRequire(f.ests == 0 && f.requests == 1 && f.pauses == 1 && twfComponentTimers(f.env.loop) == 0,
                   "zero timeout waited for future Init feedback or lost the queued Pause");
        tunnelReleaseInput(f.next, f.carrier, true);
        establish();
        twfRequire(f.requests == 1 && f.ests == (udp ? 1U : 2U), "Resume or Est stranded or repeated the request");
        end();
    }
    twfSetCase("zero deadline submits the request before an Est-generated body");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        beginWithTimeout(udp, "127.0.0.1", 128, kInitEstWithPayload, false, 0);
        twfRequire(f.ests == 1 && f.requests == 1 && f.deliveries_up == 1 && f.up_len == 26 + (udp ? 3 : 1) &&
                       f.up[f.up_len - 1] == 'C' && twfComponentTimers(f.env.loop) == 0,
                   "queued Est input overtook the immediate request or scheduled a duplicate");
        end();
    }
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned mode = 0; mode < 9; ++mode)
        {
            begin(udp, "127.0.0.1", 128, 0, false);
            establish();
            vlessclient_lstate_t *ls = lineGetState(f.carrier, f.t);
            twfRequire(f.ests == (udp ? 1U : 2U) && f.requests == 0 && tunnelWakePending(&ls->first_payload.wake),
                       "idle deadline missing or header sent early");
            uint64_t deadline = ls->first_payload.deadline_us;
            establish();
            twfRequire(f.ests == (udp ? 1U : 4U) && ls->first_payload.deadline_us == deadline &&
                           twfComponentTimers(f.env.loop) == 1,
                       "duplicate Est reset deadline or changed mapping");
            if (! udp)
            {
                response();
                twfRequire(tunnelIsEnabledForLine(f.t, f.application),
                           "response retired the protocol before request submission");
            }
            if (mode == 0)
            {
                tunnelUpstreamPayload(f.t, f.application, bytes("A", 1, true, 320));
                twfRequire(! tunnelWakePending(&ls->first_payload.wake) && twfComponentTimers(f.env.loop) == 0 &&
                               f.up_len == 26 + (udp ? 2 + 1 : 1),
                           "data did not cancel timer");
                if (! udp)
                    requireTcpTransparent();
            }
            else if (mode == 1)
            {
                wtimerTestMakePendingOneShot(ls->first_payload.wake.timer);
                discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(f.requests == 0 && tunnelWakePending(&ls->first_payload.wake) &&
                               twfComponentTimers(f.env.loop) == 1,
                           "early rounded expiry violated absolute deadline");
            }
            else if (mode == 8)
            {
                refuse_first_payload_rearm = true;
                wtimerTestMakePendingOneShot(ls->first_payload.wake.timer);
                discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(! refuse_first_payload_rearm, "replacement one-shot was never requested");
                twfRequire(! lineIsAlive(f.application) && f.requests == 0 && twfComponentTimers(f.env.loop) == 0,
                           "first-payload rearm refusal stranded the association");
            }
            else if (mode == 2)
            {
                wloopRequestQuiesce(f.env.loop);
                twfBeginWorkerQuiesce(&f.env.worker);
                twfRequire(! tunnelWakePending(&ls->first_payload.wake) && f.requests == 0,
                           "quiescence emitted a header or left a registered wake");
                twfDrainWorkerDispatch(&f.env.worker);
            }
            else if (mode == 3)
            {
                wtimerTestMakePendingOneShot(ls->first_payload.wake.timer);
                tunnelCloseFrom(f.next, f.carrier);
                discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(! lineIsAlive(f.application) && f.requests == 0, "canceled pending timer emitted header");
            }
            else
            {
                if (mode != 4)
                    tunnelHoldPressure(f.next, f.carrier, true);
                ls->first_payload.deadline_us = getHRTimeUs() - 1;
                wtimerTestMakePendingOneShot(ls->first_payload.wake.timer);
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
                                   ! tunnelWakePending(&ls->first_payload.wake),
                               "due header ignored the exact-line role or retained executing one-shot");
                    if (mode == 5)
                        tunnelReleaseInput(f.next, f.carrier, true);
                    else if (mode == 6)
                        tunnelUpstreamPayload(f.t, f.application, bytes("A", 1, true, 320));
                    else
                    {
                        f.boundary = 7;
                        f.action   = 5;
                        tunnelReleaseInput(f.next, f.carrier, true);
                    }
                    twfRequire(f.requests == 1 && ! firstPayloadWindowIsDue(&ls->first_payload) &&
                                   twfComponentTimers(f.env.loop) == 0 &&
                                   f.up_len == 26 + (mode == 5 ? 0
                                                     : udp     ? 2 + 1
                                                               : 1),
                               "due header duplicated, failed to combine, or failed Resume");
                    tunnelReleaseInput(f.next, f.carrier, true);
                    twfRequire(f.requests == 1, "duplicate Resume repeated request");
                    if (! udp)
                        requireTcpTransparent();
                }
            }
            end();
        }
    twfSetCase("stop request during Init permits the final-turn first-payload timer");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(udp, "127.0.0.1", 128, kInitRequestQuiesce, false);
        twfRequire(lineIsAlive(f.application) && f.requests == 0 && twfComponentTimers(f.env.loop) == 1 &&
                       wloopQuiesceRequested(f.env.loop) && ! wloopIsQuiescing(f.env.loop),
                   "stop request interrupted first-payload timer creation in the final turn");
        twfBeginWorkerQuiesce(&f.env.worker);
        twfDrainWorkerDispatch(&f.env.worker);
        end();
    }
    twfSetCase("real-loop idle header expires with no Est");
    beginWithTimeout(false, "127.0.0.1", 128, 0, false, 1);
    uint64_t stop = getHRTimeUs() + 1000000;
    while (f.requests == 0 && getHRTimeUs() < stop)
        discard wloopProcessEvents(f.env.loop, 5);
    twfRequire(f.ests == 0 && f.requests == 1 && f.up_len == 26, "real-loop timer did not expire without Est");
    end();
}

static void testNestedClients(void)
{
    twfSetCase("nested clients frame a 1 MiB body in bounded pieces before Est");
    char domain[256];
    memset(domain, 'a', 255);
    domain[255] = 0;
    setup_padding = 576;
    begin(false, domain, 128, 0, false);
    setup_padding = 320;
    finishFromApplication();
    twfReleaseObservedLine(f.application);
    twfChainDestroy(f.chain);
    tunnel_t *inner = vlessclientTunnelCreate(&f.node);
    twfRequire(inner != NULL, "nested client construction failed");
    tunnelBind(f.t, inner);
    tunnelBind(inner, f.next);
    tunnel_t *path[]         = {f.prev, f.t, inner, f.next};
    f.chain                  = twfChainCreate(path, ARRAY_SIZE(path), false);
    f.chain->supports_splice = WW_HAVE_SPLICE;
    f.application = f.carrier = twfObservedLine(f.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.application), IP_PROTO_TCP);
    tunnelUpstreamInit(f.t, f.application);
    uint32_t length = 1024 * 1024;
    uint8_t *data   = memoryAllocate(length);
    for (uint32_t i = 0; i < length; ++i)
        data[i] = (uint8_t) (i % 251);
    /* Submit C from inside the first handoff. The inner client's
     * remaining body must precede that later application write. */
    f.boundary = 2;
    f.action   = 5;
    tunnelUpstreamPayload(f.t, f.application, bytes(data, length, false, 320));
    twfRequire(f.requests == 1 && f.deliveries_up == 2 && ! f.last_splice && f.up_len == length + 556 + 1 &&
                   memcmp(f.up + 556, data, length) == 0 && f.up[f.up_len - 1] == 'C',
               "nested first requests lost their header or let a later write pass the split body");
    memoryFree(data);
    sbuf_t *later = bytes("later", 5, true, 320);
    tunnelUpstreamPayload(f.t, f.application, later);
    twfRequire(f.last == later && f.last_splice == (bool) WW_HAVE_SPLICE, "nested later TCP lost splice identity");
    tunnelDownstreamPayload(inner, f.application, bytes("\0\0\0\0R", 5, true, 320));
    requireTcpTransparent();
    twfRequire(tunnelIsTransparentForLine(inner, f.application) && f.down_len == 1 && f.down[0] == 'R',
               "nested responses did not retire both TCP clients");
    twfRequireLineStateZeroed(f.application, inner, "inner TCP client retained state");
    end();
    inner->onDestroy(inner, wwLifecycleStartupRollback());
}

static void testTimerWorker(void)
{
    twfSetCase("timer uses exact nonzero carrier worker");
    test_wid = 1;
    begin(true, "127.0.0.1", 128, 0, false);
    establish();
    vlessclient_lstate_t *ls = lineGetState(f.carrier, f.t);
    twfRequire(lineGetWID(f.carrier) == 1 && tunnelWakePending(&ls->first_payload.wake) &&
                   ls->first_payload.wake.timer->loop == f.env.loop && ls->first_payload.wake.timer->loop->wid == 1,
               "timer used foreign worker loop");
    end();
    test_wid = 0;
}

static void testInitAdmission(void)
{
    for (test_wid = 0; test_wid < 2; ++test_wid)
        for (unsigned udp = 0; udp < 2; ++udp)
            for (unsigned admission = 1; admission <= 2; ++admission)
                for (unsigned immediate = 0; immediate < 2; ++immediate)
                {
                    twfSetCase(immediate ? "VlessClient quiescence refuses an immediate idle request"
                                         : "VlessClient quiescence refuses the first-payload timer");
                    beginWithOptions(udp, "127.0.0.1", 128, 0, true, admission, immediate ? 0 : 400);
                    twfRequire(! lineTunnelIsAttached(f.application, f.t), "late Init entered a fresh application");
                    tunnelFailLine(f.prev, f.application);
                    twfRequire(! lineIsAlive(f.application) && ! f.finishes && ! f.inits && ! f.transport_finishes &&
                                   ! f.requests && twfComponentTimers(f.env.loop) == 0 &&
                                   masterpoolGetCheckedOut(f.chain->masterpool_line_pool) == 1,
                               "closed admission did not settle the transient transport and its application");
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
    tunnelUpstreamPayload(f.t, f.application, bytes("B", 1, false, 320));
    if (f.udp)
    {
        uint8_t  wire[264];
        uint32_t length = frame(wire, "R", 1);
        tunnelDownstreamPayload(f.t, f.carrier, bytes(wire, length, false, 320));
    }
    else
        tunnelDownstreamPayload(f.t, f.carrier, bytes("R", 1, false, 320));
}

static void testExistingAssociationAfterAdmissionClose(void)
{
    twfSetCase("VlessClient already-admitted TCP/UDP payloads finish while a stop request is pending");
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned admission = 1; admission <= 2; ++admission)
        {
            beginWithTimeout(udp, "127.0.0.1", 128, 0, true, 0);
            establish();
            response();
            size_t  prior_up = f.up_len;
            line_t *carrier  = f.carrier;
            twfRequire(f.requests == 1 && f.inits == 1, "fixture did not establish its original association");
            wloopInvokeNormalCallback(f.env.loop, sendFinalAdmittedPayload, &admission);
            twfRequire(lineIsAlive(f.application) && f.carrier == carrier && f.inits == 1 && f.finishes == 0 &&
                           f.transport_finishes == 0 && f.requests == 1 && f.up_len == prior_up + (udp ? 3 : 1) &&
                           f.up[f.up_len - 1] == 'B' && f.down_len == 1 && f.down[0] == 'R',
                       "pending stop request interrupted an existing association's final payloads");
            end();
        }
}

int main(void)
{
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "could not create VLESS logger");
    testInitAdmission();
    testExistingAssociationAfterAdmissionClose();
    testQueuedCarrierStartup();
    testQueuedCarrierTimer();
    testFirstPayload();
    testFirstPayloadReuse();
    testInitialAllocationRefusal();
    testTimeoutConfiguration();
    testTimers();
    testTimerWorker();
    testNestedClients();
    testBaseline();
    testTcp(false);
    testTcp(true);
    testRequests();
    testResponse(false);
    testResponse(true);
    testUdp(false);
    testUdp(true);
    testEmptyUdp(false);
    testEmptyUdp(true);
    testPressure();
    testLargeDatagramRun(false);
    testLargeDatagramRun(true);
    testUdpRetention(false);
    testUdpRetention(true);
    testUdpRetentionRefusal();
    testNestedTcpRetention();
    testDetachedUdpPeer();
    testIncompleteTcpResponseFinish();
    testCarrierFinish();
    testLimits(128);
    testLimits(128 * 1024);
    testFailuresAndClose();
    testFallback();
    testSetupAndCallbackBudget();
    testPrefixes();
    testMalformed();
    testNested();
    TEST_RUN_CASE(testTcpTransparentTransitions);
    testPreparedDestination();
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        testInheritedResolvedDestination(udp, false);
        testInheritedResolvedDestination(udp, true);
    }
    testOptionalSettings();
    testOwnerDrain();
    networkloggerDestroy();
    puts("VlessClient wire, splice, bounds, pressure and lifetime passed");
    return 0;
}
