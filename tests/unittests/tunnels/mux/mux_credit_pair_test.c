/*
 * Real MuxClient and MuxServer sharing one managed carrier. The source owns
 * each application line, the client owns the parent and the server owns each
 * service line. Observation references preserve allocations for death checks.
 * CTest: waterwall.mux_credit_pair_unit
 */
#include "MuxClient/interface.h"
#include "MuxClient/structure.h"
#include "MuxCommon/credit/ledger.h"
#include "MuxCommon/mux_settings.h"
#include "MuxCommon/mux_wire.h"
#include "MuxServer/interface.h"
#include "net/tunnel_flow_advanced.h"
#include "wloop_internal.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/splice_source.h"
#include "fixtures/worker_shutdown.h"

enum
{
    kSlots       = 3,
    kChildLimit  = 8U << 20,
    kParentLimit = 4U << 20,
};

typedef struct
{
    unsigned              finishes, cleanups;
    line_cleanup_reason_t reason;
} endpoint_close_t;

typedef struct stream_s
{
    line_t *app, *service;
    size_t  sent_up, sent_down, received_up, received_down;
    size_t  first_up, on_est, on_init, on_resume;
    bool    pause_in_init, finish_in_init;

    endpoint_close_t app_close, service_close;
} stream_t;

typedef struct pair_s
{
    twf_worker_env_t env;
    twf_payload_gate_t wire_gate, reader_gate, peer_gate;
    node_t             nodes[5], relay_node;
    tunnel_chain_t  *chain;
    tunnel_t          *source, *client, *wire, *server, *sink, *relay;
    line_t          *parent;
    sbuf_t          *held_wire;
    stream_t         streams[kSlots + 1], *opening;
    unsigned           parents, services, up_writes, down_writes, splice_writes;
    unsigned         pause_write;
    bool             pause_start;
} pair_t;

static pair_t *pair;

static stream_t *lookup(line_t *line)
{
    twfRequire(lineIsAlive(line), "callback targeted a dead line");
    for (size_t i = 0; i < ARRAY_SIZE(pair->streams); ++i)
    {
        stream_t *s = &pair->streams[i];
        if (s->app == line || s->service == line)
            return s;
    }
    twfRequire(false, "callback targeted a different line");
    return NULL;
}

static uint8_t pattern(const stream_t *s, bool up, size_t index)
{
    return (uint8_t) (index * 19U + (index >> 8U) + 71U * (s - pair->streams) + (up ? 7U : 31U));
}

static void sendBytes(stream_t *s, bool up, size_t n)
{
    size_t  *sent = up ? &s->sent_up : &s->sent_down;
    sbuf_t  *buf  = bufferpoolGetBestFit(pair->env.pool, n, 32);
    uint8_t *raw  = sbufAppendSpaceInPlace(buf, n);
    for (size_t i = 0; i < n; ++i)
        raw[i] = pattern(s, up, *sent + i);
    if (up && ! *sent)
        s->first_up = min(n, (size_t) kMuxMaxDataFrameLength);
    *sent += n;
    if (up)
        tunnelNextUpstreamPayload(pair->source, s->app, buf);
    else
        tunnelPrevDownstreamPayload(pair->sink, s->service, buf);
}

static input_result_t consume(tunnel_t *endpoint, line_t *line, input_t *incoming)
{
    sbuf_t    *buf      = inputTake(incoming);
    stream_t  *s        = lookup(line);
    const bool up       = endpoint == pair->sink;
    size_t    *received = up ? &s->received_up : &s->received_down;
    buf                 = sbufEnsureOrdinary(lineGetBufferPool(line), buf);
    const size_t n      = sbufGetLength(buf);
    twfRequire(n > 0 && n == sbufGetResidentPrefixLength(buf), "unexpected child buffer representation");
    if (up && ! *received)
        twfRequire(n == s->first_up, "the first client DATA boundary changed");
    for (size_t i = 0; i < n; ++i)
        if (sbufGetRawPtr(buf)[i] != pattern(s, up, *received + i))
            twfRequire(false, "reordered, corrupted or misrouted child data");
    *received += n;
    twfRequire(*received <= (up ? s->sent_up : s->sent_down), "duplicated child bytes");
    lineReuseBuffer(line, buf);
    if (up && pair->held_wire != NULL)
    {
        /* A service receives the first byte of a split DATA. Its reply
         * exceeds the staging reservation. The wire dispatches the last
         * byte behind that refusal, before the next deferred pump. */
        sbuf_t *suffix  = pair->held_wire;
        pair->held_wire = NULL;
        twfRequire(sbufGetLength(suffix) == 1, "unexpected pending carrier input");
        /* One byte in this allocation fits the dispatcher's independent
         * payload and storage limits, but exceeds Mux staging by charge. */
        sbuf_t *reply                     = bufferpoolGetBestFit(pair->env.pool, kParentLimit, 32);
        *sbufAppendSpaceInPlace(reply, 1) = pattern(s, false, s->sent_down++);
        tunnelPrevDownstreamPayload(pair->sink, s->service, reply);
        tunnelUpstreamPayload(pair->wire, pair->parent, suffix);
        twfRequire(lineRunnableEventCount(line) && lineRunnableEventCount(pair->parent),
                   "crossed reply and carrier suffix did not queue");
    }
    return kInputReady;
}

static void applicationEst(tunnel_t *source, line_t *line)
{
    discard   source;
    stream_t *s = lookup(line);
    if (s->on_est)
        sendBytes(s, true, s->on_est);
}

static bool appPaused(stream_t *s)
{
    return tunnelConsumerPaused(pair->source, s->app, true);
}

static bool servicePaused(stream_t *s)
{
    return tunnelConsumerPaused(pair->sink, s->service, false);
}

static void resumeProducer(tunnel_t *endpoint, line_t *line)
{
    stream_t *s = lookup(line);
    if (tunnelProduceUpstream(endpoint, line) != kTunnelFlowProceed)
        return;
    const size_t n = s->on_resume;
    s->on_resume   = 0;
    sendBytes(s, true, n);
}

static void applicationFinish(tunnel_t *source, line_t *line)
{
    discard source;
    stream_t *s = lookup(line);
    twfRequire(s->app == line, "Finish did not reach the application owner");
    ++s->app_close.finishes;
    twfRequireLineStateZeroed(line, pair->client, "application state survived owner-facing Finish");
}

static void finishService(stream_t *s)
{
    tunnelCloseFrom(pair->sink, s->service);
    twfRequire(! lineIsAlive(s->service), "MuxServer deferred exact-line death behind carrier output");
    twfRequireLineStateZeroed(s->service, pair->server, "MuxServer retained the finished service slot");
}

static void serviceInit(tunnel_t *sink, line_t *line)
{
    stream_t *s = pair->opening;
    twfRequire(s && ! s->service, "unexpected or repeated Open");
    s->service = line;
    ++pair->services;
    lineRef(line);
    if (s->pause_in_init)
        tunnelHoldPressure(sink, line, true);
    if (lineIsAlive(line) && s->on_init)
        sendBytes(s, false, s->on_init);
    if (lineIsAlive(line) && s->finish_in_init)
        tunnelCloseFrom(sink, line);
}

static void serviceFinish(tunnel_t *sink, line_t *line)
{
    discard sink;
    stream_t *s = lookup(line);
    twfRequire(s->service == line, "service Finish targeted the wrong line");
    ++s->service_close.finishes;
    twfRequireLineStateZeroed(line, pair->server, "service remained attached across Finish");
}

static void endpointCleanup(tunnel_t *endpoint, line_t *line, line_cleanup_reason_t reason)
{
    stream_t         *s   = lookup(line);
    endpoint_close_t *end = endpoint == pair->sink ? &s->service_close : &s->app_close;
    ++end->cleanups;
    end->reason = reason;
}

static void wireInit(tunnel_t *wire, line_t *line)
{
    twfRequire(pair->parent == NULL, "opened an unexpected second carrier");
    pair->parent = line;
    ++pair->parents;
    lineRef(line);
    tunnelNextUpstreamInit(wire, line);
    if (lineIsAlive(line) && pair->pause_start)
        tunnelHoldPressure(wire, line, true);
}

static input_result_t wireUp(tunnel_t *wire, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    ++pair->up_writes;
    pair->splice_writes += sbufIsSplice(buf);
    if (pair->pause_write && --pair->pause_write == 0)
        tunnelHoldPressure(wire, line, true);
    tunnelNextUpstreamPayload(wire, line, buf);
    return kInputReady;
}

static input_result_t wireDown(tunnel_t *wire, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    ++pair->down_writes;
    pair->splice_writes += sbufIsSplice(buf);
    tunnelPrevDownstreamPayload(wire, line, buf);
    return kInputReady;
}

typedef enum
{
    kDirect,
    kAppRelay,
    kServiceRelay
} reader_path_t;

static void setupPairPath(pair_t *f, uint8_t protocol, bool adaptive_server, bool one_parent_budget, reader_path_t path)
{
    memoryZero(f, sizeof(*f));
    pair = f;
    twfWorkerEnvSetup(&f->env, 65536, 32);
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    GSTATE.ram_profile = kRamProfileL2Memory;
    f->nodes[0].type   = stringDuplicate("FixtureSource");
    f->nodes[1]        = nodeMuxClientGet();
    f->nodes[2].type   = stringDuplicate("FixtureCarrier");
    f->nodes[3]        = nodeMuxServerGet();
    f->nodes[4].type   = stringDuplicate("FixtureService");
    for (size_t i = 0; i < ARRAY_SIZE(f->nodes); i += 2)
        f->nodes[i].flags = kNodeFlagSupportsSplice;
    for (size_t i = 1; i <= 3; i += 2)
    {
        cJSON *settings                = cJSON_CreateObject();
        f->nodes[i].node_settings_json = settings;
        cJSON_AddNumberToObject(settings, "wire-version", protocol);
        cJSON_AddNumberToObject(settings, "max-children", kSlots);
        cJSON_AddNumberToObject(settings, "child-buffer-limit", kChildLimit);
        cJSON_AddNumberToObject(settings, "parent-buffer-limit", adaptive_server ? 16U << 20 : kParentLimit);
        if (one_parent_budget)
        {
            // Both nodes in this process must independently admit one parent.
            cJSON_AddNumberToObject(settings, "parent-write-buffer-limit", 4U << 20);
            cJSON_AddNumberToObject(settings, "parent-write-buffer-pause-threshold", 1U << 20);
            cJSON_AddNumberToObject(settings, "parent-write-buffer-resume-threshold", 0);
            cJSON_AddNumberToObject(settings, "memory-budget", kParentLimit + (4U << 20));
            cJSON_AddNumberToObject(settings, "detached-buffer-limit", 0);
        }
        if (adaptive_server && i == 3)
            cJSON_AddBoolToObject(settings, "adaptive-window", true);
        cJSON_AddBoolToObject(settings, "keepalive", false);
    }
    cJSON_AddStringToObject(f->nodes[1].node_settings_json, "mode", "fixed-connections-count");
    cJSON_AddNumberToObject(f->nodes[1].node_settings_json, "per-worker-connections-count", 1);

    f->source = tunnelCreate(&f->nodes[0], 0, 0);
    f->client = f->nodes[1].createHandle(&f->nodes[1]);
    f->wire   = tunnelCreate(&f->nodes[2], 0, 0);
    f->server = f->nodes[3].createHandle(&f->nodes[3]);
    f->sink   = tunnelCreate(&f->nodes[4], 0, 0);
    twfRequire(f->source && f->client && f->wire && f->server && f->sink, "Mux pair construction failed");
    f->source->onRetryUpstream = resumeProducer;
    f->source->fnEstD     = applicationEst;
    f->source->fnPayloadD      = consume;
    f->source->fnFinishD  = applicationFinish;
    f->wire->fnInitU      = wireInit;
    f->wire->fnPayloadU   = wireUp;
    f->wire->fnPayloadD   = wireDown;
    f->sink->fnInitU      = serviceInit;
    f->sink->fnPayloadU        = consume;
    f->sink->fnFinishU    = serviceFinish;

    if (path != kDirect)
    {
        f->relay_node =
            (node_t) {.type = (char *) "FixtureRelay", .flags = kNodeFlagStreamRelay | kNodeFlagSupportsSplice};
        f->relay = tunnelCreate(&f->relay_node, 0, 0);
        twfRequire(f->relay != NULL, "reader relay construction failed");
    }
    tunnel_t *nodes[] = {f->source, f->client, f->wire, f->server, f->sink, f->relay};
    for (uint16_t i = 1; i < ARRAY_SIZE(f->nodes); ++i)
    {
        tunnel_t *from = nodes[i - 1];
        if ((path == kAppRelay && from == f->source) || (path == kServiceRelay && from == f->server))
        {
            tunnelBind(from, f->relay);
            from = f->relay;
        }
        tunnelBind(from, nodes[i]);
    }
    f->chain = twfChainCreate(nodes, ARRAY_SIZE(f->nodes) + (path != kDirect), false);
    f->client->onPrepare(f->client);
    f->server->onPrepare(f->server);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "pair geometry rejected at prepare");
}

static void setupPair(pair_t *f, uint8_t protocol, bool adaptive_server, bool one_parent_budget)
{
    setupPairPath(f, protocol, adaptive_server, one_parent_budget, kDirect);
}

static void setup(pair_t *f)
{
    setupPair(f, kMuxCredit, false, false);
}

static void openApplication(stream_t *s)
{
    pair->opening = s;
    s->app        = twfObservedLine(pair->source);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(s->app), IP_PROTO_TCP);
    tunnelNextUpstreamInit(pair->source, s->app);
}

static void settle(void)
{
    for (unsigned i = 0; i < 64; ++i)
    {
        const int callbacks = wloopProcessEvents(pair->env.loop, 2);
        twfRequire(callbacks >= 0, "could not run the owner loop");
        if (! callbacks)
            return;
    }
    twfRequire(false, "idle or credit-starved pair kept scheduling work");
}

static void checkStream(stream_t *s)
{
    twfRequire(s->received_up == s->sent_up && s->received_down == s->sent_down,
               "accepted bytes failed to reach both destinations");
}

static void teardown(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    twfBeginWorkerQuiesce(&pair->env.worker);
    pair->client->onWorkerQuiesce(pair->client, 0, context);
    pair->server->onWorkerQuiesce(pair->server, 0, context);
    twfDrainWorkerDispatch(&pair->env.worker);
    pair->client->onWorkerStop(pair->client, 0, context);
    pair->server->onWorkerStop(pair->server, 0, context);
    pair->server->onStop(pair->server, context);
    for (size_t i = 0; i < ARRAY_SIZE(pair->streams); ++i)
    {
        stream_t *s = &pair->streams[i];
        if (s->app)
        {
            twfRequire(! lineIsAlive(s->app), "worker stop retained the application");
            twfRequireOwnedLineReclaimed(s->app, "application");
        }
        if (s->service)
        {
            twfRequire(! lineIsAlive(s->service), "worker stop retained the service");
            twfRequireOwnedLineReclaimed(s->service, "service");
        }
    }
    twfRequire(! lineIsAlive(pair->parent), "worker stop left the parent alive");
    twfRequireOwnedLineReclaimed(pair->parent, "carrier");
    twfRequire(twfComponentTimers(pair->env.loop) == 0, "Mux retained a worker timer");
    twfChainDestroy(pair->chain);
    pair->server->onDestroy(pair->server, context);
    pair->client->onDestroy(pair->client, context);
    tunnelDestroy(pair->source);
    tunnelDestroy(pair->wire);
    tunnelDestroy(pair->sink);
    if (pair->relay)
        tunnelDestroy(pair->relay);
    for (size_t i = 0; i < ARRAY_SIZE(pair->nodes); ++i)
    {
        cJSON_Delete(pair->nodes[i].node_settings_json);
        memoryFree(pair->nodes[i].type);
    }
    twfWorkerEnvTeardown(&pair->env);
    pair = NULL;
}

static void nestedStartupAndClose(void)
{
    pair_t f;
    setup(&f);
    f.pause_start = true;
    stream_t *s   = &f.streams[0];
    s->on_est     = kMuxMaxDataFrameLength + 701;
    s->on_init    = 17;
    s->on_resume  = 43;
    openApplication(s);
    twfRequire(appPaused(s) && tunnelProduceUpstream(f.source, s->app) == kTunnelFlowWaiting,
               "startup did not stop production and register a retry");
    sendBytes(s, true, 31); // Already read before the hold.
    // The client queues its preface behind carrier Init before the
    // transport applies its hold. Only the two prefaces can cross.
    twfRequire(f.up_writes == 1 && f.down_writes == 1 && appPaused(s) && s->sent_up == s->on_est + 31 &&
                   ! s->received_up && ! s->service,
               "paused startup leaked Data or lost the Est payload and nested late bytes");
    tunnelReleaseInput(f.wire, f.parent, true);
    settle();
    twfRequire(s->service && ! appPaused(s) && ! s->on_resume, "preface did not release the startup hold");
    checkStream(s);

    tunnelHoldPressure(f.sink, s->service, true);
    tunnelHoldPressure(f.source, s->app, false);
    settle();
    twfRequire(appPaused(s) && servicePaused(s), "both directions must honor FlowPause independently");
    sendBytes(s, true, 255);
    sendBytes(s, false, 309);
    twfRequire(s->received_up < s->sent_up && s->received_down < s->sent_down, "traffic bypassed a peer hold");
    tunnelReleaseInput(f.sink, s->service, true);
    settle();
    twfRequire(! appPaused(s) && servicePaused(s) && s->sent_up == s->received_up,
               "one Resume cleared both independent directions");
    tunnelReleaseInput(f.source, s->app, false);
    settle();
    checkStream(s);

    tunnelHoldPressure(f.wire, f.parent, false);
    const unsigned before = f.down_writes;
    sendBytes(s, false, kMuxMaxDataFrameLength + 51);
    finishService(s);
    twfRequire(f.down_writes == before && lineIsAlive(s->app), "service close bypassed carrier Pause");
    tunnelReleaseInput(f.wire, f.parent, false);
    settle();
    checkStream(s);
    twfRequire(! lineIsAlive(s->app), "application missed the service close after trailing DATA");
    teardown();
}

static void checkFreshProducer(bool release_due)
{
    pair_t f;
    setup(&f);
    stream_t *s = &f.streams[0];
    openApplication(s);
    settle();
    sendBytes(s, true, 3);
    settle();
    checkStream(s);

    /* A UDP source can receive its reply and immediately submit a burst
     * before a deferred credit wake gets another turn. It discards new
     * datagrams on Pause. Queueing the previous handoff alone is no hold. */
    sendBytes(s, false, 2);
    twfRequire(s->received_down == 2, "reply did not reach the application");
    for (unsigned i = 0; i < 5; ++i)
    {
        /* A fresh read can arrive after the 1 ms feedback deadline and
         * before the deadline callback. No event loop runs in this burst. */
        if (release_due)
            f.env.loop->cur_hrtime += 1000;
        const unsigned before = f.up_writes;
        sendBytes(s, true, 11 + i);
        twfRequire(! appPaused(s) && f.up_writes > before, "fresh producer stalled behind a delivered reply");
    }
    settle();
    checkStream(s);
    f.pause_write = 1;
    sendBytes(s, true, 7);
    settle();
    twfRequire(appPaused(s), "queued transport Pause missed its writer");
    tunnelReleaseInput(f.wire, f.parent, true);
    settle();
    twfRequire(! appPaused(s), "transport Resume stranded an empty writer");
    checkStream(s);
    teardown();
}

static void freshProducerAfterReply(void)
{
    checkFreshProducer(false);
    checkFreshProducer(true);
}

static void checkBatchedWrites(uint8_t protocol)
{
    const bool credit = protocol == kMuxCredit;
    pair_t f;
    setupPair(&f, protocol, false, false);
    for (unsigned i = 0; i < 3; ++i)
    {
        f.streams[i].on_est = 3;
        openApplication(&f.streams[i]);
        settle();
        checkStream(&f.streams[i]);
        twfRequire(f.streams[i].service && ! appPaused(&f.streams[i]) && ! servicePaused(&f.streams[i]),
                   "expected a writable child after startup");
    }

    // The first carrier write waits for this callback batch to return.
    // UDP ingress can drop the rest of a burst if it observes a hold.
    for (unsigned up = 0; up < 2; ++up)
    {
        wloopEnterOperation();
        for (unsigned i = 0; i < 6; ++i)
            sendBytes(&f.streams[i % 2], up, 11 + i);
        twfRequire(tunnelPayloadPending(f.parent, up) && ! linePayloadParked(f.parent, up),
                   "expected a runnable carrier handoff during the burst");
        wloopLeaveOperation(f.env.loop);
        settle();
        checkStream(&f.streams[0]);
        checkStream(&f.streams[1]);
        for (unsigned i = 0; i < 2; ++i)
            twfRequire(! appPaused(&f.streams[i]) && ! servicePaused(&f.streams[i]),
                       "a runnable carrier write paused a producer");
        twfRequire(lineIsAlive(f.parent) && lineIsAlive(f.streams[0].service) && lineIsAlive(f.streams[1].service),
                   "burst retired the carrier or a child");

        // Exercise an advisory pause in one direction and an explicit
        // receiver hold in the other, both after the first submission.
        const unsigned writes = up ? f.up_writes : f.down_writes;
        wloopEnterOperation();
        f.pause_write = up;
        sendBytes(&f.streams[0], up, 7);
        if (up)
            sendBytes(&f.streams[1], true, 5);
        else
            twfParkPayload(&f.wire_gate, f.wire, f.parent, false);
        wloopLeaveOperation(f.env.loop);
        if (! up)
        {
            twfRequire(servicePaused(&f.streams[0]) == credit && ! servicePaused(&f.streams[1]),
                       "carrier hold applied the wrong producer pressure");
            // A second writer arrives when the gate reopens. The earlier write
            // parks again before delivery, with no transport notification.
            wloopEnterOperation();
            twfReleasePayload(&f.wire_gate);
            sendBytes(&f.streams[1], false, 5);
            twfParkPayload(&f.wire_gate, f.wire, f.parent, false);
            wloopLeaveOperation(f.env.loop);
        }
        for (unsigned i = 0; i < 3; ++i)
            twfRequire((up ? appPaused(&f.streams[i]) : servicePaused(&f.streams[i])) == (credit && i < 2),
                       "late carrier pressure applied the wrong producer hold");
        if (! credit)
        {
            // Both writers can still add a small burst to the shared FIFO.
            // An advisory hold allows the first handoff. A receiver hold parks it.
            for (unsigned i = 0; i < 4; ++i)
                sendBytes(&f.streams[i % 2], up, 11 + i);
            settle();
            twfRequire((up ? f.up_writes : f.down_writes) == writes + up,
                       "Reactive Mux forwarded data through a stalled carrier");
            for (unsigned i = 0; i < 2; ++i)
                twfRequire(! tunnelReceiverPayloadPending(
                               up ? f.client : f.server, up ? f.streams[i].app : f.streams[i].service, up),
                           "Reactive Mux parked a small burst at a child below high water");
        }
        if (up)
            tunnelReleaseInput(f.wire, f.parent, true);
        else
            twfReleasePayload(&f.wire_gate);
        settle();
        for (unsigned i = 0; i < 3; ++i)
        {
            checkStream(&f.streams[i]);
            twfRequire(! appPaused(&f.streams[i]) && ! servicePaused(&f.streams[i]), "writer missed Resume");
        }
    }

    // The second write is a FlowPause for another child. A carrier
    // stall there must not be attributed to the completed DATA writer.
    wloopEnterOperation();
    f.pause_write = 2;
    sendBytes(&f.streams[0], true, 7);
    tunnelHoldPressure(f.source, f.streams[1].app, false);
    wloopLeaveOperation(f.env.loop);
    settle();
    twfRequire(! f.pause_write && servicePaused(&f.streams[1]) && ! appPaused(&f.streams[0]),
               "a later control stalled a settled writer");
    tunnelReleaseInput(f.wire, f.parent, true);
    settle();
    twfRequire(servicePaused(&f.streams[1]), "carrier Resume cleared a peer FlowPause");
    tunnelReleaseInput(f.source, f.streams[1].app, false);
    settle();
    checkStream(&f.streams[0]);
    twfRequire(! servicePaused(&f.streams[1]), "FlowResume stranded the other direction");
    teardown();
}

static void batchedProducerWrites(void)
{
    twfSetCase("Reactive Mux batched writes");
    checkBatchedWrites(kMuxReactive);
    twfSetCase("Credit Mux batched writes");
    checkBatchedWrites(kMuxCredit);
}

static void creditStagingPressure(void)
{
    for (unsigned small = 0; small < 2; ++small)
    {
        twfSetCase(small ? "shared staging pressure" : "individual staging pressure");
        pair_t f;
        setupPair(&f, kMuxCredit, false, small);
        stream_t *s = &f.streams[0];
        s->on_est   = 3;
        openApplication(s);
        settle();

        // Each one-byte write retains a little over 1 MiB. Half the child
        // allowance is 4 MiB. The smaller parent has under 3 MiB for staging.
        const unsigned high = small ? 2 : 4;
        for (unsigned count = high - 1; count <= high; ++count)
        {
            wloopEnterOperation();
            sendBytes(s, true, 1);
            for (unsigned i = 0; i < count; ++i)
            {
                sbuf_t *buf                     = sbufCreateWithPadding(1U << 20, 32);
                *sbufAppendSpaceInPlace(buf, 1) = pattern(s, true, s->sent_up++);
                tunnelNextUpstreamPayload(f.source, s->app, buf);
            }
            twfRequire(appPaused(s) == (count == high), "staging pressure ignored retained charge");
            wloopLeaveOperation(f.env.loop);
            settle();
            checkStream(s);
            twfRequire(! appPaused(s), "staging pressure ignored retained charge or stranded the writer");
        }
        teardown();
    }
}

static input_result_t holdWire(tunnel_t *wire, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(wire == pair->wire && line == pair->parent && ! pair->held_wire && ! sbufIsSplice(buf),
               "expected a single ordinary carrier write");
    pair->held_wire = buf;
    return kInputReady;
}

/* Deliver the frame on the carrier before the endpoint pauses. The child
 * handoff waits for the next line turn, so it remains charged in WW. */
static void parkChildByte(stream_t *s, bool up)
{
    if (up)
        pair->wire->fnPayloadU = holdWire;
    else
        pair->wire->fnPayloadD = holdWire;
    sendBytes(s, up, 1);
    settle();
    pair->wire->fnPayloadU = wireUp;
    pair->wire->fnPayloadD = wireDown;
    sbuf_t *buf            = pair->held_wire;
    pair->held_wire        = NULL;
    twfRequire(buf && sbufGetLength(buf) == kMuxFrameLength + 1 && sbufGetRawPtr(buf)[3] == kMuxFlagData,
               "missing committed byte at the carrier");
    wloopEnterOperation();
    if (up)
        tunnelNextUpstreamPayload(pair->wire, pair->parent, buf);
    else
        tunnelPrevDownstreamPayload(pair->wire, pair->parent, buf);
    twfParkPayload(&pair->reader_gate, up ? pair->sink : pair->source, up ? s->service : s->app, up);
    wloopLeaveOperation(pair->env.loop);
    settle();
}

static void countReaderFinish(tunnel_t *endpoint, line_t *line)
{
    stream_t         *s   = lookup(line);
    endpoint_close_t *end = endpoint == pair->source ? &s->app_close : &s->service_close;
    ++end->finishes;
}

static void orderedReaderFinish(tunnel_t *endpoint, line_t *line)
{
    checkStream(lookup(line));
    countReaderFinish(endpoint, line);
}

typedef enum
{
    kDirectReader,
    kPausedRelay,
    kReadingRelay
} reader_pressure_t;

static void checkOrderedReaderClose(bool up, reader_pressure_t pressure)
{
    const bool  relayed = pressure != kDirectReader;
    static char name[96];
    snprintf(name,
             sizeof(name),
             "%s %s ordered EOF%s",
             up ? "application" : "service",
             pressure == kReadingRelay ? "Resume before" : "Pause at",
             relayed ? " through relay" : "");
    twfSetCase(name);
    pair_t f;
    setupPairPath(&f, kMuxCredit, false, false, relayed ? (up ? kAppRelay : kServiceRelay) : kDirect);
    stream_t *s = &f.streams[0];
    // Earn the opening Release immediately, outside the observed feedback.
    s->on_est = 256U << 10;
    openApplication(s);
    settle();
    checkStream(s);
    tunnel_t *reader        = up ? f.source : f.sink;
    tunnel_t *peer          = up ? f.sink : f.source;
    line_t   *local         = up ? s->app : s->service;
    line_t   *remote        = up ? s->service : s->app;
    f.source->onLineCleanup = f.sink->onLineCleanup = endpointCleanup;
    if (up)
        reader->fnFinishD = orderedReaderFinish;
    else
        reader->fnFinishU = orderedReaderFinish;

    // The local endpoint has accepted an earlier write behind its gate.
    parkChildByte(s, ! up);
    twfRequire(tunnelReceiverPayloadPending(reader, local, ! up), "expected an earlier reply in dispatch");
    twfParkPayload(&f.peer_gate, peer, remote, up);
    settle();
    twfRequire(appPaused(s) && servicePaused(s), "both readers must hold their peer");
    if (pressure == kReadingRelay)
    {
        // The relay needs protocol input even while the endpoint is
        // held. EOF must still release the peer over the pending byte.
        tunnelRequireControlInput(f.relay, local, ! up, true);
        settle();
        twfRequire(up ? servicePaused(s) : appPaused(s), "live reader resumed its peer over a parked write");
    }
    else if (relayed)
    {
        // The relay can retain its own hold after the endpoint seals its
        // edge. Mux may never see a change in its immediate consumer level.
        tunnelHoldPressure(f.relay, local, ! up);
    }

    // The peer needs permission to read the ACK that opens its input.
    // EOF can grant that permission, but no Release for the parked byte.
    if (up)
        f.wire->fnPayloadU = holdWire;
    else
        f.wire->fnPayloadD = holdWire;
    sendBytes(s, up, 11);
    sendBytes(s, up, 23);
    tunnelCloseAfterInput(reader, local, ! up);
    settle();
    sbuf_t *control = f.held_wire;
    twfRequire(control && sbufGetLength(control) == kMuxFrameLength && sbufGetRawPtr(control)[3] == kMuxFlagFlowResume,
               "ordered reader EOF must send one FlowResume without granting credit");
    f.held_wire        = NULL;
    f.wire->fnPayloadU = wireUp;
    f.wire->fnPayloadD = wireDown;
    if (up)
        tunnelNextUpstreamPayload(f.wire, f.parent, control);
    else
        tunnelPrevDownstreamPayload(f.wire, f.parent, control);
    settle();
    twfRequire(! (up ? servicePaused(s) : appPaused(s)), "peer could not resume reads after EOF");
    if (pressure == kPausedRelay)
        tunnelReleaseInput(f.relay, local, ! up);
    twfReleasePayload(&f.peer_gate);
    settle();
    twfRequire((up ? s->received_up == s->sent_up : s->received_down == s->sent_down) &&
                   tunnelReceiverPayloadPending(reader, local, ! up) && ! s->app_close.finishes &&
                   ! s->service_close.finishes,
               "final write depended on the earlier reply or Finish overtook it");
    twfReleasePayload(&f.reader_gate);
    settle();
    checkStream(s);
    twfRequire(s->app_close.finishes == 1 && s->service_close.finishes == 1 && s->app_close.cleanups == 1 &&
                   s->service_close.cleanups == 1 && s->app_close.reason == kLineCleanupNormal &&
                   s->service_close.reason == kLineCleanupNormal && ! lineIsAlive(local) && ! lineIsAlive(remote) &&
                   lineIsAlive(f.parent),
               "ordered child close did not settle once on the healthy parent");
    teardown();
}

static void orderedReaderClose(void)
{
    for (unsigned up = 0; up < 2; ++up)
    {
        checkOrderedReaderClose(up, kDirectReader);
        checkOrderedReaderClose(up, kPausedRelay);
        checkOrderedReaderClose(up, kReadingRelay);
    }
}

static input_result_t holdFinalData(tunnel_t *wire, line_t *line, input_t *input)
{
    discard       holdWire(wire, line, input);
    const sbuf_t *buf = pair->held_wire;
    twfRequire(sbufGetLength(buf) > kMuxFrameLength && sbufGetRawPtr(buf)[3] == kMuxFlagData,
               "expected one final encoded DATA frame");
    return kInputReady;
}

static void closeAfterFinalData(tunnel_t *wire, line_t *line)
{
    /* A reverse callback hands off the last accepted bytes and then
     * loses its socket. Carrier Finish must follow the queued Data. */
    sbuf_t *buf     = pair->held_wire;
    pair->held_wire = NULL;
    tunnelNextUpstreamPayload(wire, line, buf);
    twfRequire(lineRunnableEventCount(line) != 0, "last DATA was not queued");
    tunnelCloseFrom(wire, line);
}

static void checkFinalCarrierData(bool coalesced, bool reset)
{
    pair_t f;
    setup(&f);
    stream_t *s = &f.streams[0];
    openApplication(s);
    settle();
    sendBytes(s, true, 3);
    settle();
    checkStream(s);
    f.wire->fnPayloadU   = holdFinalData;
    f.wire->fnEstD       = closeAfterFinalData;
    const unsigned bytes = coalesced ? 257 : 11;
    sendBytes(s, true, bytes);
    twfRequire(f.held_wire && s->received_up == 3, "missing final carrier data");
    if (coalesced)
    {
        /* Credit accounts for bytes. Reframe the same accepted bytes to
         * span the pump quantum without changing either wire ledger. */
        const uint8_t *raw = sbufGetRawPtr(f.held_wire);
        mux_frame_t    data;
        muxDecodeFrameHeader(raw, &data);
        twfRequire(data.length == bytes, "carrier changed the admitted frame size");
        sbuf_t           *batch = bufferpoolGetBestFit(f.env.pool, bytes * (kMuxFrameLength + 1) + kMuxFrameLength, 32);
        mux_wire_header_t header;
        muxSetMuxFrameHeader(&header, 1, data.cid, kMuxFlagData);
        for (unsigned i = 0; i < bytes; ++i)
        {
            uint8_t *frame = sbufAppendSpaceInPlace(batch, kMuxFrameLength + 1);
            memoryCopy(frame, &header, kMuxFrameLength);
            frame[kMuxFrameLength] = raw[kMuxFrameLength + i];
        }
        muxSetMuxFrameHeader(&header, 0, data.cid, reset ? kMuxFlagReset : kMuxFlagClose);
        memoryCopy(sbufAppendSpaceInPlace(batch, kMuxFrameLength), &header, kMuxFrameLength);
        lineReuseBuffer(f.parent, f.held_wire);
        f.held_wire = batch;
    }
    tunnelDownstreamEst(f.wire, f.parent);
    settle();
    /* The first handoff transfers before Reset, which cancels only
     * the packed suffix. Close must preserve the whole batch. */
    twfRequire(! f.held_wire && s->received_up == (reset ? 4 : s->sent_up),
               "carrier Finish overtook complete queued DATA");
    twfRequire(! lineIsAlive(s->service) && ! lineIsAlive(s->app) && ! lineIsAlive(f.parent),
               "final DATA retained the carrier or a child");
    teardown();
}

static void queuedFinalDataBeforeCarrierFinish(void)
{
    checkFinalCarrierData(false, false);
    checkFinalCarrierData(true, false);
    checkFinalCarrierData(true, true);
}

typedef enum
{
    kFirstUpload,
    kLaterUpload,
    kReply
} data_case_t;

typedef enum
{
    kOnlyChild,
    kBlockedSibling,
    kPausedChild
} receiver_case_t;

static void deliverFinalData(stream_t *s, data_case_t kind, bool complete, bool paused)
{
    const bool up = kind != kReply;
    /* Keep the peer's original length and credit. The first upload includes
     * Open in the same write, so cutting the body still starts the service. */
    if (up)
        pair->wire->fnPayloadU = holdWire;
    else
        pair->wire->fnPayloadD = holdWire;
    sendBytes(s, up, 10);
    settle();
    pair->wire->fnPayloadU = wireUp;
    pair->wire->fnPayloadD = wireDown;
    sbuf_t *buf            = pair->held_wire;
    pair->held_wire        = NULL;
    const size_t offset    = kind == kFirstUpload ? kMuxFrameLength : 0;
    twfRequire(buf && sbufGetLength(buf) == offset + kMuxFrameLength + 10, "missing final DATA");
    mux_frame_t data;
    muxDecodeFrameHeader(sbufGetRawPtr(buf) + offset, &data);
    twfRequire(data.flags == kMuxFlagData && data.length == 10, "expected ten declared DATA bytes");
    if (! complete)
        sbufReduceLength(buf, 7);
    if (paused)
    {
        // Pause after the peer committed DATA, before the carrier delivers it.
        if (up)
            tunnelHoldPressure(pair->sink, s->service, true);
        else
            tunnelHoldPressure(pair->source, s->app, false);
    }
    if (up)
        tunnelNextUpstreamPayload(pair->wire, pair->parent, buf);
    else
        tunnelPrevDownstreamPayload(pair->wire, pair->parent, buf);
    settle();
}

static void checkCarrierLoss(data_case_t kind, bool abort_parent, bool complete, receiver_case_t mode)
{
    static const char *const frames[]    = {"first upload", "later upload", "reply"};
    static const char *const receivers[] = {"one child", "blocked sibling", "paused child"};
    static char              name[96];
    snprintf(name,
             sizeof(name),
             "%s during %s (%s, %s)",
             abort_parent ? "Abort" : "EOF",
             frames[kind],
             complete ? "10/10" : "3/10",
             receivers[mode]);
    twfSetCase(name);

    pair_t f;
    setupPair(&f, kMuxCredit, false, true);
    const bool up           = kind != kReply;
    tunnel_t  *receiver     = up ? f.sink : f.source;
    receiver->onLineCleanup = endpointCleanup;
    stream_t         *s = &f.streams[0], *other = &f.streams[1];
    line_t           *sibling   = NULL;
    endpoint_close_t *other_end = up ? &other->service_close : &other->app_close;
    if (mode == kBlockedSibling)
    {
        other->on_est = 1;
        openApplication(other);
        settle();
        sibling = up ? other->service : other->app;
        parkChildByte(other, up);
        twfRequire(linePayloadParked(sibling, up), "sibling byte did not reach its own gate");
    }

    s->on_est = kind == kFirstUpload ? 0 : 1;
    openApplication(s);
    settle();
    checkStream(s);
    const size_t *received = up ? &s->received_up : &s->received_down;
    const size_t  before   = *received;
    deliverFinalData(s, kind, complete, mode == kPausedChild);
    twfRequire(s->service, "DATA did not open a service");
    line_t      *target   = up ? s->service : s->app;
    const bool   streamed = kind != kFirstUpload && mode != kPausedChild;
    const size_t expected = complete ? 10 : (streamed ? 3 : 0);
    if (mode == kPausedChild)
    {
        const mux_line_t *child = lineGetState(target, up ? f.server : f.client);
        twfRequire(*received == before && bufferqueueGetLength(&child->packed) == (complete ? 10U : 3U),
                   "paused destination did not retain the available DATA");
    }
    else
        twfRequire(*received == before + expected, "the parser did not hold the first frame or stream a later prefix");
    if (abort_parent)
        tunnelFailLine(f.wire, f.parent);
    else
        tunnelCloseFrom(f.wire, f.parent);
    settle();

    endpoint_close_t *end = up ? &s->service_close : &s->app_close;
    if (mode == kPausedChild && complete)
    {
        twfRequire(! lineIsAlive(f.parent) && lineIsAlive(target) && ! end->finishes && *received == before,
                   "complete paused DATA did not survive parent loss");
        if (up)
            tunnelReleaseInput(f.sink, target, true);
        else
            tunnelReleaseInput(f.source, target, false);
        settle();
    }
    twfRequire(! lineIsAlive(f.parent) && ! lineIsAlive(target) && *received == before + expected,
               "parent cleanup retained the child or replayed a DATA prefix");
    twfRequire(end->cleanups == 1 && end->finishes == (unsigned) complete &&
                   end->reason == (complete ? kLineCleanupNormal : kLineCleanupAbort),
               "carrier loss did not distinguish truncated DATA from a complete frame");
    if (mode == kBlockedSibling)
    {
        twfRequire(lineIsAlive(sibling) && linePayloadParked(sibling, up) && ! other_end->finishes &&
                       ! other_end->cleanups,
                   "carrier loss displaced a blocked sibling");
        twfReleasePayload(&f.reader_gate);
        settle();
        checkStream(other);
        twfRequire(! lineIsAlive(sibling) && other_end->finishes == 1 && other_end->cleanups == 1 &&
                       other_end->reason == kLineCleanupNormal,
                   "sibling did not finish once after its byte");
    }
    teardown();
}

static void checkDepartedReaderLoss(bool up, bool abort_parent, bool relayed)
{
    static char name[96];
    snprintf(name,
             sizeof(name),
             "%s after %s EOF%s",
             abort_parent ? "carrier Abort" : "carrier Finish",
             up ? "service" : "application",
             relayed ? " through relay" : "");
    twfSetCase(name);
    pair_t f;
    setupPairPath(&f, kMuxCredit, false, true, relayed ? (up ? kServiceRelay : kAppRelay) : kDirect);
    if (relayed)
    {
        // Also exercise the deferred sibling close pass.
        f.streams[1].on_est = 1;
        openApplication(&f.streams[1]);
        settle();
        checkStream(&f.streams[1]);
    }
    stream_t *s = &f.streams[0];
    s->on_est   = 1;
    openApplication(s);
    settle();
    checkStream(s);
    line_t           *target   = up ? s->service : s->app;
    tunnel_t         *reader   = up ? f.sink : f.source;
    endpoint_close_t *end      = up ? &s->service_close : &s->app_close;
    const size_t     *received = up ? &s->received_up : &s->received_down;
    const size_t      before   = *received;
    reader->onLineCleanup      = endpointCleanup;
    if (up)
        reader->fnFinishU = countReaderFinish;
    else
        reader->fnFinishD = countReaderFinish;

    // The endpoint already owns one write in WW. Only the next frame
    // remains in Mux when the reader leaves and the carrier fails.
    // Keep FlowPause in flight until the other side commits the last frame.
    tunnelHoldPressure(f.wire, f.parent, ! up);
    parkChildByte(s, up);
    deliverFinalData(s, up ? kLaterUpload : kReply, false, false);
    const mux_line_t *child = lineGetState(target, up ? f.server : f.client);
    twfRequire(tunnelReceiverPayloadPending(reader, target, up) && bufferqueueGetLength(&child->packed) == 3,
               "expected a parked write and an unsubmitted three-byte prefix");
    tunnelCloseAfterInput(reader, target, up);
    if (abort_parent)
        tunnelFailLine(f.wire, f.parent);
    else
        tunnelCloseFrom(f.wire, f.parent);
    settle();
    twfRequire(! lineIsAlive(f.parent) && lineIsAlive(target) && tunnelReceiverPayloadPending(reader, target, up) &&
                   ! end->cleanups && ! end->finishes && *received == before,
               "truncation after reader EOF canceled an earlier admitted write");
    twfReleasePayload(&f.reader_gate);
    settle();
    twfRequire(! lineIsAlive(target) && *received == before + 1 && end->cleanups == 1 && end->finishes == 1 &&
                   end->reason == kLineCleanupNormal,
               "a departed reader lost its final write or received an obsolete prefix");
    teardown();
}

static void carrierLossDuringData(void)
{
    for (unsigned up = 0; up < 2; ++up)
        for (unsigned abort_parent = 0; abort_parent <= 1; ++abort_parent)
        {
            checkDepartedReaderLoss(up, abort_parent, false);
            checkDepartedReaderLoss(up, abort_parent, true);
        }
    for (unsigned kind = kFirstUpload; kind <= kReply; ++kind)
        for (unsigned abort_parent = 0; abort_parent <= 1; ++abort_parent)
            for (unsigned complete = 0; complete <= 1; ++complete)
            {
                checkCarrierLoss(kind, abort_parent, complete, kOnlyChild);
                checkCarrierLoss(kind, abort_parent, complete, kBlockedSibling);
                if (kind != kFirstUpload)
                    checkCarrierLoss(kind, abort_parent, complete, kPausedChild);
            }
}

static input_result_t returnDataDuringWrite(tunnel_t *wire, line_t *parent, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(parent, buf);
    sbuf_t *final   = pair->held_wire;
    pair->held_wire = NULL;
    tunnelPrevDownstreamPayload(wire, parent, final);
    tunnelCloseFrom(wire, parent);
    return kInputReady;
}

static void finalReplyInsidePump(void)
{
    pair_t f;
    setup(&f);
    stream_t *s = &f.streams[0];
    openApplication(s);
    settle();
    sendBytes(s, true, 3);
    settle();
    f.wire->fnPayloadD = holdFinalData;
    sendBytes(s, false, 11);
    twfRequire(f.held_wire && ! s->received_down, "reply missing before carrier handoff");
    /* A pump running from its own wake receives a reverse DATA callback
     * followed by Finish before its direct carrier write returns. */
    f.wire->fnPayloadU                  = returnDataDuringWrite;
    muxclient_lstate_t *child           = lineGetState(s->app, f.client);
    sbuf_t             *trigger         = bufferpoolGetSmallBuffer(f.env.pool);
    *sbufAppendSpaceInPlace(trigger, 1) = 0;
    muxCreditSend(child->parent->parent_state->credit, child->connection_id, trigger);
    settle();
    twfRequire(! f.held_wire && s->received_down == s->sent_down && ! lineIsAlive(s->app) &&
                   ! lineIsAlive(s->service) && ! lineIsAlive(f.parent),
               "carrier loss inside the pump overtook its reply");
    teardown();
}

static void crossedResetDuringDelivery(void)
{
    pair_t f;
    setupPair(&f, kMuxCredit, false, true);
    stream_t *s = &f.streams[0];
    openApplication(s);
    settle();
    sendBytes(s, true, 3);
    settle();
    checkStream(s);

    /* Split an actual post-Open DATA so both credit ledgers account for
     * exactly the same bytes. Only the prefix can reach the service. */
    f.wire->fnPayloadU = holdFinalData;
    sendBytes(s, true, 2);
    f.wire->fnPayloadU = wireUp;
    sbuf_t *prefix     = f.held_wire;
    twfRequire(prefix && sbufGetLength(prefix) == kMuxFrameLength + 2, "missing two-byte DATA");
    f.held_wire = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(f.held_wire, 1);
    sbufWrite(f.held_wire, sbufGetRawPtr(prefix) + kMuxFrameLength + 1, 1);
    sbufReduceLength(prefix, 1);
    tunnelNextUpstreamPayload(f.wire, f.parent, prefix);
    settle();
    twfRequire(! f.held_wire && s->received_up == 4 && s->sent_down == 1 && ! s->received_down,
               "reset lost its delivered prefix or forwarded canceled data");
    twfRequire(! lineIsAlive(s->service) && ! lineIsAlive(s->app), "reset retained an application or service");
    twfRequire(lineCanStartWork(f.parent, f.client) && lineCanStartWork(f.parent, f.server),
               "crossed reset corrupted parent credit");
    muxclient_lstate_t *carrier = lineGetState(f.parent, f.client);
    twfRequire(muxCreditCount(carrier->parent_state->credit) == 0, "reset did not settle the wire session");
    stream_t *sibling = &f.streams[1];
    sibling->on_est   = 7;
    openApplication(sibling);
    settle();
    twfRequire(f.parents == 1 && f.services == 2 && sibling->received_up == 7,
               "crossed reset prevented a sibling from using the same parent");
    checkStream(sibling);
    teardown();
}

static void scarceOpeningCredit(void)
{
    pair_t f;
    setup(&f);
    stream_t           *blocked = &f.streams[0], *waiting = &f.streams[1], *small = &f.streams[2];
    mux_credit_params_t offer;
    twfRequire(
        muxCreditGeometry(kSlots, kChildLimit, kParentLimit, bufferpoolGetLargeBufferPadding(f.env.pool), &offer) &&
            offer.child + (kSlots - 1) * offer.floor == offer.parent,
        "test requires a parent-limited window");

    blocked->pause_in_init = true;
    openApplication(blocked);
    settle();                                  // Exchange prefaces before suppressing server feedback.
    tunnelHoldPressure(f.wire, f.parent, false); // Withhold FlowPause and RELEASE.
    sendBytes(blocked, true, offer.child - 8);
    settle();
    twfRequire(blocked->service && blocked->received_up == 0, "the stalled child received DATA");
    openApplication(waiting);
    sendBytes(waiting, true, offer.floor + 9);
    settle();
    twfRequire(! waiting->service && appPaused(waiting), "Open escaped with only eight shared bytes free");
    openApplication(small);
    sendBytes(small, true, offer.floor);
    settle();
    twfRequire(small->service && f.services == 2, "large waiting Open starved a protected sibling");
    checkStream(small);

    f.opening = waiting;
    tunnelReleaseInput(f.sink, blocked->service, true);
    settle();
    checkStream(blocked);
    twfRequire(! waiting->service, "unpublished progress granted credit");
    tunnelReleaseInput(f.wire, f.parent, false);
    settle();
    twfRequire(waiting->service && ! appPaused(waiting) && f.services == 3,
               "waiting Open missed returned shared credit");
    checkStream(waiting);

    finishService(small);
    settle();
    twfRequire(! lineIsAlive(small->app), "DONE did not settle the completed sibling");
    stream_t *reuse       = &f.streams[3];
    reuse->on_est         = 1;
    reuse->on_init        = 43;
    reuse->finish_in_init = true;
    openApplication(reuse);
    settle();
    twfRequire(f.parents == 1 && f.services == 4 && ! lineIsAlive(reuse->app) &&
                   reuse->received_down == reuse->on_init && ! reuse->received_up,
               "slot reuse or synchronous reply and Finish in Init failed");
    teardown();
}

static void independentSenderWindows(void)
{
    pair_t f;
    setupPair(&f, kMuxCredit, true, false);
    stream_t *s = &f.streams[0];
    openApplication(s);
    settle();
    // Withhold the server's Release. An adaptive sender must still accept
    // a fixed peer's entire upload up to its advertised hard limit.
    tunnelHoldPressure(f.wire, f.parent, false);
    sendBytes(s, true, 5U << 20);
    settle();
    checkStream(s);
    twfRequire(! appPaused(s), "server imposed its local target on the fixed client");
    tunnelReleaseInput(f.wire, f.parent, false);
    settle();

    // Reverse the hold. The server stops at its initial target until the
    // first Release, then has enough room for a second uninterrupted burst.
    tunnelHoldPressure(f.wire, f.parent, true);
    sendBytes(s, false, 5U << 20);
    settle();
    twfRequire(s->received_down == (4U << 20) && servicePaused(s), "server ignored its adaptive target");
    tunnelReleaseInput(f.wire, f.parent, true);
    settle();
    checkStream(s);
    tunnelHoldPressure(f.wire, f.parent, true);
    sendBytes(s, false, 5U << 20);
    settle();
    checkStream(s);
    twfRequire(! servicePaused(s), "server failed to grow on a coalesced Release");
    tunnelReleaseInput(f.wire, f.parent, true);
    settle();
    teardown();
}

static void replaceParent(bool budgeted)
{
    pair_t f;
    setupPair(&f, kMuxCredit, false, budgeted);
    stream_t *old = &f.streams[0], *fresh = &f.streams[1];
    old->on_est = 29;
    openApplication(old);
    settle();
    twfRequire(old->service, "failed to attach the first service");
    tunnelHoldPressure(f.wire, f.parent, true);
    tunnelHoldPressure(f.source, old->app, false);
    sendBytes(old, false, 333);
    settle();
    twfRequire(! old->received_down, "paused destination unexpectedly received a payload");
    tunnelCloseFrom(f.wire, f.parent);
    twfRequire(! lineIsAlive(f.parent) && lineIsAlive(old->app), "detachment deferred parent loss or discarded input");
    twfRequireOwnedLineReclaimed(f.parent, "lost parent");
    f.parent = NULL;

    if (budgeted)
    {
        stream_t *early = &f.streams[2];
        openApplication(early);
        twfRequire(f.parents == 1 && ! lineIsAlive(early->app) && lineIsAlive(old->app),
                   "detached input lost its reservation or was evicted to open a parent");
        tunnelReleaseInput(f.source, old->app, false);
        settle();
        checkStream(old);
    }

    fresh->on_est  = 17;
    fresh->on_init = 31;
    openApplication(fresh);
    settle();
    twfRequire(f.parents == 2 && fresh->service, "replacement parent failed to create a fresh session");
    checkStream(fresh);
    if (! budgeted)
    {
        tunnelReleaseInput(f.source, old->app, false);
        settle();
        checkStream(old);
    }
    twfRequire(! lineIsAlive(old->app) && lineIsAlive(fresh->app), "detached close affected the replacement CID");
    teardown();
}

static void parentLossAndReplacement(void)
{
    replaceParent(false);
    replaceParent(true);
}

static input_result_t loseCarrierDuringWrite(tunnel_t *wire, line_t *parent, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(parent, buf);
    tunnelCloseFrom(wire, parent);
    twfRequire(! lineCanStartWork(parent, wire), "retired carrier admitted another write");
    // The active pump still owns the unsent suffix despite logical death.
    stream_t *early = &pair->streams[1];
    openApplication(early);
    twfRequire(! lineTunnelIsAttached(early->app, pair->client) && pair->parents == 1,
               "a second application entered an active carrier callback");
    return kInputReady;
}

static void reentrantBudgetRelease(void)
{
    pair_t f;
    setupPair(&f, kMuxCredit, false, true);
    openApplication(&f.streams[0]);
    settle();
    f.wire->fnPayloadU = loseCarrierDuringWrite;
    /* Start the pump at an idle boundary. The first handoff can take down
     * the carrier while this independent credit record still owns a suffix.
     * Starting from an application frame would queue the wire callback
     * until after the pump returned. */
    muxclient_lstate_t *child  = lineGetState(f.streams[0].app, f.client);
    sbuf_t             *staged = bufferpoolGetBestFit(f.env.pool, kMuxMaxDataFrameLength + 1U, 32);
    sbufSetLength(staged, kMuxMaxDataFrameLength + 1U);
    memoryZero(sbufGetMutablePtr(staged), sbufGetLength(staged));
    muxCreditSend(child->parent->parent_state->credit, child->connection_id, staged);
    twfRequire(! lineIsAlive(f.streams[1].app) && f.parents == 1, "reused staging capacity inside a carrier write");
    twfRequire(! lineIsAlive(f.parent) && ! lineIsAlive(f.streams[0].app), "inline parent loss left lines alive");
    twfRequireOwnedLineReclaimed(f.parent, "carrier lost inside a write");
    f.parent            = NULL;
    f.wire->fnPayloadU  = wireUp;
    f.streams[2].on_est = 19;
    openApplication(&f.streams[2]);
    settle();
    twfRequire(f.parents == 2 && f.streams[2].service, "pump cleanup failed to return the write reservation");
    checkStream(&f.streams[2]);
    teardown();
}

#if WW_HAVE_SPLICE
/* A resident prefix and an unmanaged private pipe exercise the same paths
 * even if the kernel refuses to provision the full-size managed inventory. */
static void sendSplice(stream_t *s, bool up)
{
    size_t *sent = up ? &s->sent_up : &s->sent_down;
    uint8_t bytes[4096];
    for (size_t i = 0; i < sizeof(bytes); ++i)
        bytes[i] = pattern(s, up, *sent + i);
    const size_t prefix = 3, body = sizeof(bytes) - prefix;
    sbuf_t      *buf = twfTrackAcquired(testSpliceSourceBuffer(32, body));
    twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], bytes + prefix, body) == (ssize_t) body,
               "could not populate the splice fixture");
    buf->capacity = buf->initial_headroom + body;
    sbufSetLength(buf, body);
    sbufByteCopy(sbufShiftLeft(buf, prefix), bytes, prefix);
    if (up && ! *sent)
        s->first_up = sizeof(bytes);
    *sent += sizeof(bytes);
    if (up)
        tunnelNextUpstreamPayload(pair->source, s->app, buf);
    else
        tunnelPrevDownstreamPayload(pair->sink, s->service, buf);
}

static void spliceAndStagedSuffix(void)
{
    pair_t f;
    setup(&f);
    stream_t *s = &f.streams[0];
    openApplication(s);
    sendSplice(s, true);
    settle();
    twfRequire(s->service != NULL, "splice opening failed");
    sendSplice(s, false);
    settle();
    checkStream(s);
    twfRequire(f.splice_writes == 2, "eligible direct writes unnecessarily materialized the private pipe");

    tunnelHoldPressure(f.wire, f.parent, false);
    tunnelHoldPressure(f.sink, s->service, true);
    sendSplice(s, true);  // FlowPause is still waiting, retain in server receive queue.
    sendSplice(s, false); // A blocked server write must stage the full logical range.
    settle();
    twfRequire(s->received_up < s->sent_up && s->received_down < s->sent_down,
               "blocked pipe data escaped the staging or receive queue");
    tunnelReleaseInput(f.sink, s->service, true);
    tunnelReleaseInput(f.wire, f.parent, false);
    settle();
    checkStream(s);
    teardown();
}
#endif

int main(void)
{
    TEST_RUN_CASE(nestedStartupAndClose);
    TEST_RUN_CASE(freshProducerAfterReply);
    TEST_RUN_CASE(batchedProducerWrites);
    TEST_RUN_CASE(creditStagingPressure);
    TEST_RUN_CASE(orderedReaderClose);
    TEST_RUN_CASE(crossedResetDuringDelivery);
    TEST_RUN_CASE(queuedFinalDataBeforeCarrierFinish);
    TEST_RUN_CASE(carrierLossDuringData);
    TEST_RUN_CASE(finalReplyInsidePump);
    TEST_RUN_CASE(scarceOpeningCredit);
    TEST_RUN_CASE(independentSenderWindows);
    TEST_RUN_CASE(parentLossAndReplacement);
    TEST_RUN_CASE(reentrantBudgetRelease);
#if WW_HAVE_SPLICE
    TEST_RUN_CASE(spliceAndStagedSuffix);
#endif
    return 0;
}
