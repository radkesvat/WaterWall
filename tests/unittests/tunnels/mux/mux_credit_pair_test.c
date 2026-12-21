/*
 * Real MuxClient and MuxServer sharing one managed carrier. The source owns
 * each application line, the client owns the parent and the server owns each
 * service line. Observation references preserve allocations for death checks.
 * CTest: waterwall.mux_credit_pair_unit
 */
#include "MuxClient/interface.h"
#include "MuxClient/structure.h"
#include "MuxCommon/credit/ledger.h"
#include "MuxCommon/mux_wire.h"
#include "MuxServer/interface.h"
#include "wloop_internal.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/splice_source.h"

enum
{
    kSlots       = 3,
    kChildLimit  = 8U << 20,
    kParentLimit = 4U << 20,
};

typedef struct stream_s
{
    line_t *app, *service;
    size_t  sent_up, sent_down, received_up, received_down;
    size_t  first_up, on_est, on_init, on_pause, on_resume;
    bool    pause_in_init, finish_in_init, app_paused, service_paused;
} stream_t;

typedef struct pair_s
{
    twf_worker_env_t env;
    node_t           nodes[5];
    tunnel_chain_t  *chain;
    tunnel_t        *source, *client, *wire, *server, *sink;
    line_t          *parent;
    sbuf_t          *held_wire;
    stream_t         streams[kSlots + 1], *opening;
    unsigned         parents, services, up_writes, down_writes, splice_writes;
    bool             pause_start, pause_write;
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
        tunnelNextUpStreamPayload(pair->source, s->app, buf);
    else
        tunnelPrevDownStreamPayload(pair->sink, s->service, buf);
}

static void consume(tunnel_t *endpoint, line_t *line, sbuf_t *buf)
{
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
        tunnelPrevDownStreamPayload(pair->sink, s->service, reply);
        tunnelUpStreamPayload(pair->wire, pair->parent, suffix);
        twfRequire(linePendingDispatchCount(line) && linePendingDispatchCount(pair->parent),
                   "crossed reply and carrier suffix did not queue");
    }
}

static void applicationEst(tunnel_t *source, line_t *line)
{
    discard   source;
    stream_t *s = lookup(line);
    if (s->on_est)
        sendBytes(s, true, s->on_est);
}

static void pauseProducer(tunnel_t *endpoint, line_t *line)
{
    stream_t *s      = lookup(line);
    bool     *paused = endpoint == pair->source ? &s->app_paused : &s->service_paused;
    twfRequire(! *paused, "repeated Pause while another hold was active");
    *paused = true;
    if (s->on_pause && endpoint == pair->source)
    {
        const size_t n = s->on_pause;
        s->on_pause    = 0;
        sendBytes(s, true, n);
    }
}

static void resumeProducer(tunnel_t *endpoint, line_t *line)
{
    stream_t *s      = lookup(line);
    bool     *paused = endpoint == pair->source ? &s->app_paused : &s->service_paused;
    twfRequire(*paused, "Resume without a matching Pause");
    *paused = false;
    if (s->on_resume && endpoint == pair->source)
    {
        const size_t n = s->on_resume;
        s->on_resume   = 0;
        sendBytes(s, true, n);
    }
}

static void applicationFinish(tunnel_t *source, line_t *line)
{
    discard source;
    twfRequire(lookup(line)->app == line, "Finish did not reach the application owner");
    twfRequireLineStateZeroed(line, pair->client, "application state survived owner-facing Finish");
}

static void finishService(stream_t *s)
{
    tunnelCloseFrom(pair->sink, s->service, NULL);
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
        tunnelPrevDownStreamPause(sink, line);
    if (lineIsAlive(line) && s->on_init)
        sendBytes(s, false, s->on_init);
    if (lineIsAlive(line) && s->finish_in_init)
        tunnelCloseFrom(sink, line, NULL);
}

static void serviceFinish(tunnel_t *sink, line_t *line)
{
    discard sink;
    twfRequire(lookup(line)->service == line, "service Finish targeted the wrong line");
    twfRequireLineStateZeroed(line, pair->server, "service remained attached across Finish");
}

static void wireInit(tunnel_t *wire, line_t *line)
{
    twfRequire(pair->parent == NULL, "opened an unexpected second carrier");
    pair->parent = line;
    ++pair->parents;
    lineRef(line);
    tunnelNextUpStreamInit(wire, line);
    if (lineIsAlive(line) && pair->pause_start)
        tunnelPrevDownStreamPause(wire, line);
}

static void wireUp(tunnel_t *wire, line_t *line, sbuf_t *buf)
{
    ++pair->up_writes;
    pair->splice_writes += sbufIsSplice(buf);
    if (pair->pause_write)
    {
        pair->pause_write = false;
        tunnelPrevDownStreamPause(wire, line);
    }
    tunnelNextUpStreamPayload(wire, line, buf);
}

static void wireDown(tunnel_t *wire, line_t *line, sbuf_t *buf)
{
    ++pair->down_writes;
    pair->splice_writes += sbufIsSplice(buf);
    tunnelPrevDownStreamPayload(wire, line, buf);
}

static void setupPair(pair_t *f, bool adaptive_server, bool one_parent_budget)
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
        cJSON_AddNumberToObject(settings, "wire-version", 2);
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
    f->source->fnEstD     = applicationEst;
    f->source->fnPayloadD = consume;
    f->source->fnPauseD   = pauseProducer;
    f->source->fnResumeD  = resumeProducer;
    f->source->fnFinD     = applicationFinish;
    f->wire->fnInitU      = wireInit;
    f->wire->fnPayloadU   = wireUp;
    f->wire->fnPayloadD   = wireDown;
    f->sink->fnInitU      = serviceInit;
    f->sink->fnPayloadU   = consume;
    f->sink->fnPauseU     = pauseProducer;
    f->sink->fnResumeU    = resumeProducer;
    f->sink->fnFinU       = serviceFinish;

    tunnel_t *nodes[] = {f->source, f->client, f->wire, f->server, f->sink};
    f->chain          = tunnelchainCreate(1);
    uint32_t offset   = 0;
    for (uint16_t i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        if (i)
            tunnelBind(nodes[i - 1], nodes[i]);
        tunnelchainInsert(f->chain, nodes[i]);
        nodes[i]->onIndex(nodes[i], i, &offset);
    }
    tunnelchainFinalize(f->chain);
    f->client->onPrepare(f->client);
    f->server->onPrepare(f->server);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "pair geometry rejected at prepare");
}

static void setup(pair_t *f)
{
    setupPair(f, false, false);
}

static void openApplication(stream_t *s)
{
    pair->opening = s;
    s->app        = twfObservedLine(pair->source);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(s->app), IP_PROTO_TCP);
    tunnelNextUpStreamInit(pair->source, s->app);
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
    pair->client->onWorkerQuiesce(pair->client, 0, context);
    pair->server->onWorkerQuiesce(pair->server, 0, context);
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
    twfRequire(wloopNTimers(pair->env.loop) == 0, "Mux retained a worker timer");
    pair->server->onDestroy(pair->server, context);
    pair->client->onDestroy(pair->client, context);
    tunnelDestroy(pair->source);
    tunnelDestroy(pair->wire);
    tunnelDestroy(pair->sink);
    tunnelchainDestroy(pair->chain);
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
    s->on_pause   = 31;
    s->on_resume  = 43;
    openApplication(s);
    twfRequire(s->app_paused && ! s->on_pause && ! s->service && ! f.up_writes && ! f.down_writes,
               "paused startup failed to retain the Est payload and nested late bytes");
    tunnelPrevDownStreamResume(f.wire, f.parent);
    settle();
    twfRequire(s->service && ! s->app_paused && ! s->on_resume, "preface did not release the startup hold");
    checkStream(s);

    tunnelPrevDownStreamPause(f.sink, s->service);
    tunnelNextUpStreamPause(f.source, s->app);
    settle();
    twfRequire(s->app_paused && s->service_paused, "both directions must honor FlowPause independently");
    sendBytes(s, true, 255);
    sendBytes(s, false, 309);
    twfRequire(s->received_up < s->sent_up && s->received_down < s->sent_down, "traffic bypassed a peer hold");
    tunnelPrevDownStreamResume(f.sink, s->service);
    settle();
    twfRequire(! s->app_paused && s->service_paused && s->sent_up == s->received_up,
               "one Resume cleared both independent directions");
    tunnelNextUpStreamResume(f.source, s->app);
    settle();
    checkStream(s);

    tunnelNextUpStreamPause(f.wire, f.parent);
    const unsigned before = f.down_writes;
    sendBytes(s, false, kMuxMaxDataFrameLength + 51);
    finishService(s);
    twfRequire(f.down_writes == before && lineIsAlive(s->app), "service close bypassed carrier Pause");
    tunnelNextUpStreamResume(f.wire, f.parent);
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
        twfRequire(! s->app_paused && f.up_writes > before, "fresh producer stalled behind a delivered reply");
    }
    settle();
    checkStream(s);
    f.pause_write = true;
    sendBytes(s, true, 7);
    settle();
    twfRequire(s->app_paused, "queued transport Pause missed its writer");
    tunnelPrevDownStreamResume(f.wire, f.parent);
    settle();
    twfRequire(! s->app_paused, "transport Resume stranded an empty writer");
    checkStream(s);
    teardown();
}

static void freshProducerAfterReply(void)
{
    checkFreshProducer(false);
    checkFreshProducer(true);
}

static void holdFinalData(tunnel_t *wire, line_t *line, sbuf_t *buf)
{
    twfRequire(wire == pair->wire && line == pair->parent && ! pair->held_wire && ! sbufIsSplice(buf) &&
                   sbufGetLength(buf) > kMuxFrameLength && sbufGetRawPtr(buf)[3] == kMuxFlagData,
               "expected one final encoded DATA frame");
    pair->held_wire = buf;
}

static void closeAfterFinalData(tunnel_t *wire, line_t *line)
{
    /* A reverse callback hands off the last accepted bytes and then
     * loses its socket. Both forward events must enter the worker FIFO. */
    sbuf_t *buf     = pair->held_wire;
    pair->held_wire = NULL;
    tunnelNextUpStreamPayload(wire, line, buf);
    twfRequire(linePendingDispatchCount(line) != 0, "last DATA was not queued");
    tunnelCloseFrom(wire, line, NULL);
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
    f.wire->fnPauseD     = closeAfterFinalData;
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
    tunnelPrevDownStreamPause(f.server, f.parent);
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

static void returnDataDuringWrite(tunnel_t *wire, line_t *parent, sbuf_t *buf)
{
    lineReuseBuffer(parent, buf);
    sbuf_t *final   = pair->held_wire;
    pair->held_wire = NULL;
    tunnelPrevDownStreamPayload(wire, parent, final);
    tunnelCloseFrom(wire, parent, NULL);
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
    setupPair(&f, false, true);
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
    tunnelNextUpStreamPayload(f.wire, f.parent, prefix);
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
    tunnelNextUpStreamPause(f.wire, f.parent); // Withhold FlowPause and RELEASE.
    sendBytes(blocked, true, offer.child - 8);
    settle();
    twfRequire(blocked->service && blocked->received_up == 0, "the stalled child received DATA");
    openApplication(waiting);
    sendBytes(waiting, true, offer.floor + 9);
    settle();
    twfRequire(! waiting->service && waiting->app_paused, "Open escaped with only eight shared bytes free");
    openApplication(small);
    sendBytes(small, true, offer.floor);
    settle();
    twfRequire(small->service && f.services == 2, "large waiting Open starved a protected sibling");
    checkStream(small);

    f.opening = waiting;
    tunnelPrevDownStreamResume(f.sink, blocked->service);
    settle();
    checkStream(blocked);
    twfRequire(! waiting->service, "unpublished progress granted credit");
    tunnelNextUpStreamResume(f.wire, f.parent);
    settle();
    twfRequire(waiting->service && ! waiting->app_paused && f.services == 3,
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
    setupPair(&f, true, false);
    stream_t *s = &f.streams[0];
    openApplication(s);
    settle();
    // Withhold the server's Release. An adaptive sender must still accept
    // a fixed peer's entire upload up to its advertised hard limit.
    tunnelNextUpStreamPause(f.wire, f.parent);
    sendBytes(s, true, 5U << 20);
    settle();
    checkStream(s);
    twfRequire(! s->app_paused, "server imposed its local target on the fixed client");
    tunnelNextUpStreamResume(f.wire, f.parent);
    settle();

    // Reverse the hold. The server stops at its initial target until the
    // first Release, then has enough room for a second uninterrupted burst.
    tunnelPrevDownStreamPause(f.wire, f.parent);
    sendBytes(s, false, 5U << 20);
    settle();
    twfRequire(s->received_down == (4U << 20) && s->service_paused, "server ignored its adaptive target");
    tunnelPrevDownStreamResume(f.wire, f.parent);
    settle();
    checkStream(s);
    tunnelPrevDownStreamPause(f.wire, f.parent);
    sendBytes(s, false, 5U << 20);
    settle();
    checkStream(s);
    twfRequire(! s->service_paused, "server failed to grow on a coalesced Release");
    tunnelPrevDownStreamResume(f.wire, f.parent);
    settle();
    teardown();
}

static void replaceParent(bool budgeted)
{
    pair_t f;
    setupPair(&f, false, budgeted);
    stream_t *old = &f.streams[0], *fresh = &f.streams[1];
    old->on_est = 29;
    openApplication(old);
    settle();
    twfRequire(old->service, "failed to attach the first service");
    tunnelPrevDownStreamPause(f.wire, f.parent);
    tunnelNextUpStreamPause(f.source, old->app);
    sendBytes(old, false, 333);
    settle();
    twfRequire(! old->received_down, "paused destination unexpectedly received a payload");
    tunnelCloseFrom(f.wire, f.parent, NULL);
    twfRequire(! lineIsAlive(f.parent) && lineIsAlive(old->app), "detachment deferred parent loss or discarded input");
    twfRequireOwnedLineReclaimed(f.parent, "lost parent");
    f.parent = NULL;

    if (budgeted)
    {
        stream_t *early = &f.streams[2];
        openApplication(early);
        twfRequire(f.parents == 1 && ! lineIsAlive(early->app) && lineIsAlive(old->app),
                   "detached input lost its reservation or was evicted to open a parent");
        tunnelNextUpStreamResume(f.source, old->app);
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
        tunnelNextUpStreamResume(f.source, old->app);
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

static void loseCarrierDuringWrite(tunnel_t *wire, line_t *parent, sbuf_t *buf)
{
    lineReuseBuffer(parent, buf);
    tunnelCloseFrom(wire, parent, NULL);
    twfRequire(! lineCanStartWork(parent, wire), "retired carrier admitted another write");
    // The active pump still owns the unsent suffix despite logical death.
    stream_t *early = &pair->streams[1];
    openApplication(early);
    twfRequire(! lineTunnelIsAttached(early->app, pair->client) && pair->parents == 1,
               "a second application entered an active carrier callback");
}

static void reentrantBudgetRelease(void)
{
    pair_t f;
    setupPair(&f, false, true);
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
        tunnelNextUpStreamPayload(pair->source, s->app, buf);
    else
        tunnelPrevDownStreamPayload(pair->sink, s->service, buf);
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

    tunnelNextUpStreamPause(f.wire, f.parent);
    tunnelPrevDownStreamPause(f.sink, s->service);
    sendSplice(s, true);  // FlowPause is still waiting, retain in server receive queue.
    sendSplice(s, false); // A blocked server write must stage the full logical range.
    settle();
    twfRequire(s->received_up < s->sent_up && s->received_down < s->sent_down,
               "blocked pipe data escaped the staging or receive queue");
    tunnelPrevDownStreamResume(f.sink, s->service);
    tunnelNextUpStreamResume(f.wire, f.parent);
    settle();
    checkStream(s);
    teardown();
}
#endif

int main(void)
{
    TEST_RUN_CASE(nestedStartupAndClose);
    TEST_RUN_CASE(freshProducerAfterReply);
    TEST_RUN_CASE(crossedResetDuringDelivery);
    TEST_RUN_CASE(queuedFinalDataBeforeCarrierFinish);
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
