/*
 * CTest: waterwall.fec_session_unit
 * A normal UDP line runs through FecClient -> capture -> FecServer. Replay
 * owned wire copies in either direction and step worker timers without sleeps.
 */
#include "FecClient/interface.h"
#include "FecServer/interface.h"
#include "wevent.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

enum
{
    kSource,
    kClient,
    kWire,
    kServer,
    kService,
    kNodes,
};

static struct
{
    node_t          nodes[kNodes];
    tunnel_t       *tunnels[kNodes];
    tunnel_chain_t *chain;
    line_t         *line;
    bool            reply, finish_on_wire, finish_on_plain;
    sbuf_t         *wire[32];
    unsigned        emitted, delivered, received[256], inits, owner_finishes, service_finishes;
    size_t          lengths[256];
    unsigned        timers;
} fixture;

static uint64_t clock_us = 100000000;

unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return clock_us;
}

static void advance(unsigned ms)
{
    clock_us += (uint64_t) ms * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    discard wloopProcessEvents(getWorkerLoop(0), 0);
}

static void serviceInit(tunnel_t *t, line_t *line)
{
    require(t == fixture.tunnels[kService] && lineIsAlive(line), "wrong service Init");
    ++fixture.inits;
}

static void serviceFinish(tunnel_t *t, line_t *line)
{
    require(t == fixture.tunnels[kService] && lineIsAlive(line), "wrong service Finish");
    ++fixture.service_finishes;
}

static void ownerFinish(tunnel_t *t, line_t *line)
{
    require(t == fixture.tunnels[kSource] && lineIsAlive(line), "wrong owner Finish");
    ++fixture.owner_finishes;
    lineDestroy(line);
}

static void capture(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    require(t == fixture.tunnels[kWire] && lineIsAlive(line), "wire output after close");
    require(fixture.emitted < ARRAY_SIZE(fixture.wire), "unexpected extra wire output");
    fixture.wire[fixture.emitted++] = buf;
    if (fixture.finish_on_wire)
        tunnelPrevDownStreamFinish(fixture.tunnels[kService], line);
}

static void plain(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    require(lineIsAlive(line) && t == fixture.tunnels[fixture.reply ? kSource : kService], "wrong delivery target");
    const uint8_t *bytes = sbufGetRawPtr(buf);
    const uint8_t  tag   = sbufGetLength(buf) ? bytes[0] : 0;
    require(sbufGetLength(buf) == fixture.lengths[tag], "datagram length changed");
    for (size_t i = 0; i < sbufGetLength(buf); ++i)
        require(bytes[i] == (uint8_t) (tag + i), "datagram contents changed");
    ++fixture.received[tag];
    ++fixture.delivered;
    lineReuseBuffer(line, buf);
    if (fixture.finish_on_plain)
        tunnelPrevDownStreamFinish(fixture.tunnels[kService], line);
}

static line_t *openLine(void)
{
    line_t *line = lineCreateForTunnel(fixture.tunnels[kSource], 0);
    lineRef(line); /* Observe logical death and cleared slots before releasing the allocation. */
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_UDP);
    const unsigned before = fixture.inits;
    tunnelNextUpStreamInit(fixture.tunnels[kSource], line);
    require(lineIsAlive(line) && fixture.inits == before + 1, "Init failed to reach the service exactly once");
    return line;
}

static void closeLine(line_t *line)
{
    if (lineIsAlive(line))
    {
        const unsigned before = fixture.service_finishes;
        tunnelNextUpStreamFinish(fixture.tunnels[kSource], line);
        require(lineIsAlive(line) && fixture.service_finishes == before + 1, "borrowed line closed or Finish lost");
        lineDestroy(line);
    }
    for (unsigned i = kClient; i <= kServer; i += 2)
    {
        tunnel_t      *t     = fixture.tunnels[i];
        const uint8_t *state = lineGetState(line, t);
        for (size_t j = 0; j < t->lstate_size; ++j)
            require(state[j] == 0, "FEC state survived Finish");
    }
    lineUnref(line);
}

static void setup(bool reply, const char *client, const char *server)
{
    memoryZero(&fixture, sizeof(fixture));
    fixture.reply           = reply;
    fixture.timers          = wloopNTimers(getWorkerLoop(0));
    fixture.nodes[kSource]  = (node_t) {.type = stringDuplicate("Source"), .flags = kNodeFlagChainHead};
    fixture.nodes[kClient]  = nodeFecClientGet();
    fixture.nodes[kWire]    = (node_t) {.type = stringDuplicate("Wire")};
    fixture.nodes[kServer]  = nodeFecServerGet();
    fixture.nodes[kService] = (node_t) {.type = stringDuplicate("Service"), .flags = kNodeFlagChainEnd};
    fixture.chain           = tunnelchainCreate(1);
    uint32_t offset         = 0;
    for (unsigned i = 0; i < kNodes; ++i)
    {
        node_t *node = &fixture.nodes[i];
        if (i == kClient || i == kServer)
        {
            node->node_settings_json = cJSON_Parse(i == kClient ? client : server);
            require(node->node_settings_json != NULL, "invalid fixture JSON");
            fixture.tunnels[i] = node->createHandle(node);
        }
        else
            fixture.tunnels[i] = tunnelCreate(node, 0, 0);
        tunnel_t *t = fixture.tunnels[i];
        require(t != NULL, "paired constructor failed");
        if (i != 0)
            tunnelBind(fixture.tunnels[i - 1], t);
        tunnelchainInsert(fixture.chain, t);
        t->onIndex(t, i, &offset);
    }
    fixture.tunnels[kSource]->fnPayloadD = plain;
    fixture.tunnels[kSource]->fnFinD     = ownerFinish;
    fixture.tunnels[kWire]->fnPayloadU = fixture.tunnels[kWire]->fnPayloadD = capture;
    fixture.tunnels[kService]->fnInitU                                      = serviceInit;
    fixture.tunnels[kService]->fnFinU                                       = serviceFinish;
    fixture.tunnels[kService]->fnPayloadU                                   = plain;
    tunnelchainFinalize(fixture.chain);
    fixture.line = openLine();
}

static void teardown(void)
{
    if (fixture.line)
        closeLine(fixture.line);
    require(fixture.timers == wloopNTimers(getWorkerLoop(0)), "FEC timer survived line retirement");
    for (unsigned i = 0; i < fixture.emitted; ++i)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), fixture.wire[i]);
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    for (unsigned i = 0; i < kNodes; ++i)
    {
        tunnel_t *t = fixture.tunnels[i];
        t->onWorkerStop(t, 0, context);
        t->onDestroy(t, context);
    }
    tunnelchainDestroy(fixture.chain);
    for (unsigned i = 0; i < kNodes; ++i)
    {
        cJSON_Delete(fixture.nodes[i].node_settings_json);
        memoryFree(fixture.nodes[i].type);
    }
}

static void sendDatagram(line_t *line, uint8_t tag, size_t length)
{
    require(lineIsAlive(line), "fixture sent after Finish");
    fixture.lengths[tag] = length;
    sbuf_t *buf          = bufferpoolGetBestFit(lineGetBufferPool(line), max(length, (size_t) 1), 0);
    sbufSetLength(buf, length);
    for (size_t i = 0; i < length; ++i)
        sbufGetMutablePtr(buf)[i] = (uint8_t) (tag + i);
    if (fixture.reply)
        tunnelPrevDownStreamPayload(fixture.tunnels[kService], line, buf);
    else
        tunnelNextUpStreamPayload(fixture.tunnels[kSource], line, buf);
}

static sbuf_t *copyPacket(unsigned index)
{
    require(index < fixture.emitted, "missing captured datagram");
    const sbuf_t *saved  = fixture.wire[index];
    const size_t  length = sbufGetLength(saved);
    sbuf_t       *buf    = bufferpoolGetBestFit(getCurrentWorkerBufferPool(), length, 0);
    sbufSetLength(buf, length);
    memcpy(sbufGetMutablePtr(buf), sbufGetRawPtr(saved), length);
    return buf;
}

static void inject(line_t *line, sbuf_t *buf)
{
    require(lineIsAlive(line), "fixture replayed after Finish");
    if (fixture.reply)
        tunnelPrevDownStreamPayload(fixture.tunnels[kWire], line, buf);
    else
        tunnelNextUpStreamPayload(fixture.tunnels[kWire], line, buf);
}

static void replay(unsigned index)
{
    inject(fixture.line, copyPacket(index));
}

static void caseSettings(void)
{
    testCaseSet("FEC datagram metadata and strict JSON boundaries");
    static const char *invalid[] = {"{\"data-shards\":0}",
                                    "{\"data-shards\":1.0}",
                                    "{\"parity-shards\":true}",
                                    "{\"data-shards\":254,\"parity-shards\":2}",
                                    "{\"flush-interval-ms\":0}",
                                    "{\"receive-timeout-ms\":2147483648}",
                                    "{\"send-mtu\":59}",
                                    "{\"send-mtu\":65536}",
                                    "{\"send-mtu\":\"1500\"}"};
    node_t             nodes[]   = {nodeFecClientGet(), nodeFecServerGet()};
    for (size_t i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        node_t *node = &nodes[i];
        require(node->layer_group == kNodeLayer4 && node->layer_group_prev_node == kNodeLayer4Datagram &&
                    node->layer_group_next_node == kNodeLayer4Datagram && node->can_have_prev && node->can_have_next &&
                    (node->flags & kNodeFlagBlocksSplice) && node->required_padding_left == 0,
                "FEC must operate between ordinary datagram neighbors");
        for (size_t j = 0; j < ARRAY_SIZE(invalid); ++j)
        {
            node->node_settings_json = cJSON_Parse(invalid[j]);
            require(node->node_settings_json && ! node->createHandle(node), invalid[j]);
            cJSON_Delete(node->node_settings_json);
        }
        memoryFree(node->type);
    }
}

static const char four_two[] = "{\"data-shards\":4,\"parity-shards\":2}";
static const char two_one[]  = "{\"data-shards\":2,\"parity-shards\":1}";

static void caseRecovery(bool reply)
{
    testCaseSet(reply ? "reply repair and deduplication" : "request repair and deduplication");
    setup(reply, four_two, four_two);
    sendDatagram(fixture.line, 1, 200);
    require(fixture.emitted == 1, "first datagram waited for a full block or Est");
    const uint8_t *header     = sbufGetRawPtr(fixture.wire[0]);
    const uint8_t  expected[] = {4, 2, 0, 0, 0, 202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 200};
    require(sbufGetLength(fixture.wire[0]) == 232 && ! memcmp(header, "WWF1", 4) &&
                ! memcmp(header + 16, expected, sizeof(expected)),
            "wire geometry or byte order changed");
    replay(0);
    require(fixture.received[1] == 1, "receiver buffered direct data until block completion");
    sendDatagram(fixture.line, 0, 0);
    sendDatagram(fixture.line, 3, 10);
    sendDatagram(fixture.line, 4, 1440);
    require(fixture.emitted == 6 && sbufGetLength(fixture.wire[5]) == 1472, "wrong parity count or MTU");
    replay(5);
    replay(5);
    replay(2);
    require(fixture.delivered == 2 && fixture.received[3] == 1, "a duplicate parity counted twice");
    replay(4);
    require(fixture.delivered == 4 && fixture.received[0] == 1 && fixture.received[4] == 1,
            "two missing datagrams were not reconstructed, including the empty one");
    for (unsigned i = 0; i < 6; ++i)
        replay(i);
    require(fixture.delivered == 4, "late originals or parity replayed completed data");
    teardown();
}

static void casePartialBlock(bool reply)
{
    testCaseSet("partial parity uses the first arrival deadline and proportional shard count");
    setup(reply, "{}", "{}");
    sendDatagram(fixture.line, 1, 1);
    advance(19);
    sendDatagram(fixture.line, 2, 100);
    sendDatagram(fixture.line, 3, 20);
    require(fixture.emitted == 3, "partial parity fired early");
    advance(1);
    require(fixture.emitted == 4, "later datagrams postponed the deadline or excess parity was emitted");
    const uint8_t expected[] = {10, 2, 3, 10};
    require(sbufGetLength(fixture.wire[3]) == 132 &&
                ! memcmp(sbufGetRawPtr(fixture.wire[3]) + 16, expected, sizeof(expected)),
            "wrong partial geometry");
    replay(3);
    replay(2);
    replay(0);
    require(fixture.delivered == 3 && fixture.received[2] == 1, "parity-first partial repair failed");
    sbuf_t *outside                = copyPacket(0);
    sbufGetMutablePtr(outside)[19] = 3; /* The announced block only has indices 0..2. */
    inject(fixture.line, outside);
    require(fixture.delivered == 3, "closed block admitted an original outside its announced size");
    sendDatagram(fixture.line, 4, 13);
    advance(20);
    require(fixture.emitted == 6, "new block did not restart its timer");
    replay(5);
    replay(4);
    require(fixture.delivered == 4 && fixture.received[4] == 1, "singleton repair lost or duplicated data");

    /* Parity announces the final size even if the whole shortened block arrived. */
    sendDatagram(fixture.line, 5, 1);
    sendDatagram(fixture.line, 6, 8);
    advance(20);
    replay(6);
    replay(7);
    require(wloopNTimers(getWorkerLoop(0)) > fixture.timers, "open receiver block has no expiry");
    replay(8);
    require(fixture.delivered == 6 && wloopNTimers(getWorkerLoop(0)) == fixture.timers,
            "lossless shortened block retained a timer after parity");
    teardown();
}

static void caseExpiry(void)
{
    testCaseSet("expired blocks no longer repair missing packets but still admit unseen originals once");
    setup(false, two_one, two_one);
    sendDatagram(fixture.line, 1, 1);
    sendDatagram(fixture.line, 2, 7);
    replay(0);
    advance(999);
    replay(0);
    advance(1);
    replay(2);
    require(fixture.delivered == 1, "duplicate refreshed the deadline or expired shard repaired data");
    replay(1);
    replay(1);
    require(fixture.delivered == 2 && fixture.received[2] == 1, "late original was lost or replayed");
    teardown();
}

static void caseBusyTurn(void)
{
    testCaseSet("send and receive deadlines during a busy worker turn");
    setup(false, four_two, four_two);

    /* Simulate work inside the turn without refreshing the loop clock or dispatching timers. */
    clock_us += 25000;
    sendDatagram(fixture.line, 1, 1);
    sendDatagram(fixture.line, 2, 7);
    require(fixture.emitted == 2, "time before the first datagram shortened its flush interval");

    clock_us += 20000;
    sendDatagram(fixture.line, 3, 5);
    require(fixture.emitted == 4 && sbufGetRawPtr(fixture.wire[2])[18] == 2 && sbufGetRawPtr(fixture.wire[3])[19] == 0,
            "a datagram at the flush deadline joined the previous block");

    replay(0);
    clock_us += 1000000;
    replay(2);
    require(fixture.delivered == 1, "parity at the receive deadline repaired an expired block");
    replay(1);
    require(fixture.delivered == 2 && fixture.received[2] == 1, "expiry suppressed a late original");
    teardown();
}

static void caseRestart(void)
{
    testCaseSet("sender restart on a surviving receiver line retires the previous sender ID");
    setup(false, two_one, two_one);
    sendDatagram(fixture.line, 1, 12);
    sendDatagram(fixture.line, 2, 18);
    replay(0);
    line_t *fresh = openLine();
    sendDatagram(fresh, 3, 19);
    sendDatagram(fresh, 4, 10);
    require(fixture.emitted == 6 && memcmp(sbufGetRawPtr(fixture.wire[0]) + 4, sbufGetRawPtr(fixture.wire[3]) + 4, 8),
            "different lines reused sender identity");
    replay(3);
    replay(1);
    replay(2);
    replay(5);
    require(fixture.delivered == 3 && fixture.received[1] == 1 && fixture.received[3] == 1 && fixture.received[4] == 1,
            "old sender packets contaminated the new block");
    closeLine(fresh);
    teardown();
}

static void caseRestartReplies(void)
{
    testCaseSet("restarting a client retires pending reverse parity and rejects stale replies");
    setup(false, two_one, two_one);
    sendDatagram(fixture.line, 1, 7);
    sendDatagram(fixture.line, 2, 8);
    replay(0);
    replay(1);

    /* Capture two originals and parity for the old client. Leave another reply pending. */
    fixture.reply = true;
    sendDatagram(fixture.line, 3, 10);
    sendDatagram(fixture.line, 4, 11);
    sendDatagram(fixture.line, 5, 12);
    require(fixture.emitted == 7 &&
                ! memcmp(sbufGetRawPtr(fixture.wire[3]) + 22, sbufGetRawPtr(fixture.wire[0]) + 4, 8),
            "old reply was not addressed to the request sender");

    /* A fresh client now talks to the same server line. */
    fixture.reply = false;
    line_t *fresh = openLine();
    sendDatagram(fresh, 6, 9);
    sendDatagram(fresh, 7, 10);
    replay(7);
    replay(8);
    advance(20);
    require(fixture.emitted == 10 && fixture.delivered == 4, "server sent old parity after a client restart");

    fixture.reply = true;
    for (unsigned i = 3; i <= 6; ++i)
        inject(fresh, copyPacket(i));
    require(fixture.delivered == 4, "stale original or parity reached the fresh client");
    sendDatagram(fixture.line, 8, 11);
    sendDatagram(fixture.line, 9, 12);
    require(fixture.emitted == 13 &&
                ! memcmp(sbufGetRawPtr(fixture.wire[12]) + 22, sbufGetRawPtr(fixture.wire[7]) + 4, 8),
            "fresh parity was not addressed to the new client");
    inject(fresh, copyPacket(12));
    inject(fresh, copyPacket(10));
    inject(fresh, copyPacket(5));
    require(fixture.delivered == 6 && fixture.received[8] == 1 && fixture.received[9] == 1,
            "fresh client did not repair the missing reply exactly once");
    closeLine(fresh);
    teardown();
}

static void replayBlock(unsigned index, uint32_t number)
{
    sbuf_t  *buf   = copyPacket(index);
    uint8_t *block = sbufGetMutablePtr(buf) + 12;
    for (unsigned i = 0; i < 4; ++i)
        block[i] = (uint8_t) (number >> (24 - 8 * i));
    inject(fixture.line, buf);
}

static void caseBlockWindow(void)
{
    testCaseSet("receive repair storage and duplicate history remain bounded through 32-bit wrap");
    setup(false, two_one, two_one);
    sendDatagram(fixture.line, 1, 5);
    sendDatagram(fixture.line, 2, 7);
    replayBlock(0, UINT32_MAX);
    replayBlock(0, 0);
    replayBlock(2, UINT32_MAX);
    replayBlock(1, UINT32_MAX);
    require(fixture.delivered == 3 && fixture.received[2] == 1, "late repair failed across wrap");

    /* Force eviction even on a large profile. Block zero remains inside the replay window. */
    for (unsigned i = 1; i <= 8; ++i)
        replayBlock(0, i);
    replayBlock(2, 0);
    require(fixture.delivered == 11, "evicted block unexpectedly reopened for parity");
    replayBlock(1, 0);
    replayBlock(1, 0);
    require(fixture.delivered == 12, "eviction lost duplicate history or suppressed an unseen original");
    replayBlock(0, 65);
    replayBlock(1, 1);
    replayBlock(1, 2);
    require(fixture.delivered == 14, "64-block history boundary admitted stale data or dropped a recent original");
    teardown();
}

static void caseWireLimits(void)
{
    testCaseSet("oversize and invalid wire input do not interrupt a valid packet");
    setup(false, "{\"send-mtu\":72}", "{\"send-mtu\":60}");
    sendDatagram(fixture.line, 1, 13);
    require(! fixture.emitted && lineIsAlive(fixture.line), "oversize packet escaped or closed the line");
    sendDatagram(fixture.line, 2, 12);
    require(fixture.emitted == 1, "exact MTU boundary rejected");
    const unsigned offsets[] = {0, 16, 17, 18, 19, 20, 30};
    for (size_t i = 0; i < ARRAY_SIZE(offsets); ++i)
    {
        sbuf_t *buf = copyPacket(0);
        sbufGetMutablePtr(buf)[offsets[i]] ^= 0x80;
        inject(fixture.line, buf);
    }
    sbuf_t *short_packet = copyPacket(0);
    sbufSetLength(short_packet, 12);
    inject(fixture.line, short_packet);
    require(fixture.delivered == 0, "malformed or mismatched packet reached the application");
    replay(0);
    require(fixture.received[2] == 1, "invalid input consumed shard identity or local send MTU limited reception");
    advance(20);
    sbuf_t *bad_repair = copyPacket(1);
    sbufGetMutablePtr(bad_repair)[4] ^= 1;  /* Different sender. */
    sbufGetMutablePtr(bad_repair)[31] ^= 1; /* Bad length inside the singleton row. */
    inject(fixture.line, bad_repair);
    sendDatagram(fixture.line, 3, 5);
    replay(2);
    require(fixture.received[3] == 1, "invalid singleton repair retired the active sender");
    teardown();
}

static void caseReentrantFinish(void)
{
    testCaseSet("timer handoff closes the line while more parity remains");
    setup(false, four_two, four_two);
    for (uint8_t i = 1; i <= 3; ++i)
        sendDatagram(fixture.line, i, 9);
    fixture.finish_on_wire = true;
    advance(20);
    require(! lineIsAlive(fixture.line) && fixture.owner_finishes == 1 && ! fixture.service_finishes &&
                fixture.emitted == 4,
            "timer continued sending after synchronous owner Finish");
    teardown();

    testCaseSet("first recovered payload closes the line while more decoded packets remain");
    setup(false, four_two, four_two);
    for (uint8_t i = 1; i <= 4; ++i)
        sendDatagram(fixture.line, i, 5);
    replay(0);
    replay(1);
    replay(4);
    fixture.finish_on_plain = true;
    replay(5);
    require(! lineIsAlive(fixture.line) && fixture.owner_finishes == 1 && ! fixture.service_finishes &&
                fixture.delivered == 3,
            "decoder continued forwarding after synchronous owner Finish");
    teardown();
}

static void caseStop(void)
{
    testCaseSet("owner Finish cancels an outstanding partial block");
    setup(false, "{}", "{}");
    sendDatagram(fixture.line, 1, 12);
    closeLine(fixture.line);
    fixture.line = NULL;
    advance(30);
    require(fixture.emitted == 1 && ! fixture.owner_finishes, "Finish reflected or left pending parity");
    teardown();

    testCaseSet("worker quiescence detaches timer roots before owner drain");
    setup(true, "{}", "{}");
    sendDatagram(fixture.line, 1, 12);
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    for (unsigned i = kClient; i <= kServer; i += 2)
    {
        tunnel_t *t = fixture.tunnels[i];
        t->onQuiesceRequest(t, context);
        t->onWorkerQuiesce(t, 0, context);
    }
    advance(30);
    require(fixture.emitted == 1 && lineIsAlive(fixture.line) && fixture.timers == wloopNTimers(getWorkerLoop(0)),
            "quiescence emitted parity, destroyed a borrowed line or retained a timer");
    teardown();
}

int main(void)
{
    testCaseSet("FEC worker setup");
    static char            off[]        = "OFF";
    ww_construction_data_t init         = {.workers_count = 1, .ram_profile = 4, .mtu_size = 1500};
    init.internal_logger_data.log_level = off;
    init.core_logger_data.log_level     = off;
    init.network_logger_data.log_level  = off;
    init.dns_logger_data.log_level      = off;
    require(wwStartupSucceeded(createGlobalState(init)), "worker startup failed");
    atomicStoreExplicit(&getWorkerLoop(0)->status, WLOOP_STATUS_RUNNING, memory_order_release);
    atomicStoreExplicit(&GSTATE.workers_run_flag, true, memory_order_release);
    caseSettings();
    caseRecovery(false);
    caseRecovery(true);
    casePartialBlock(false);
    casePartialBlock(true);
    caseExpiry();
    caseBusyTurn();
    caseRestart();
    caseRestartReplies();
    caseBlockWindow();
    caseWireLimits();
    caseReentrantFinish();
    caseStop();
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    require(workerInstallApplicationQuiesceRequest(getWorker(0), context) != kWorkerQuiesceRequestUnavailable,
            "worker quiescence failed");
    workerPerformQuiesce(getWorker(0), context);
    require(workerRequestDrain(getWorker(0)), "worker drain refused");
    workerPerformDrain(getWorker(0), context);
    require(workerRequestTeardown(getWorker(0)), "worker teardown refused");
    workerPerformTeardown(getWorker(0));
    destroyGlobalState();
    return 0;
}
