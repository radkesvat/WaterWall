/*
 * CTest: waterwall.fec_session_unit
 * A normal UDP line runs through FecClient -> capture -> FecServer. Replay
 * owned wire copies in either direction and step worker timers without sleeps.
 */
#include "FecClient/interface.h"
#include "FecServer/interface.h"
#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "wevent.h"
#include "wloop_internal.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

enum
{
    kSource,
    kIngress,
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
    bool            reply, finish_on_wire, finish_on_plain, reject_server, tcp_carrier, expire_on_retry;
    sbuf_t         *wire[65];
    buffer_queue_t *staged;
    unsigned        emitted, delivered, received[256], inits, owner_finishes, service_finishes, owner_aborts;
    size_t          lengths[256];
    unsigned        timers, reactions, feedback;
} fixture;

/* Observe the real output queue so the budget cases can bind a tight
 * allowance while a held writer owns the first datagram. */
bool __real_bufferqueueTryPushBack(buffer_queue_t *queue, sbuf_t **buf);
bool __wrap_bufferqueueTryPushBack(buffer_queue_t *queue, sbuf_t **buf);
bool __wrap_bufferqueueTryPushBack(buffer_queue_t *queue, sbuf_t **buf)
{
    fixture.staged = queue;
    return __real_bufferqueueTryPushBack(queue, buf);
}

static uint64_t clock_us = 100000000;

unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    // WW clears the retry just before invoking its owner. Let the turn
    // enter on time, then expire the line at the writer's first check.
    if (fixture.expire_on_retry && ! tunnelRetryPending(fixture.tunnels[kClient], fixture.line, true))
    {
        fixture.expire_on_retry = false;
        clock_us                = twfCloseDeadlineMS(fixture.line) * 1000U;
    }
    return clock_us;
}

static void advance(unsigned ms)
{
    clock_us += (uint64_t) ms * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    discard wloopProcessEvents(getWorkerLoop(0), 0);
}

static void wireInit(tunnel_t *t, line_t *line)
{
    require(addresscontextGetTransportOffer(lineGetDestinationAddressContext(line)) == kAddressContextTransportUdp,
            "client did not select UDP before Init");
    if (fixture.reject_server)
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(t, line);
}

static void serviceInit(tunnel_t *t, line_t *line)
{
    require(t == fixture.tunnels[kService] && lineIsAlive(line), "wrong service Init");
    require(addresscontextGetTransportOffer(lineGetDestinationAddressContext(line)) == kAddressContextTransportUdp,
            "server did not commit UDP before Init");
    /* A datagram-to-stream adapter can select TCP for its next hop. */
    if (fixture.tcp_carrier)
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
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
}

static void ownerCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard t;
    discard line;
    if (reason == kLineCleanupAbort)
        ++fixture.owner_aborts;
}

static input_result_t serviceClose(tunnel_t *self, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    require(sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 'X', "unexpected service trigger");
    lineReuseBuffer(line, buf);
    tunnelCloseFrom(self, line);
    return kInputReady;
}

static input_result_t capture(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    require(t == fixture.tunnels[kWire] && lineIsAlive(line), "wire output after close");
    require(fixture.emitted < ARRAY_SIZE(fixture.wire), "unexpected extra wire output");
    require(fixture.reactions == (fixture.feedback ? fixture.feedback + 1 : 0),
            "independent parity overtook pending feedback");
    fixture.wire[fixture.emitted++] = buf;
    if (fixture.finish_on_wire)
    {
        sbuf_t *trigger = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
        sbufSetLength(trigger, 1);
        *sbufGetMutablePtr(trigger) = 'X';
        tunnelUpstreamPayload(fixture.tunnels[kService], line, trigger);
        require(! fixture.owner_finishes && lineRunnableEventCount(line) != 0,
                "reverse Finish interrupted the timer handoff");
    }
    return kInputReady;
}

static void checkPlain(tunnel_t *t, line_t *line, sbuf_t *buf)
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
        tunnelCloseFrom(t, line);
}

static input_result_t plain(tunnel_t *t, line_t *line, input_t *input)
{
    checkPlain(t, line, inputTake(input));
    return kInputReady;
}

static line_t *openLine(void)
{
    line_t *line = twfObservedLine(fixture.tunnels[kSource]);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), IP_PROTO_UDP);
    addresscontextDomainSetConstMem(lineGetDestinationAddressContext(line), "logical.example", 15);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    const unsigned before = fixture.inits;
    tunnelNextUpstreamInit(fixture.tunnels[kSource], line);
    require(lineIsAlive(line) && fixture.inits == before + 1, "Init failed to reach the service exactly once");
    return line;
}

static void closeLine(line_t *line)
{
    if (lineIsAlive(line))
    {
        const unsigned before = fixture.service_finishes;
        tunnelCloseFrom(fixture.tunnels[kSource], line);
        require(! lineIsAlive(line) && fixture.service_finishes == before + 1, "creator close lost service Finish");
    }
    twfReleaseObservedLine(line);
}

static void setupRoute(bool reply, const char *client, const char *server, bool ingress, bool tcp_carrier)
{
    memoryZero(&fixture, sizeof(fixture));
    fixture.reply           = reply;
    fixture.tcp_carrier     = tcp_carrier;
    fixture.timers          = twfComponentTimers(getWorkerLoop(0));
    fixture.nodes[kSource]  = (node_t) {.type = stringDuplicate("Source"), .flags = kNodeFlagChainHead};
    if (ingress)
        fixture.nodes[kIngress] = (node_t) {.type = stringDuplicate("Ingress")};
    fixture.nodes[kClient]  = nodeFecClientGet();
    fixture.nodes[kWire]    = (node_t) {.type = stringDuplicate("Wire")};
    fixture.nodes[kServer]  = nodeFecServerGet();
    fixture.nodes[kService] = (node_t) {.type = stringDuplicate("Service"), .flags = kNodeFlagChainEnd};
    tunnel_t *route[kNodes];
    uint16_t  count = 0;
    for (unsigned i = 0; i < kNodes; ++i)
    {
        if (i == kIngress && ! ingress)
            continue;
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
        if (count != 0)
            tunnelBind(route[count - 1], t);
        route[count++] = t;
    }
    fixture.tunnels[kWire]->fnInitU      = wireInit;
    fixture.tunnels[kSource]->fnPayloadD = plain;
    fixture.tunnels[kSource]->fnFinishD  = ownerFinish;
    fixture.tunnels[kSource]->onLineCleanup = ownerCleanup;
    fixture.tunnels[kWire]->fnPayloadU = fixture.tunnels[kWire]->fnPayloadD = capture;
    fixture.tunnels[kService]->fnInitU                                      = serviceInit;
    fixture.tunnels[kService]->fnFinishU                                    = serviceFinish;
    fixture.tunnels[kService]->fnPayloadU                                   = plain;
    fixture.chain                                                           = twfChainCreate(route, count, false);
    fixture.line  = openLine();
}

static void setup(bool reply, const char *client, const char *server)
{
    setupRoute(reply, client, server, false, false);
}

static void teardown(void)
{
    if (fixture.line)
        closeLine(fixture.line);
    // Full worker quiescence also stops the system load sampler.
    wloop_t *loop = getWorkerLoop(0);
    require((wloopIsQuiescing(loop) ? 0 : fixture.timers) == twfComponentTimers(loop),
            "FEC timer survived line retirement");
    for (unsigned i = 0; i < fixture.emitted; ++i)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), fixture.wire[i]);
    twfChainDestroy(fixture.chain);
    for (unsigned i = 0; i < kNodes; ++i)
    {
        tunnel_t *t = fixture.tunnels[i];
        if (t == NULL)
            continue;
        t->onDestroy(t, wwLifecycleProcessShutdown());
    }
    for (unsigned i = 0; i < kNodes; ++i)
    {
        if (fixture.nodes[i].type == NULL)
            continue;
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
        tunnelPrevDownstreamPayload(fixture.tunnels[kService], line, buf);
    else
        tunnelNextUpstreamPayload(fixture.tunnels[kSource], line, buf);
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
        tunnelPrevDownstreamPayload(fixture.tunnels[kWire], line, buf);
    else
        tunnelNextUpstreamPayload(fixture.tunnels[kWire], line, buf);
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
                    node->layer_group_next_node == kNodeLayer4Datagram && (node->flags & kNodeFlagBlocksSplice) &&
                    node->required_padding_left == 0,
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

static input_result_t captureReply(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    /* The second block's first original immediately recovers its missing peer.
     * The final singleton repair delivers one more original. */
    const uint8_t expected[] = {0, 1, 2, 3, 4};
    const uint8_t tag        = sbufGetLength(buf) ? sbufGetRawPtr(buf)[0] : 0;
    require(line == fixture.line && fixture.delivered < ARRAY_SIZE(expected) && tag == expected[fixture.delivered],
            "reordered, duplicated or misdirected FEC reply");
    checkPlain(owner, line, buf);
    return kInputReady;
}

static void caseReplyRecovery(void)
{
    testCaseSet("FEC replaces storage for reversed originals, empty replies and recovered rows");
    setup(true, two_one, two_one);
    fixture.tunnels[kSource]->fnPayloadD = captureReply;
    sendDatagram(fixture.line, 1, 1);
    sendDatagram(fixture.line, 0, 0);
    require(fixture.emitted == 3, "missing original or parity");
    replay(1);
    replay(0);
    sendDatagram(fixture.line, 2, 9);
    sendDatagram(fixture.line, 3, 5);
    replay(5);
    replay(3);
    sendDatagram(fixture.line, 4, 7);
    advance(20);
    require(fixture.emitted == 8, "timed repair lost a reply");
    replay(7);
    require(fixture.delivered == 5, "a direct or recovered reply was lost");
    teardown();
}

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
    require(twfComponentTimers(getWorkerLoop(0)) > fixture.timers, "open receiver block has no expiry");
    replay(8);
    require(fixture.delivered == 6 && twfComponentTimers(getWorkerLoop(0)) == fixture.timers,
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

static void caseFirstPeer(void)
{
    testCaseSet("first request retires unaddressed replies while first reply preserves pending requests");
    setup(true, two_one, two_one);
    line_t *line = fixture.line;
    sendDatagram(line, 1, 5); // The service speaks before the client.
    fixture.reply = false;
    sendDatagram(line, 2, 6);
    replay(1);

    fixture.reply = true;
    sendDatagram(line, 3, 7);
    require(fixture.emitted == 3 && sbufGetRawPtr(fixture.wire[2])[19] == 0 &&
                memcmp(sbufGetRawPtr(fixture.wire[0]) + 12, sbufGetRawPtr(fixture.wire[2]) + 12, 4) &&
                ! memcmp(sbufGetRawPtr(fixture.wire[1]) + 4, sbufGetRawPtr(fixture.wire[2]) + 22, 8),
            "first addressed reply continued the unaddressed block or used the wrong client ID");
    replay(0);
    replay(2);
    require(! fixture.received[1] && fixture.received[3] == 1,
            "client accepted a late unaddressed reply or lost its first reply");

    fixture.reply = false;
    sendDatagram(line, 4, 8);
    require(fixture.emitted == 5, "first reply discarded the partial request block");
    replay(4);
    require(fixture.received[2] == 1 && fixture.received[4] == 1, "request repair failed after the first reply");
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

static input_result_t restartWireReply(tunnel_t *wire, line_t *line, input_t *input)
{
    // Observe every server send on its original line, including a late
    // repair. Only the replayed copies on the new client line pass through.
    if (line == fixture.line)
        return capture(wire, line, input);
    inputForward(input);
    return kInputReady;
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
    // The old reply and its repair have already left the server. Keep
    // both in WW across the request that changes the server's peer.
    fixture.reply = true;
    twf_payload_gate_t gate = {0};
    tunnel_t          *wire = fixture.tunnels[kWire];
    wire->fnPayloadD        = restartWireReply;
    twfParkPayload(&gate, wire, fresh, false);
    tunnelDownstreamPayload(wire, fresh, copyPacket(3));
    tunnelDownstreamPayload(wire, fresh, copyPacket(5));
    require(lineQueuedPayloadCount(fresh, false) == 2, "stale reply did not wait on the wire");
    fixture.reply = false;
    replay(7);
    replay(8);
    advance(20);
    require(fixture.emitted == 10 && fixture.delivered == 4, "server sent old parity after a client restart");

    fixture.reply = true;
    twfReleasePayload(&gate);
    require(! tunnelPayloadPending(fresh, false) && fixture.delivered == 4,
            "queued parity recovered an old reply after the peer changed");
    inject(fresh, copyPacket(4));
    inject(fresh, copyPacket(6));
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

static void caseRefusal(void)
{
    testCaseSet("FEC rejects an incompatible transport before publishing the next leg");
    setup(false, two_one, two_one);
    for (unsigned i = 0; i < 2; ++i)
    {
        line_t *other         = twfObservedLine(fixture.tunnels[kSource]);
        fixture.reject_server = i != 0;
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(other), i ? IP_PROTO_UDP : IP_PROTO_TCP);
        tunnelNextUpstreamInit(fixture.tunnels[kSource], other);
        require(fixture.inits == 1 && fixture.owner_finishes == i + 1 && fixture.service_finishes == 0,
                "FEC transport refusal initialized or notified an unvisited receiver");
        twfReleaseObservedLine(other);
    }
    teardown();
}

static input_result_t captureQueued(tunnel_t *t, line_t *line, input_t *incoming)
{
    const unsigned i = fixture.emitted;
    require(line == fixture.line, "FEC output changed lines");
    discard capture(t, line, incoming);
    if (i == 0)
    {
        sendDatagram(line, 2, 12);
        require(fixture.emitted == 1, "nested input reentered the active datagram drain");
    }
    return kInputReady;
}

static void caseQueuedParity(bool reply, bool full, bool tcp_carrier)
{
    testCaseSet("FEC queues nested input behind the first original and sends parity last");
    const char *settings = full ? two_one : four_two;
    setupRoute(reply, settings, settings, false, tcp_carrier);
    fixture.tunnels[kWire]->fnPayloadU = fixture.tunnels[kWire]->fnPayloadD = captureQueued;
    address_context_t *destination = lineGetDestinationAddressContext(fixture.line);
    sendDatagram(fixture.line, 1, 13);
    require(fixture.emitted == (full ? 3U : 2U) && sbufGetRawPtr(fixture.wire[0])[32] == 1 &&
                sbufGetRawPtr(fixture.wire[1])[32] == 2,
            "wrong original order or parity timing");
    advance(20);
    require(fixture.emitted == 3 && sbufGetRawPtr(fixture.wire[2])[18] == 2 &&
                ! memcmp(sbufGetRawPtr(fixture.wire[0]) + 4, sbufGetRawPtr(fixture.wire[2]) + 4, 12) &&
                destination->domain_constant && ! strcmp(destination->domain, "logical.example"),
            "repair lost the encoder's sender or block, or changed the line destination");
    teardown();
}

/* Queue valid controls behind an occupied receiver to straddle the
 * worker quantum without changing pressure or the datagram budget. */
static void queueFeedback(tunnel_t *t, line_t *line)
{
    if (fixture.reactions == 0)
    {
        ++fixture.reactions;
        for (unsigned i = 0; i < fixture.feedback; ++i)
            tunnelDownstreamEst(t, line);
        require(fixture.reactions == 1, "feedback reentered the sender");
    }
    else
        ++fixture.reactions;
}

static bool sourcePaused(void)
{
    return tunnelConsumerPaused(fixture.tunnels[fixture.reply ? kService : kSource], fixture.line, ! fixture.reply);
}

static input_result_t captureGated(tunnel_t *t, line_t *line, input_t *input)
{
    discard capture(t, line, input);
    if (fixture.emitted == 2)
        tunnelHoldInput(t, line, ! fixture.reply);
    return kInputReady;
}

static void caseGatedParity(bool reply)
{
    testCaseSet("FEC keeps originals and parity in order through consecutive receiver holds");
    setupRoute(reply, two_one, two_one, false, true);
    tunnel_t *receiver   = fixture.tunnels[kWire];
    tunnel_t *encoder    = fixture.tunnels[reply ? kServer : kClient];
    line_t   *line       = fixture.line;
    receiver->fnPayloadU = receiver->fnPayloadD = captureGated;
    tunnelHoldInput(receiver, line, ! reply);
    sendDatagram(line, 1, 13);
    sendDatagram(line, 2, 12);
    require(! fixture.emitted && sourcePaused() && tunnelInputHeld(encoder, line, ! reply) &&
                tunnelReceiverPayloadPending(encoder, line, ! reply),
            "FEC did not keep the second datagram behind the first writer hold");
    tunnelReleaseInput(receiver, line, ! reply);
    require(fixture.emitted == 2 && sourcePaused() && tunnelInputHeld(encoder, line, ! reply) &&
                sbufGetRawPtr(fixture.wire[0])[32] == 1 && sbufGetRawPtr(fixture.wire[1])[32] == 2,
            "FEC reordered originals or resumed before the final repair");
    tunnelReleaseInput(receiver, line, ! reply);
    require(fixture.emitted == 3 && ! sourcePaused() && ! tunnelInputHeld(encoder, line, ! reply) &&
                sbufGetRawPtr(fixture.wire[2])[18] == 2 && ! lineQueuedCost(line, ! reply).charge,
            "FEC lost a repair, retained a dispatch charge or duplicated pressure");
    teardown();
}

static void caseOutputBudget(bool reply, bool overflow)
{
    testCaseSet("FEC charges exactly the staged buffers across a rebind and a timed repair");
    setup(reply, two_one, two_one);
    tunnel_t *wire = fixture.tunnels[kWire];
    tunnelHoldInput(wire, fixture.line, ! reply);
    sendDatagram(fixture.line, 0, 0);

    buffer_queue_t *output = fixture.staged;
    require(output && bufferqueueGetEntryCount(output) == 1 && ! fixture.emitted, "missing held original");
    const buffer_budget_cost_t cost    = bufferbudgetGetCost(bufferqueueFront(output));
    buffer_budget_t           *initial = output->budget;
    buffer_budget_t            tight;
    // A singleton repair is the same size as the original.
    bufferbudgetInit(&tight, (buffer_budget_cost_t) {.bytes = 2 * cost.bytes, .charge = 2 * cost.charge - overflow});
    require(bufferqueueTryRebindBudget(output, &tight) && ! bufferbudgetGetUsage(initial).bytes &&
                ! bufferbudgetGetUsage(initial).charge,
            "FEC retained a separate charge after rebind");
    advance(20);
    const unsigned expected = overflow ? 1 : 2;
    require(bufferqueueGetEntryCount(output) == expected &&
                bufferbudgetGetUsage(&tight).charge == expected * cost.charge &&
                bufferbudgetGetUsage(&tight).bytes == expected * cost.bytes,
            "FEC lost an exact fit or admitted a repair one byte over budget");
    tunnelReleaseInput(wire, fixture.line, ! reply);
    require(fixture.emitted == expected && ! sourcePaused() && ! bufferbudgetGetUsage(&tight).charge &&
                ! bufferbudgetGetUsage(&tight).bytes && bufferqueueTryRebindBudget(output, initial),
            "FEC lost datagrams or retained pressure or budget after handoff");
    teardown();
}

static void caseDecodedRefusal(void)
{
    testCaseSet("a local output refusal keeps the decoder's duplicate record");
    setup(false, two_one, two_one);
    sendDatagram(fixture.line, 1, 5);
    sendDatagram(fixture.line, 2, 6);
    replay(0);
    require(fixture.staged && fixture.received[1] == 1, "first original did not reach the service");

    // Refuse the recovered row, then restore capacity before its original arrives.
    buffer_queue_t  *output  = fixture.staged;
    buffer_budget_t *initial = output->budget;
    buffer_budget_t  full;
    bufferbudgetInit(&full, (buffer_budget_cost_t) {0});
    require(bufferqueueTryRebindBudget(output, &full), "decoded queue was not empty after handoff");
    replay(2);
    require(fixture.delivered == 1 && bufferqueueTryRebindBudget(output, initial), "decoded output crossed its budget");
    replay(1);
    replay(2);
    require(fixture.delivered == 1 && fixture.received[1] == 1, "late input repeated a refused delivery");
    teardown();
}

static void casePausedParity(bool reply)
{
    testCaseSet("FEC expires a repair block during Pause and waits for permission to hand it off");
    setup(reply, two_one, two_one);
    sendDatagram(fixture.line, 8, 5);
    tunnel_t *receiver = fixture.tunnels[kWire];
    tunnelHoldPressure(receiver, fixture.line, ! reply);
    advance(20);
    require(fixture.emitted == 1 && sourcePaused() && fixture.timers == twfComponentTimers(getWorkerLoop(0)),
            "a timed repair crossed Pause or its deadline moved");
    tunnelReleaseInput(receiver, fixture.line, ! reply);
    require(fixture.emitted == 2 && ! sourcePaused(), "repair did not settle before producer release");
    teardown();
}

static void caseWriterYield(bool reply)
{
    testCaseSet("an inline FEC writer yields after 64 datagrams and resumes without another input");
    const char settings[] = "{\"data-shards\":1,\"parity-shards\":64}";
    setup(reply, settings, settings);
    tunnel_t *encoder = fixture.tunnels[reply ? kServer : kClient];
    wloopEnterOperation();
    sendDatagram(fixture.line, 8, 0);
    require(fixture.emitted == 64 && ! lineRunnableEventCount(fixture.line) &&
                tunnelRetryPending(encoder, fixture.line, ! reply) &&
                ! tunnelRetryPending(encoder, fixture.line, reply),
            "the last repair was lost or the writer exceeded its turn");
    wloopLeaveOperation(getWorkerLoop(0));
    require(fixture.emitted == 65 && ! tunnelRetryPending(encoder, fixture.line, ! reply) &&
                sbufGetRawPtr(fixture.wire[64])[19] == 64 && ! sourcePaused(),
            "the yielded writer lost its final repair or generated pressure");
    teardown();
}

static void caseWriterHolds(bool reply)
{
    testCaseSet("FEC retains a timed repair when a receiver reopens input but keeps pressure");
    setup(reply, two_one, two_one);
    tunnel_t *encoder  = fixture.tunnels[reply ? kServer : kClient];
    tunnel_t *receiver = fixture.tunnels[kWire];
    line_t   *line     = fixture.line;
    tunnelHoldInput(receiver, line, ! reply);
    sendDatagram(line, 8, 5);
    // Open admission for in-flight traffic but retain consumer pressure.
    tunnelHoldPressure(receiver, line, ! reply);
    require(! tunnelInputGated(receiver, line, ! reply) && tunnelConsumerPaused(encoder, line, ! reply),
            "wire gate did not reopen under continuing pressure");
    advance(20);
    require(! fixture.emitted && sourcePaused() && tunnelRetryPending(encoder, line, ! reply) &&
                ! wloopDeferPending(&getWorker(0)->dispatch.wake) &&
                fixture.timers == twfComponentTimers(getWorkerLoop(0)),
            "reopening admission crossed pressure, polled or forgot the pending writer");
    tunnelReleaseInput(receiver, line, ! reply);
    require(fixture.emitted == 2 && ! tunnelRetryPending(encoder, line, ! reply) && ! sourcePaused() &&
                sbufGetRawPtr(fixture.wire[0])[18] == 0 && sbufGetRawPtr(fixture.wire[1])[18] == 1,
            "writer lost or reordered the original and its timed repair");
    teardown();
}

static void caseRestartBlockedWriter(void)
{
    testCaseSet("a fresh request retires blocked replies and their timer without stalling the service");
    setup(false, two_one, two_one);
    line_t *line = fixture.line;
    sendDatagram(line, 1, 5);
    sendDatagram(line, 2, 5);
    replay(0);
    fixture.reply = true;
    tunnelHoldDownstreamInput(fixture.tunnels[kWire], line);
    sendDatagram(line, 3, 5);
    advance(20);
    require(fixture.emitted == 3 && sourcePaused() && tunnelRetryPending(fixture.tunnels[kServer], line, false),
            "expected one blocked service reply plus its repair");
    fixture.reply = false;
    line_t *fresh = openLine();
    sendDatagram(fresh, 4, 5);
    sendDatagram(fresh, 5, 5);
    replay(3);
    require(fixture.received[4] == 1, "the blocked reply writer stranded a new client's request");
    tunnelReleaseDownstreamInput(fixture.tunnels[kWire], line);
    require(fixture.emitted == 6 && ! tunnelConsumerPaused(fixture.tunnels[kService], line, false) &&
                ! tunnelRetryPending(fixture.tunnels[kServer], line, false),
            "a stale service reply or repair escaped after the peer changed");
    fixture.reply = true;

    sendDatagram(line, 6, 5);
    require(fixture.emitted == 7 &&
                ! memcmp(sbufGetRawPtr(fixture.wire[6]) + 22, sbufGetRawPtr(fixture.wire[3]) + 4, 8),
            "the next reply retained the old peer or stale wake");
    closeLine(fresh);
    teardown();
}

static void firstRequestDuringWireTurn(void *userdata)
{
    line_t   *line = userdata;
    tunnel_t *wire = fixture.tunnels[kWire];
    sendDatagram(line, 1, 5);
    require(tunnelReceiverPayloadPending(wire, line, true) &&
                ! tunnelConsumerPaused(fixture.tunnels[kClient], line, true),
            "an active wire did not queue the first datagram");
}

typedef enum
{
    kSealBlockedWire,
    kSealReleasedWire,
    kExpireSealedWriter,
} sealed_writer_case_t;

static void caseSealedWriter(sealed_writer_case_t scenario)
{
    testCaseSet(scenario == kExpireSealedWriter
                    ? "a held FEC writer reaches the closing deadline during its final retry"
                    : "a sealed wire releases obsolete FEC output before parked Finish");
    setup(true, four_two, four_two);
    line_t   *line    = fixture.line;
    tunnel_t *encoder = fixture.tunnels[kClient];
    tunnel_t *wire    = fixture.tunnels[kWire];
    tunnel_t *reader  = fixture.tunnels[kSource];

    // Recover a server-first reply from a singleton repair. The paused
    // reader makes FEC hold reverse input itself, parking the late original
    // before Finish without leaving a decoder timer.
    sendDatagram(line, 4, 5);
    advance(20);
    tunnelHoldDownstreamInput(reader, line);
    replay(1);
    replay(0);
    require(! fixture.delivered && tunnelRetryPending(encoder, line, false) &&
                tunnelReceiverPayloadPending(encoder, line, false) &&
                twfComponentTimers(getWorkerLoop(0)) == fixture.timers,
            "a blocked reply did not park its late original before Finish");

    // The first request queues at a busy wire, which then blocks.
    // FEC retains the second and gates the third. The four-packet block
    // stays incomplete even after the third request replays.
    fixture.reply           = false;
    twf_payload_gate_t gate = {0};
    twfSubmitWhileBusy(&gate, wire, line, true, firstRequestDuringWireTurn, line);
    sendDatagram(line, 2, 5);
    sendDatagram(line, 3, 5);
    require(tunnelRetryPending(encoder, line, true) && tunnelReceiverPayloadPending(encoder, line, true) &&
                tunnelReceiverPayloadPending(encoder, line, false) && sourcePaused() &&
                twfComponentTimers(getWorkerLoop(0)) == fixture.timers + 1,
            "expected output, replay, a repair timer and reverse input before wire loss");
    wloopEnterOperation();
    if (scenario == kSealReleasedWire)
        twfReleasePayload(&gate);
    tunnelCloseFrom(wire, line);
    if (scenario == kExpireSealedWriter)
    {
        require(tunnelOutputSealed(encoder, line, true) && tunnelInputHeld(encoder, line, true) &&
                    tunnelRetryPending(encoder, line, true) && twfCloseDeadlineMS(line) > clock_us / 1000U,
                "expected a held writer awaiting its final retry before the deadline");
        fixture.expire_on_retry = true;
    }
    wloopLeaveOperation(getWorkerLoop(0));
    if (scenario == kExpireSealedWriter)
    {
        require(! fixture.expire_on_retry && ! lineIsAlive(line) && line->aborting &&
                    line->failure.abort_cause == kLineFailureCloseDeadline && fixture.owner_aborts == 1 &&
                    ! fixture.owner_finishes && ! fixture.delivered && fixture.emitted == 2 &&
                    twfComponentTimers(getWorkerLoop(0)) == fixture.timers,
                "expired writer kept the line alive or sent stale output");
        twfReleaseObservedLine(line);
        fixture.line = openLine();
        sendDatagram(fixture.line, 5, 5);
        replay(2);
        require(fixture.received[5] == 1, "worker failed to deliver a fresh datagram after writer expiry");
        teardown();
        return;
    }
    require(lineCanStartWork(line, encoder) && ! tunnelRetryPending(encoder, line, true) &&
                ! tunnelInputHeld(encoder, line, true) && ! tunnelReceiverPayloadPending(encoder, line, true) &&
                tunnelRetryPending(encoder, line, false) && tunnelReceiverPayloadPending(encoder, line, false) &&
                ! sourcePaused() && fixture.emitted == 2 && twfComponentTimers(getWorkerLoop(0)) == fixture.timers,
            "writer retained a sealed handoff, leaked a repair timer or lost reverse input");
    fixture.reply = true;
    tunnelReleaseDownstreamInput(reader, line);
    require(! lineIsAlive(line) && ! line->aborting && fixture.owner_finishes == 1 && fixture.service_finishes == 1 &&
                fixture.emitted == 2 && fixture.delivered == 1 && fixture.received[4] == 1,
            "a stale repair escaped or parked Finish lost its order");
    teardown();
}

static void casePausedTimerAtClose(void)
{
    testCaseSet("a paused FEC repair wakes at the line deadline before the closing sweep");
    setup(false, four_two, four_two);
    line_t *line = fixture.line;
    sendDatagram(line, 1, 5);
    tunnelHoldPressure(fixture.tunnels[kWire], line, true);
    // The optimistic read parks a private writer. Its gate keeps
    // a third in-flight datagram and Finish behind the due repair.
    sendDatagram(line, 2, 5);
    sendDatagram(line, 3, 5);
    const uint32_t previous      = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = 20;
    tunnelCloseFrom(fixture.tunnels[kSource], line);
    GSTATE.line_close_timeout_ms = previous;
    require(tunnelReceiverPayloadPending(fixture.tunnels[kClient], line, true) &&
                twfCloseDeadlineMS(line) == clock_us / 1000U + 20 && ! tunnelDispatchHasRunnableEntries(line),
            "expected parked input at the encoder");
    advance(20);
    require(line->aborting && ! lineIsAlive(line) && fixture.emitted == 1 && ! fixture.service_finishes,
            "repair timer left an expired line active under Pause");
    teardown();
}

static void caseReadyFinish(bool reply, bool decoded)
{
    testCaseSet(decoded ? "FEC hands off a decoded datagram before carrier Finish"
                        : "FEC hands off an encoded original before application Finish");
    setup(reply, two_one, two_one);
    tunnel_t *wire     = fixture.tunnels[kWire];
    tunnel_t *source   = fixture.tunnels[reply ? kService : kSource];
    tunnel_t *target   = fixture.tunnels[reply ? kSource : kService];
    tunnel_t *receiver = decoded ? target : wire;
    // Both codecs share this line. A hold at the decoder's output also stops
    // the encoder, so capture the original first when testing the decoder.
    if (decoded)
        sendDatagram(fixture.line, 8, 5);
    tunnelHoldInput(receiver, fixture.line, ! reply);
    if (decoded)
        replay(0);
    else
        sendDatagram(fixture.line, 8, 5);

    // Make the destination writable, then close before the writer retry runs.
    wloopEnterOperation();
    tunnelReleaseInput(receiver, fixture.line, ! reply);
    require(fixture.staged && bufferqueueGetEntryCount(fixture.staged) == 1, "expected one staged datagram at Finish");
    tunnelCloseFrom(decoded ? wire : source, fixture.line);
    wloopLeaveOperation(getWorkerLoop(0));
    require(fixture.emitted == 1 && fixture.delivered == decoded && fixture.received[8] == decoded,
            "Finish lost or duplicated a ready datagram");
    require(fixture.owner_finishes == (decoded || reply) && fixture.service_finishes == (decoded || ! reply) &&
                ! lineIsAlive(fixture.line),
            "Finish missed a live endpoint or returned to the sender");
    teardown();
}

static input_result_t pauseAfterBurst(tunnel_t *t, line_t *line, input_t *input)
{
    discard capture(t, line, input);
    if (fixture.emitted == 41)
    {
        tunnelHoldPressure(t, line, ! fixture.reply);
    }
    return kInputReady;
}

static void caseBlockedParity(bool reply, bool cancel)
{
    testCaseSet("FEC retains a blocked parity burst without filling the dispatcher");
    const char *settings = "{\"data-shards\":1,\"parity-shards\":40,\"send-mtu\":65535}";
    setup(reply, settings, settings);
    tunnel_t *receiver   = fixture.tunnels[kWire];
    receiver->fnPayloadU = receiver->fnPayloadD = pauseAfterBurst;
    tunnelHoldInput(receiver, fixture.line, ! reply);
    sendDatagram(fixture.line, 8, 65000);
    advance(0);
    require(lineIsAlive(fixture.line) && ! fixture.emitted && sourcePaused() &&
                ! wloopDeferPending(&getWorker(0)->dispatch.wake),
            "blocked FEC burst overflowed, lost pressure or kept retrying");
    if (! cancel)
    {
        tunnelReleaseInput(receiver, fixture.line, ! reply);
        for (unsigned i = 0; i < 6 && fixture.emitted < 41; ++i)
            advance(0);
        require(fixture.emitted == 41 && sbufGetLength(fixture.wire[0]) == 65032,
                "FEC did not emit the original and all repairs once on release");
        require(sourcePaused(), "final repair Pause escaped the local hold");
        tunnelReleaseInput(receiver, fixture.line, ! reply);
        require(! sourcePaused(), "released FEC output did not resume the producer once");
    }
    teardown();
}

static void caseTimerYield(void)
{
    testCaseSet("FEC timer keeps repairs after queued feedback at worker yield");
    for (unsigned n = kTunnelDispatchQuantum - 1; n <= kTunnelDispatchQuantum + 1; ++n)
    {
        setup(false, two_one, two_one);
        fixture.tunnels[kSource]->fnEstD = queueFeedback;
        sendDatagram(fixture.line, 1, 5);
        fixture.feedback = n;
        tunnelDownstreamEst(fixture.tunnels[kSource], fixture.line);
        require(fixture.reactions == 1 + min(n, kTunnelDispatchQuantum), "missing FEC yield at feedback boundary");
        advance(20);
        if (n > kTunnelDispatchQuantum)
            advance(1);
        require(fixture.emitted == 2 && fixture.reactions == n + 1 &&
                    fixture.timers == twfComponentTimers(getWorkerLoop(0)),
                "timer lost a repair, retained a wake or failed to settle queued feedback");
        teardown();
    }
}

static input_result_t captureDuringExpiry(tunnel_t *t, line_t *line, input_t *input)
{
    discard capture(t, line, input);
    if (fixture.emitted == 4)
    {
        // The timer owns the encoder slot until the handoff returns.
        sendDatagram(line, 4, 8);
        require(lineRunnableEventCount(line) == 1 && fixture.emitted == 4,
                "nested original bypassed the staged repair batch");
    }
    return kInputReady;
}

static void caseTimerNestedInput(bool reply)
{
    testCaseSet("same-direction input during FEC expiry follows both repairs");
    setup(reply, four_two, four_two);
    fixture.tunnels[kWire]->fnPayloadU = fixture.tunnels[kWire]->fnPayloadD = captureDuringExpiry;
    for (uint8_t i = 1; i <= 3; ++i)
        sendDatagram(fixture.line, i, 9);
    advance(20);
    require(fixture.emitted == 6 && sbufGetRawPtr(fixture.wire[3])[18] == 3 &&
                sbufGetRawPtr(fixture.wire[4])[18] == 3 && sbufGetRawPtr(fixture.wire[5])[18] == 0,
            "staged parity was lost or overtaken by a new original");
    teardown();
}

static input_result_t refuseNestedOriginal(tunnel_t *t, line_t *line, input_t *input)
{
    inputDrop(input);
    tunnelCloseFrom(t, line);
    return kInputReady;
}

static input_result_t finishDuringExpiry(tunnel_t *t, line_t *line, input_t *input)
{
    discard capture(t, line, input);
    // Trigger close only on the first repair. Finish can deliver the second.
    fixture.tunnels[kWire]->fnPayloadU    = capture;
    fixture.tunnels[kIngress]->fnPayloadU = refuseNestedOriginal;
    sendDatagram(line, 4, 8);
    require(lineCanStartWork(line, fixture.tunnels[kClient]) && ! fixture.service_finishes && fixture.emitted == 4,
            "same-direction Finish interrupted the active timer handoff");
    return kInputReady;
}

static void caseTimerQueuedFinish(void)
{
    testCaseSet("an earlier relay queues Finish behind the encoder timer and its remaining repair");
    setupRoute(false, four_two, four_two, true, false);
    for (uint8_t i = 1; i <= 3; ++i)
        sendDatagram(fixture.line, i, 9);
    fixture.tunnels[kWire]->fnPayloadU = finishDuringExpiry;
    advance(20);
    require(! lineIsAlive(fixture.line) && fixture.emitted == 5 && fixture.service_finishes == 1 &&
                fixture.owner_finishes == 1 && sbufGetRawPtr(fixture.wire[3])[19] == 4 &&
                sbufGetRawPtr(fixture.wire[4])[19] == 5,
            "queued Finish lost a staged repair or a terminal callback");
    teardown();
}

static void caseReentrantFinish(void)
{
    testCaseSet("timer handoff closes the line while more parity remains");
    setup(false, four_two, four_two);
    for (uint8_t i = 1; i <= 3; ++i)
        sendDatagram(fixture.line, i, 9);
    fixture.tunnels[kService]->fnPayloadU = serviceClose;
    fixture.finish_on_wire = true;
    advance(20);
    require(! lineIsAlive(fixture.line) && fixture.owner_finishes == 1 && ! fixture.service_finishes &&
                fixture.emitted == 4,
            "a stale repair reached the retired wire or Finish was reflected");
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

    testCaseSet("FEC request stops new work and timed parity while the worker is still open");
    setup(true, two_one, two_one);
    sendDatagram(fixture.line, 1, 12);
    tunnel_t *server = fixture.tunnels[kServer];
    server->onQuiesceRequest(server);
    sendDatagram(fixture.line, 2, 12);
    advance(30);
    require(fixture.emitted == 1 && lineIsAlive(fixture.line) && fixture.timers == twfComponentTimers(getWorkerLoop(0)),
            "FEC request admitted a new original, emitted parity or retained its timer after expiry");
    teardown();
}

static void caseWorkerStop(void)
{
    testCaseSet("dispatcher quiescence cancels the FEC timer and writer before borrowed line drain");
    setup(true, two_one, two_one);
    worker_t *worker = getWorker(0);
    tunnel_t *server = fixture.tunnels[kServer];
    line_t   *line   = fixture.line;
    tunnelHoldInput(fixture.tunnels[kWire], line, false);

    // A worker request alone does not interrupt an admitted turn.
    wloopEnterOperation();
    require(workerInstallApplicationQuiesceRequest(worker) != kWorkerQuiesceRequestUnavailable,
            "worker quiescence failed");
    sendDatagram(line, 1, 12);
    sendDatagram(line, 2, 12);
    wloopLeaveOperation(worker->loop);
    require(! fixture.emitted && tunnelRetryPending(server, line, false) &&
                tunnelReceiverPayloadPending(server, line, false) &&
                twfComponentTimers(worker->loop) == fixture.timers + 1,
            "expected a pending timer, a blocked writer and a queued input before quiescence");

    // The test chain is outside the node manager. Deliver its request explicitly.
    for (unsigned i = kClient; i <= kServer; i += 2)
        fixture.tunnels[i]->onQuiesceRequest(fixture.tunnels[i]);
    workerPerformQuiesce(worker);
    require(lineIsAlive(line) && ! fixture.emitted && ! tunnelRetryPending(server, line, false) &&
                ! twfComponentTimers(worker->loop),
            "quiescence retained a writer or timer, emitted a datagram or destroyed the borrowed line");
    require(workerRequestDrain(worker), "worker drain refused");
    workerPerformDrain(worker);
    for (unsigned i = kClient; i <= kServer; i += 2)
        fixture.tunnels[i]->onWorkerStop(fixture.tunnels[i], 0);
    require(! lineIsAlive(line) && line->aborting && ! fixture.emitted, "worker drain lost the parked FEC input");
    teardown();
}

int main(void)
{
    testCaseSet("FEC worker setup");
    static char            off[]        = "OFF";
    /* A large-profile FEC burst can exceed the normal dispatcher allowance. */
    ww_construction_data_t init         = {.workers_count = 1, .ram_profile = kRamProfileM1Memory, .mtu_size = 1500};
    init.internal_logger_data.log_level = off;
    init.core_logger_data.log_level     = off;
    init.network_logger_data.log_level  = off;
    init.dns_logger_data.log_level      = off;
    require(wwStartupSucceeded(createGlobalState(init)), "worker startup failed");
    atomicStoreExplicit(&getWorkerLoop(0)->status, WLOOP_STATUS_RUNNING, memory_order_release);
    require(applicationShutdownCommitRuntime(), "runtime commit failed");
    caseSettings();
    caseReplyRecovery();
    caseRecovery(false);
    caseRecovery(true);
    casePartialBlock(false);
    casePartialBlock(true);
    caseExpiry();
    caseBusyTurn();
    caseFirstPeer();
    caseRestart();
    caseRestartReplies();
    caseBlockWindow();
    caseWireLimits();
    caseRefusal();
    /* A downstream datagram-to-stream adapter can leave a TCP offer
     * on this borrowed UDP line before the first payload arrives. */
    for (unsigned tcp = 0; tcp < 2; ++tcp)
        for (unsigned reply = 0; reply < 2; ++reply)
            for (unsigned full = 0; full < 2; ++full)
                caseQueuedParity(reply, full, tcp);
    caseTimerYield();
    for (unsigned reply = 0; reply < 2; ++reply)
    {
        caseGatedParity(reply);
        caseOutputBudget(reply, false);
        caseOutputBudget(reply, true);
        caseReadyFinish(reply, false);
        caseReadyFinish(reply, true);
    }
    caseDecodedRefusal();
    casePausedParity(false);
    casePausedParity(true);
    caseWriterYield(false);
    caseWriterYield(true);
    caseWriterHolds(false);
    caseWriterHolds(true);
    caseRestartBlockedWriter();
    caseSealedWriter(kSealBlockedWire);
    caseSealedWriter(kSealReleasedWire);
    caseSealedWriter(kExpireSealedWriter);
    casePausedTimerAtClose();
    caseBlockedParity(false, false);
    caseBlockedParity(true, false);
    caseBlockedParity(false, true);
    caseTimerNestedInput(false);
    caseTimerNestedInput(true);
    caseTimerQueuedFinish();
    caseReentrantFinish();
    caseStop();
    caseWorkerStop();
    require(workerRequestTeardown(getWorker(0)), "worker teardown refused");
    workerPerformTeardown(getWorker(0));
    destroyGlobalState();
    return 0;
}
