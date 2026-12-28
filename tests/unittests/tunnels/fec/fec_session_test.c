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
#include "net/datagram_peer.h"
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
    bool            reply, finish_on_wire, finish_on_plain, reject_server;
    sbuf_t         *wire[65];
    unsigned        emitted, delivered, received[256], inits, owner_finishes, service_finishes;
    size_t          lengths[256];
    unsigned        timers, reactions, feedback;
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

static void serviceClose(tunnel_t *self, line_t *line, sbuf_t *buf)
{
    require(sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 'X', "unexpected service trigger");
    lineReuseBuffer(line, buf);
    tunnelCloseFrom(self, line);
}

static void capture(tunnel_t *t, line_t *line, sbuf_t *buf)
{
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
        tunnelCloseFrom(t, line);
}

static line_t *openLine(void)
{
    line_t *line              = twfObservedLine(fixture.tunnels[kSource]);
    line->wants_datagram_peer = fixture.reply;
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), IP_PROTO_UDP);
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

static void setupRoute(bool reply, const char *client, const char *server, bool ingress)
{
    memoryZero(&fixture, sizeof(fixture));
    fixture.reply           = reply;
    fixture.timers          = twfComponentTimers(getWorkerLoop(0));
    fixture.nodes[kSource]  = (node_t) {.type                  = stringDuplicate("Source"),
                                        .flags                 = kNodeFlagChainHead,
                                        .required_padding_left = sizeof(datagram_peer_t)};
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
    fixture.tunnels[kWire]->fnPayloadU = fixture.tunnels[kWire]->fnPayloadD = capture;
    fixture.tunnels[kService]->fnInitU                                      = serviceInit;
    fixture.tunnels[kService]->fnFinishU                                    = serviceFinish;
    fixture.tunnels[kService]->fnPayloadU                                   = plain;
    fixture.chain                                                           = twfChainCreate(route, count, false);
    fixture.line  = openLine();
}

static void setup(bool reply, const char *client, const char *server)
{
    setupRoute(reply, client, server, false);
}

static void teardown(void)
{
    if (fixture.line)
        closeLine(fixture.line);
    require(fixture.timers == twfComponentTimers(getWorkerLoop(0)), "FEC timer survived line retirement");
    for (unsigned i = 0; i < fixture.emitted; ++i)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), fixture.wire[i]);
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    twfChainDestroy(fixture.chain);
    for (unsigned i = 0; i < kNodes; ++i)
    {
        tunnel_t *t = fixture.tunnels[i];
        if (t == NULL)
            continue;
        t->onWorkerStop(t, 0, context);
        t->onDestroy(t, context);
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

static const char *const peers[] = {"2001:db8::8", "192.0.2.7"};

static sbuf_t *withPeer(sbuf_t *buf, unsigned index)
{
    sockaddr_u sender = {0};
    sockaddrSetIpAddressPort(&sender, peers[index], 8010 + index);
    buf = sbufEnsureHeadroom(getCurrentWorkerBufferPool(), buf, sizeof(datagram_peer_t));
    datagramPeerStore(buf, &sender);
    return buf;
}

static void checkPeer(sbuf_t *buf, unsigned index)
{
    address_context_t actual = {0}, expected = {0};
    if (index < ARRAY_SIZE(peers))
    {
        require(addresscontextSetIpAddressPort(&expected, peers[index], 8010 + index), "invalid peer");
        require(datagramPeerTake(buf, &actual) && actual.port == expected.port &&
                    ipAddrEqualsExact(&actual.ip_address, &expected.ip_address),
                "FEC original lost its actual UDP sender");
    }
    require(! datagramPeerTake(buf, &actual), "generated or consumed datagram still reports a sender");
}

static void captureReply(tunnel_t *owner, line_t *line, sbuf_t *buf)
{
    // The second direct original also completes a repair. Neither recovered
    // reply, including a singleton, has an observed sender of its own.
    const unsigned expected[] = {0, 1, 1, 2, 2};
    require(fixture.delivered < ARRAY_SIZE(expected), "duplicate FEC reply");
    checkPeer(buf, expected[fixture.delivered]);
    plain(owner, line, buf);
}

static void caseReplySender(void)
{
    testCaseSet("FEC sender metadata belongs to the individual original");
    setup(true, two_one, two_one);
    fixture.tunnels[kSource]->fnPayloadD = captureReply;
    address_context_t *destination       = lineGetDestinationAddressContext(fixture.line);
    require(addresscontextSetIpAddressPortProtocol(destination, "192.0.2.1", 53, IP_PROTO_UDP), "invalid route");
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t *reply = bufferpoolGetSmallBuffer(getCurrentWorkerBufferPool());
        if (i == 0)
        {
            fixture.lengths[1] = 1;
            sbufSetLength(reply, 1);
            sbufGetMutablePtr(reply)[0] = 1;
        }
        tunnelPrevDownstreamPayload(fixture.tunnels[kService], fixture.line, withPeer(reply, 1 - i));
    }
    require(fixture.emitted == 3, "missing original or parity");
    checkPeer(fixture.wire[0], 1);
    checkPeer(fixture.wire[1], 0);
    checkPeer(fixture.wire[2], 2);

    // Inject replies out of order, as separate binding reads on the same line.
    inject(fixture.line, withPeer(copyPacket(1), 0));
    inject(fixture.line, withPeer(copyPacket(0), 1));
    sendDatagram(fixture.line, 2, 9);
    sendDatagram(fixture.line, 3, 5);
    inject(fixture.line, withPeer(copyPacket(5), 0));
    inject(fixture.line, withPeer(copyPacket(3), 1));
    sendDatagram(fixture.line, 4, 7);
    advance(20);
    require(fixture.emitted == 8, "timed repair lost a reply");
    checkPeer(fixture.wire[7], 2);
    inject(fixture.line, withPeer(copyPacket(7), 1));
    require(fixture.delivered == 5 && fixture.received[3] == 1 && fixture.received[4] == 1 && destination->port == 53,
            "reply routing, repair or delivery changed");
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

static void restartWireReply(tunnel_t *wire, line_t *line, sbuf_t *buf)
{
    // Observe every server send on its original line, including a late
    // repair. Only the replayed copies on the new client line pass through.
    if (line == fixture.line)
        capture(wire, line, buf);
    else
        tunnelPrevDownstreamPayload(wire, line, buf);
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

static void captureRoute(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    const unsigned     i      = fixture.emitted;
    routing_context_t *route  = lineGetRoutingContext(line);
    const bool         nested = i == 1;
    require(route->src_ctx.domain != NULL && ! route->src_ctx.domain_constant &&
                strcmp(route->src_ctx.domain, nested ? "inner" : "first") == 0 && route->dest_ctx.domain != NULL &&
                strcmp(route->dest_ctx.domain, nested ? "next" : "seen") == 0 &&
                route->local_listener_port == (nested ? 303 : 101) && route->peer_source_port == (nested ? 404 : 202),
            "FEC staged payload or timed parity borrowed the wrong route");
    capture(t, line, buf);
    if (i == 0)
    {
        char name[] = "inner";
        addresscontextDomainSetConstMem(&route->src_ctx, name, 5);
        require(addresscontextSetObservedDomain(&route->dest_ctx, (const uint8_t *) "next", 4), "nested observation");
        route->local_listener_port = 303;
        route->peer_source_port    = 404;
        sendDatagram(line, 2, 12);
        require(fixture.emitted == 1, "nested input reentered the active datagram drain");
        name[0] = 'X';
        addresscontextReset(&route->src_ctx);
    }
    addresscontextReset(&route->dest_ctx);
}

static void caseRoutedParity(bool reply, bool full, bool tcp_carrier)
{
    testCaseSet("FEC queued original keeps its route and parity uses the first route of the block");
    const char *settings = full ? two_one : four_two;
    setup(reply, settings, settings);
    fixture.tunnels[kWire]->fnPayloadU = fixture.tunnels[kWire]->fnPayloadD = captureRoute;
    routing_context_t *route                                                = lineGetRoutingContext(fixture.line);
    char               name[]                                               = "first";
    addresscontextDomainSetConstMem(&route->src_ctx, name, 5);
    require(addresscontextSetIpAddressPortProtocol(
                &route->dest_ctx, "127.0.0.2", 53, tcp_carrier ? IP_PROTO_TCP : IP_PROTO_UDP) &&
                addresscontextSetObservedDomain(&route->dest_ctx, (const uint8_t *) "seen", 4),
            "route fixture");
    route->local_listener_port = 101;
    route->peer_source_port    = 202;
    sendDatagram(fixture.line, 1, 13);
    require(fixture.emitted == (full ? 3U : 2U) && route->src_ctx.domain == name && route->dest_ctx.domain != NULL &&
                strcmp(route->dest_ctx.domain, "seen") == 0,
            "wire output altered the caller's live route");
    name[0] = 'X';
    addresscontextReset(&route->src_ctx);
    addresscontextDomainSetByString(&route->dest_ctx, "later");
    route->peer_source_port = 505;
    advance(20);
    require(fixture.emitted == 3 && route->src_ctx.domain == NULL && strcmp(route->dest_ctx.domain, "later") == 0 &&
                route->peer_source_port == 505,
            "timed repair changed the live route or lost a packet");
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

static void captureGatedRoute(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    const routing_context_t *route  = lineGetRoutingContext(line);
    const bool               second = fixture.emitted == 1;
    require(route->src_ctx.domain && ! route->src_ctx.domain_constant &&
                strcmp(route->src_ctx.domain, second ? "second" : "first") == 0 &&
                route->peer_source_port == (second ? 202 : 101),
            "a gated original or repair used the next datagram's route");
    capture(t, line, buf);
    if (second)
        tunnelHoldInput(t, line, ! fixture.reply);
}

static void caseGatedRoutes(bool reply)
{
    testCaseSet("FEC retains route ownership and one producer hold across consecutive receiver holds");
    setup(reply, two_one, two_one);
    tunnel_t *receiver   = fixture.tunnels[kWire];
    tunnel_t *encoder    = fixture.tunnels[reply ? kServer : kClient];
    line_t   *line       = fixture.line;
    receiver->fnPayloadU = receiver->fnPayloadD = captureGatedRoute;
    tunnelHoldInput(receiver, line, ! reply);
    routing_context_t *route = lineGetRoutingContext(line);
    // The carrier has already selected TCP. This input remains a UDP datagram.
    addresscontextSetOnlyProtocol(&route->dest_ctx, IP_PROTO_TCP);
    char name[] = "second";
    addresscontextDomainSetConstMem(&route->src_ctx, "first", 5);
    route->peer_source_port = 101;
    sendDatagram(line, 1, 13);
    addresscontextDomainSetConstMem(&route->src_ctx, name, 6);
    route->peer_source_port = 202;
    sendDatagram(line, 2, 12);
    name[0] = 'X';
    addresscontextReset(&route->src_ctx);
    route->peer_source_port = 303;
    require(! fixture.emitted && sourcePaused() && tunnelInputHeld(encoder, line, ! reply) &&
                tunnelReceiverPayloadPending(encoder, line, ! reply),
            "FEC did not keep the second datagram behind the first writer hold");
    tunnelReleaseInput(receiver, line, ! reply);
    require(fixture.emitted == 2 && sourcePaused() && tunnelInputHeld(encoder, line, ! reply),
            "FEC resumed before the final repair");
    tunnelReleaseInput(receiver, line, ! reply);
    require(fixture.emitted == 3 && ! sourcePaused() && ! tunnelInputHeld(encoder, line, ! reply) &&
                ! route->src_ctx.domain && route->peer_source_port == 303,
            "FEC duplicated pressure or changed the live route");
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

static void caseSealedWriter(bool withdraw)
{
    testCaseSet("a sealed wire releases obsolete FEC output before parked Finish");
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

    // The first request parks at the wire without applying pressure.
    // FEC retains the second and gates the third. The four-packet block
    // stays incomplete even after the third request replays.
    fixture.reply           = false;
    twf_payload_gate_t gate = {0};
    twfParkPayload(&gate, wire, line, true);
    sendDatagram(line, 1, 5);
    require(tunnelReceiverPayloadPending(wire, line, true) && ! tunnelConsumerPaused(encoder, line, true),
            "wire capacity did not park the first datagram independently of pressure");
    sendDatagram(line, 2, 5);
    sendDatagram(line, 3, 5);
    if (withdraw)
        tunnelHoldPressure(wire, line, true);
    require(tunnelRetryPending(encoder, line, true) && tunnelReceiverPayloadPending(encoder, line, true) &&
                tunnelReceiverPayloadPending(encoder, line, false) && sourcePaused() &&
                twfComponentTimers(getWorkerLoop(0)) == fixture.timers + 1,
            "expected output, replay, a repair timer and reverse input before wire loss");
    tunnelCloseFrom(wire, line);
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
                line->close_deadline_ms == clock_us / 1000U + 20 && ! tunnelDispatchHasRunnableEntries(line),
            "expected parked input at the encoder");
    advance(20);
    require(line->aborting && ! lineIsAlive(line) && fixture.emitted == 1 && ! fixture.service_finishes,
            "repair timer left an expired line active under Pause");
    teardown();
}

static void caseReadyFinish(void)
{
    testCaseSet("FEC hands off a ready original before Finish even when its wake has yet to run");
    setup(false, two_one, two_one);
    tunnel_t *receiver = fixture.tunnels[kWire];
    tunnelHoldUpstreamInput(receiver, fixture.line);
    sendDatagram(fixture.line, 8, 5);
    wloopEnterOperation();
    tunnelReleaseUpstreamInput(receiver, fixture.line);
    tunnelCloseFrom(fixture.tunnels[kSource], fixture.line);
    wloopLeaveOperation(getWorkerLoop(0));
    require(fixture.emitted == 1 && fixture.service_finishes == 1 && ! lineIsAlive(fixture.line),
            "ready original was lost or the finished source was resumed");
    teardown();
}

static void pauseAfterBurst(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    capture(t, line, buf);
    if (fixture.emitted == 41)
    {
        tunnelHoldPressure(t, line, ! fixture.reply);
    }
}

static void caseBlockedParity(bool reply, bool cancel)
{
    testCaseSet("FEC retains a blocked parity burst and its routes without filling the dispatcher");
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

static void captureDuringExpiry(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    capture(t, line, buf);
    if (fixture.emitted == 4)
    {
        // The FEC timer itself occupies no flow slot. This same-direction
        // original can enter the encoder while the first repair runs.
        sendDatagram(line, 4, 8);
        require(lineRunnableEventCount(line) == 0 && fixture.emitted == 4,
                "nested original bypassed the staged repair batch");
    }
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
            "independent parity was lost or overtaken by a new original");
    teardown();
}

static void refuseNestedOriginal(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    lineReuseBuffer(line, buf);
    tunnelCloseFrom(t, line);
}

static void retireEncoderDuringExpiry(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    capture(t, line, buf);
    fixture.tunnels[kIngress]->fnPayloadU = refuseNestedOriginal;
    sendDatagram(line, 4, 8);
    require(! lineCanStartWork(line, fixture.tunnels[kClient]) && ! fixture.service_finishes,
            "same-direction Finish did not retire the idle encoder before reaching the active wire");
}

static void caseTimerInlineFinish(void)
{
    testCaseSet("an earlier relay can finish the encoder during independent parity output");
    setupRoute(false, four_two, four_two, true);
    for (uint8_t i = 1; i <= 3; ++i)
        sendDatagram(fixture.line, i, 9);
    fixture.tunnels[kWire]->fnPayloadU = retireEncoderDuringExpiry;
    advance(20);
    require(! lineIsAlive(fixture.line) && fixture.emitted == 4 && fixture.service_finishes == 1 &&
                fixture.owner_finishes == 1,
            "independent parity continued after inline Finish or lost a terminal callback");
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
    require(fixture.emitted == 1 && lineIsAlive(fixture.line) && fixture.timers == twfComponentTimers(getWorkerLoop(0)),
            "quiescence emitted parity, destroyed a borrowed line or retained a timer");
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
    atomicStoreExplicit(&GSTATE.workers_run_flag, true, memory_order_release);
    caseSettings();
    caseReplySender();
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
    caseRefusal();
    /* A downstream datagram-to-stream adapter can leave a TCP offer
     * on this borrowed UDP line before the first payload arrives. */
    for (unsigned tcp = 0; tcp < 2; ++tcp)
        for (unsigned reply = 0; reply < 2; ++reply)
            for (unsigned full = 0; full < 2; ++full)
                caseRoutedParity(reply, full, tcp);
    caseTimerYield();
    caseGatedRoutes(false);
    caseGatedRoutes(true);
    casePausedParity(false);
    casePausedParity(true);
    caseWriterYield(false);
    caseWriterYield(true);
    caseWriterHolds(false);
    caseWriterHolds(true);
    caseRestartBlockedWriter();
    caseSealedWriter(false);
    caseSealedWriter(true);
    casePausedTimerAtClose();
    caseReadyFinish();
    caseBlockedParity(false, false);
    caseBlockedParity(true, false);
    caseBlockedParity(false, true);
    caseTimerNestedInput(false);
    caseTimerNestedInput(true);
    caseTimerInlineFinish();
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
