/*
 * Covers: packetstostream bridge affinity; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseDecodedPacketUsesStreamWorker, caseSameWorkerDecodeIsDirect,
 * caseEveryFlowRemainsOnStreamWorker, caseUnrelatedWorkerAdmissionCannotBlockDecode,
 * caseReceiverAbortStopsDeferredExtraction
 * CTest: waterwall.packetstostream_bridge_affinity_unit
 */
/*
 * Decoded packets leave through the packet line on their stream owner's worker.
 * Flow hashes deliberately point at other workers: any stateful packet consumer
 * owns that later affinity boundary. Normal stream lines never migrate.
 */
#include "PacketsToStream/structure.h"

#include "devices/device_flow_hash.h"
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"

enum
{
    kTestWorkers         = 4,
    kTestLargeBufferSize = 8192,
    kTestSmallBufferSize = kMaxAllowedPacketLength,
    kTestPacketLength    = 40
};

typedef struct affinity_fixture_s
{
    tos_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *p2s;
    tunnel_t        *prev;
    tunnel_t        *next;
    tunnel_chain_t  *chain;
    line_t          *packet_lines[kTestWorkers];
    line_t          *stream_line;
} affinity_fixture_t;

static affinity_fixture_t g_fixture;

static line_t  *g_last_prev_line;
static wid_t    g_last_prev_wid;
static uint32_t g_prev_payload_count;

static bool g_close_stream_line_on_payload;

static input_result_t abortOnPacket(tunnel_t *t, line_t *l, input_t *input)
{
    inputDrop(input);
    tunnelFailLine(t, l);
    return kInputReady;
}

static input_result_t recordPrevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    g_last_prev_line = l;
    // The right packet line on the wrong thread is still a defect: everything
    // downstream of here is written assuming it runs as that line's worker.
    g_last_prev_wid = getCurrentWorkerWID();
    ++g_prev_payload_count;
    lineReuseBuffer(l, buf);

    if (g_close_stream_line_on_payload)
    {
        g_close_stream_line_on_payload = false;

        // A terminal on the carrier initiates its own close. Delivery on
        // this other line must wait for the packet frame to return.
        sbuf_t *trigger = bufferpoolGetSmallBuffer(lineGetBufferPool(g_fixture.stream_line));
        sbufSetLength(trigger, 1);
        *sbufGetMutablePtr(trigger) = 'C';
        tunnelNextUpstreamPayload(g_fixture.p2s, g_fixture.stream_line, trigger);
        twfRequire(lineCanStartWork(g_fixture.stream_line, g_fixture.next), "a different line nested");
    }
    return kInputReady;
}

static void fixtureSetup(void)
{
    memoryZero(&g_fixture, sizeof(g_fixture));
    g_last_prev_line               = NULL;
    g_last_prev_wid                = kInvalidWID;
    g_prev_payload_count           = 0;
    g_close_stream_line_on_payload = false;

    tosWorkerEnvSetup(&g_fixture.env, kTestWorkers, kTestLargeBufferSize, kTestSmallBufferSize);

    g_fixture.p2s = tunnelCreate(NULL, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    twfRequire(g_fixture.p2s != NULL, "failed to create the PacketsToStream tunnel");

    g_fixture.prev = twfCreatePrevTunnel(&g_fixture.trace);
    g_fixture.next = twfCreateNextTunnel(&g_fixture.trace);
    tunnelBind(g_fixture.prev, g_fixture.p2s);
    tunnelBind(g_fixture.p2s, g_fixture.next);

    g_fixture.prev->fnPayloadD   = recordPrevPayload;
    g_fixture.next->fnPayloadU        = abortOnPacket;
    g_fixture.p2s->fnInitU       = packetstostreamTunnelUpstreamInit;
    g_fixture.p2s->fnPayloadD    = packetstostreamTunnelDownstreamPayload;
    g_fixture.p2s->onLineCleanup = packetstostreamRetireOutputLine;
    g_fixture.p2s->onProtocolProgress = packetstostreamProgress;
    g_fixture.p2s->fnFinishD     = packetstostreamTunnelDownstreamFinish;

    packetstostream_tstate_t *ts = tunnelGetState(g_fixture.p2s);
    ts->packet_validation_level  = kPacketsToStreamPacketValidationNone;
    ts->sensitive_mode           = false;

    ts->transport_offer = kAddressContextTransportTcp;
    tunnel_t *path[]    = {g_fixture.prev, g_fixture.p2s, g_fixture.next};
    g_fixture.chain     = twfChainCreateForWorkers(path, 3, true, kTestWorkers);
    for (wid_t wi = 0; wi < kTestWorkers; ++wi)
        g_fixture.packet_lines[wi] = tunnelchainGetWorkerPacketLine(g_fixture.chain, wi);
    tunnelNextUpstreamInit(g_fixture.prev, g_fixture.packet_lines[0]);
    tosPumpWorker(&g_fixture.env, 0);
    const packetstostream_lstate_t *ls = lineGetState(g_fixture.packet_lines[0], g_fixture.p2s);
    g_fixture.stream_line              = ls->line;
    twfRequire(g_fixture.stream_line != NULL, "the owner did not open a carrier");
    lineRef(g_fixture.stream_line);
}

static void fixtureTeardown(void)
{
    wloopBeginQuiesce(getWorkerLoop(0));
    tunnelDispatchQuiesce(getWorker(0));
    packetstostreamTunnelOnWorkerQuiesce(g_fixture.p2s, 0, wwLifecycleProcessShutdown());
    workerMessagesCleanupPending(getWorker(0));
    tunnelDispatchDrain(getWorker(0));
    packetstostreamTunnelOnWorkerStop(g_fixture.p2s, 0, wwLifecycleProcessShutdown());
    twfReleaseObservedLine(g_fixture.stream_line);
    twfChainDestroy(g_fixture.chain);
    tunnelDestroy(g_fixture.next);
    tunnelDestroy(g_fixture.prev);
    tunnelDestroy(g_fixture.p2s);
    tosWorkerEnvTeardown(&g_fixture.env);
}

static void buildIpv4(uint8_t *raw, uint32_t src, uint16_t src_port, uint32_t dst, uint16_t dst_port)
{
    memoryZero(raw, kTestPacketLength);

    struct ip_hdr *ip = (struct ip_hdr *) raw;
    IPH_VHL_SET(ip, 4, IP_HLEN / 4);
    IPH_LEN_SET(ip, lwip_htons((uint16_t) kTestPacketLength));
    IPH_TTL_SET(ip, 64);
    IPH_PROTO_SET(ip, IP_PROTO_TCP);
    PUT_BE32(raw + 12, src);
    PUT_BE32(raw + 16, dst);
    PUT_BE16(raw + 20, src_port);
    PUT_BE16(raw + 22, dst_port);
}

static wid_t affinityWidOf(uint32_t src, uint16_t src_port, uint32_t dst, uint16_t dst_port)
{
    uint8_t  raw[kTestPacketLength];
    uint32_t hash = 0;

    buildIpv4(raw, src, src_port, dst, dst_port);
    twfRequire(deviceFlowWorkerHash(raw, sizeof(raw), &hash), "the test packet was not worker-hashable");
    return (wid_t) (hash % kTestWorkers);
}

/*
 * Finds a source port whose flow belongs to @p wanted, so the test can name the
 * same-worker and cross-worker cases explicitly instead of hoping for them.
 */
static uint16_t portForAffinityWid(wid_t wanted)
{
    for (uint16_t port = 1024; port < 4096U + 1024U; ++port)
    {
        if (affinityWidOf(0x0A000001U, port, 0xC0000201U, 443) == wanted)
        {
            return port;
        }
    }

    twfRequire(false, "no test flow maps to the requested worker");
    return 0;
}

// Feeds one complete framed packet into the decoder on the stream line's worker.
static void feedDownstreamPacket(uint16_t src_port)
{
    const wid_t previous = tosSetCurrentWorker(0);
    sbuf_t     *buf      = bufferpoolGetSmallBuffer(lineGetBufferPool(g_fixture.stream_line));

    twfRequire(sbufGetWritableCapacity(buf) >= kTestPacketLength, "the test buffer is too small");
    sbufSetLength(buf, kTestPacketLength);
    buildIpv4(sbufGetMutablePtr(buf), 0x0A000001U, src_port, 0xC0000201U, 443);

    tunnelPrevDownstreamPayload(g_fixture.next, g_fixture.stream_line, buf);
    discard tosSetCurrentWorker(previous);
}

// Two packets in one read exercise deferred continuation after the first handoff.
static void feedTwoDownstreamPackets(uint16_t first_port, uint16_t second_port)
{
    const wid_t previous = tosSetCurrentWorker(0);
    sbuf_t     *buf      = bufferpoolGetSmallBuffer(lineGetBufferPool(g_fixture.stream_line));

    twfRequire(sbufGetWritableCapacity(buf) >= (kTestPacketLength * 2U), "the test buffer is too small");
    sbufSetLength(buf, kTestPacketLength * 2U);

    uint8_t *raw = sbufGetMutablePtr(buf);
    buildIpv4(raw, 0x0A000001U, first_port, 0xC0000201U, 443);
    buildIpv4(raw + kTestPacketLength, 0x0A000001U, second_port, 0xC0000201U, 443);

    tunnelPrevDownstreamPayload(g_fixture.next, g_fixture.stream_line, buf);
    discard tosSetCurrentWorker(previous);
}

static void pumpAllWorkers(void)
{
    for (wid_t wi = 0; wi < kTestWorkers; ++wi)
    {
        tosPumpWorker(&g_fixture.env, wi);
    }
}

// ---------------------------------------------------------------------------
// cases
// ---------------------------------------------------------------------------

static void caseDecodedPacketUsesStreamWorker(void)
{
    twfSetCase("a decoded return packet retains the stream owner worker");
    tosResetProcessApi(true);
    fixtureSetup();

    const uint16_t port = portForAffinityWid(2);

    twfRequire(lineGetWID(g_fixture.stream_line) == 0, "the outer line must not already be on the flow worker");
    twfRequire(affinityWidOf(0x0A000001U, port, 0xC0000201U, 443) == 2, "the fixture flow lost its target worker");

    feedDownstreamPacket(port);

    twfRequireEqualU32(g_prev_payload_count, 1, "decoded delivery was deferred to the flow-hash worker");

    pumpAllWorkers();

    twfRequireEqualU32(g_prev_payload_count, 1, "decoded delivery was lost or duplicated");
    twfRequire(g_last_prev_line == g_fixture.packet_lines[0],
               "the decoded packet did not use its stream owner's packet line");
    twfRequireEqualU32(g_last_prev_wid, 0, "decoded packet changed its stream owner worker");
    twfRequireNoLeakedBuffers();

    fixtureTeardown();
}

static void caseSameWorkerDecodeIsDirect(void)
{
    twfSetCase("a decoded packet whose flow worker is the current one is forwarded directly");
    tosResetProcessApi(true);
    fixtureSetup();

    const uint16_t port = portForAffinityWid(0);

    feedDownstreamPacket(port);

    twfRequireEqualU32(g_prev_payload_count, 1, "the same-worker packet was not forwarded directly");
    twfRequire(g_last_prev_line == g_fixture.packet_lines[0], "the same-worker packet used the wrong packet line");
    twfRequireEqualU32(g_last_prev_wid, 0, "the same-worker packet was delivered on the wrong worker");

    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "the same-worker packet was delivered twice");
    twfRequireNoLeakedBuffers();

    fixtureTeardown();
}

static void caseEveryFlowRemainsOnStreamWorker(void)
{
    twfSetCase("different decoded flows retain one outer stream owner");
    tosResetProcessApi(true);
    fixtureSetup();

    for (wid_t wanted = 0; wanted < kTestWorkers; ++wanted)
    {
        const uint16_t port = portForAffinityWid(wanted);

        g_prev_payload_count = 0;
        g_last_prev_line     = NULL;
        g_last_prev_wid      = kInvalidWID;

        feedDownstreamPacket(port);
        pumpAllWorkers();

        twfRequireEqualU32(g_prev_payload_count, 1, "a decoded packet was lost or duplicated");
        twfRequire(g_last_prev_line == g_fixture.packet_lines[0],
                   "a decoded packet left its stream owner's packet line");
        twfRequireEqualU32(g_last_prev_wid, 0, "a decoded packet was delivered on the wrong worker thread");
    }

    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

/* Decoding no longer depends on admission to an unrelated flow-hash worker. */
static void caseUnrelatedWorkerAdmissionCannotBlockDecode(void)
{
    twfSetCase("closed admission on another worker does not block decoded forwarding");
    tosResetProcessApi(true);
    fixtureSetup();

    const uint16_t port = portForAffinityWid(3);
    workerMessagesCloseAdmission(&g_fixture.env.workers[3]);
    feedDownstreamPacket(port);
    twfRequireEqualU32(g_prev_payload_count, 1, "unrelated worker admission blocked decoded delivery");
    twfRequire(g_last_prev_line == g_fixture.packet_lines[0] && g_last_prev_wid == 0,
               "decoded packet did not retain the stream owner worker");
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "decoded packet was delivered twice");
    twfRequireNoLeakedBuffers();
    twfRequireEqualU32((uint32_t) atomicLoadU32Relaxed(&g_fixture.packet_lines[3]->allocation_refs),
                       1,
                       "decoded packet retained an unrelated worker line reference");
    twfRequire(workerMessagesOpenAdmission(&g_fixture.env.workers[3]), "could not reopen unrelated worker admission");
    fixtureTeardown();
}

static void caseReceiverAbortStopsDeferredExtraction(void)
{
    twfSetCase("carrier Abort from a packet receiver cancels deferred extraction");
    tosResetProcessApi(true);
    fixtureSetup();
    const uint16_t port = portForAffinityWid(2);
    feedTwoDownstreamPackets(port, port);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 2, "the baseline read lost a complete packet");

    g_prev_payload_count           = 0;
    g_close_stream_line_on_payload = true;
    feedTwoDownstreamPackets(port, port);
    twfRequire(! lineIsAlive(g_fixture.stream_line) && g_fixture.stream_line->aborting,
               "the owner did not settle Abort");
    twfRequireEqualU32(g_prev_payload_count, 1, "extraction continued after closure");
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "the old stream delivered into a replacement");

    fixtureTeardown();
    twfRequireNoLeakedBuffers();
}

int main(void)
{
    caseDecodedPacketUsesStreamWorker();
    caseSameWorkerDecodeIsDirect();
    caseEveryFlowRemainsOnStreamWorker();
    caseUnrelatedWorkerAdmissionCannotBlockDecode();
    caseReceiverAbortStopsDeferredExtraction();

    printf("packetstostream_bridge_affinity_test: all cases passed\n");
    return 0;
}
