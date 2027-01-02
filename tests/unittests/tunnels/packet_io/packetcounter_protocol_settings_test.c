/*
 * Covers: PacketCounter protocol settings, IPv4 geometry, Ping loss, reports in both directions and Stop write failure.
 * Cases: checkValid, checkInvalid, checkReport
 * CTest: waterwall.packetcounter_protocol_settings_unit
 */
#include "PacketCounter/interface.h"
#include "PacketCounter/structure.h"

#include "fixtures/packet_workers.h"
#include "fixtures/worker_shutdown.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static void checkValid(const char *selection, const uint8_t *protocols, uint16_t count)
{
    char      settings[512];
    const int written = snprintf(
        settings, sizeof(settings), "{\"source-ipv4-range\":\"198.51.100.10/32\",\"protocol-number\":%s}", selection);
    require(written > 0 && (size_t) written < sizeof(settings), "settings fixture overflow");

    node_t node             = nodePacketCounterGet();
    node.node_settings_json = cJSON_Parse(settings);
    require(node.node_settings_json != NULL, "settings fixture did not parse");

    tunnel_t *tunnel = packetcounterTunnelCreate(&node);
    require(tunnel != NULL, "valid protocol selection was rejected");
    packetcounter_tstate_t *state = tunnelGetState(tunnel);
    require(state->protocol_count == count, "wrong number of selected protocols");
    bool selected[256] = {0};

    for (uint16_t i = 0; i < count; ++i)
    {
        require(state->protocol_numbers[i] == protocols[i], "selected protocol order changed");
        require(state->protocol_slots[protocols[i]] == i + 1U, "selected protocol slot is wrong");
        selected[protocols[i]] = true;
    }
    for (uint16_t protocol = 0; protocol < 256; ++protocol)
    {
        if (! selected[protocol])
        {
            require(state->protocol_slots[protocol] == 0, "unselected protocol has a slot");
        }
    }

    packetcounterTunnelDestroy(tunnel, wwLifecycleStartupRollback());
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
}

static void checkInvalid(const char *selection)
{
    char      settings[512];
    const int written = snprintf(settings,
                                 sizeof(settings),
                                 "{\"source-ipv4-range\":\"198.51.100.10/32\"%s%s}",
                                 selection == NULL ? "" : ",\"protocol-number\":",
                                 selection == NULL ? "" : selection);
    require(written > 0 && (size_t) written < sizeof(settings), "settings fixture overflow");

    node_t node             = nodePacketCounterGet();
    node.node_settings_json = cJSON_Parse(settings);
    require(node.node_settings_json != NULL, "settings fixture did not parse");
    require(packetcounterTunnelCreate(&node) == NULL, "invalid protocol selection was accepted");
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
}

static void submitPacket(tunnel_t *source, line_t *line, uint8_t ihl, uint16_t total, uint16_t fragments)
{
    sbuf_t  *buf    = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    uint8_t *packet = sbufAppendSpaceInPlace(buf, 28);
    memoryZero(packet, 28);
    struct ip_hdr *ip = (struct ip_hdr *) packet;
    IPH_VHL_SET(ip, 4, ihl);
    IPH_LEN_SET(ip, lwip_htons(total));
    IPH_PROTO_SET(ip, 253);
    IPH_OFFSET_SET(ip, lwip_htons(fragments));
    ip->src.addr = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 10));
    if (source->next != NULL)
        tunnelNextUpstreamPayload(source, line, buf);
    else
        tunnelPrevDownstreamPayload(source, line, buf);
}

static void submitPingVariants(tunnel_t *source, line_t *line)
{
    // Twenty requests of each checksum class fill protocol 1's aggregate
    // expectation without supplying any replies or unreachable frames.
    for (unsigned i = 0; i < 42; ++i)
    {
        sbuf_t  *buf    = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
        uint8_t *packet = sbufAppendSpaceInPlace(buf, 38);
        memoryZero(packet, 38);
        packet[0] = 0x45;
        PUT_BE16(packet + 2, 38);
        packet[8] = 64;
        packet[9] = IP_PROTO_ICMP;
        PUT_BE32(packet + 12, UINT32_C(0xc633640a));
        packet[20] = 8; // Echo Request wrapping a native ICMP Echo Request
        packet[28] = 8;
        packet[36] = IP_PROTO_ICMP;
        packet[37] = 1; // client
        if (i == 40)
            PUT_BE16(packet + 6, IP_MF);
        if (i == 41)
            packet[37] = 2; // server
        require(calcFullPacketChecksum(packet, 38), "could not prepare Ping carrier");
        if (i < 20)
        {
            packet[22] ^= 1U;
            sbufSetRecalculateChecksum(buf, true); // Count the received bytes even when repair is pending.
        }
        tunnelPrevDownstreamPayload(source, line, buf);
    }
}

typedef enum
{
    kReportBeforeStop,
    kReportAtStop,
    kReportPingVariants,
    kReportFailureAtStop
} report_case_t;

static void checkReportContents(const char *path, bool variants);

static void checkReport(report_case_t scenario)
{
    const bool  downstream  = scenario != kReportBeforeStop;
    const bool  fail_open   = scenario == kReportFailureAtStop;
    const char *path        = "packetcounter_protocol_settings_test_report.txt";
    node_t      node        = nodePacketCounterGet();
    node.node_settings_json = cJSON_Parse("{\"source-ipv4-range\":\"198.51.100.10/32\","
                                          "\"protocol-number\":[\"TCP\",\"UDP\",253],"
                                          "\"expected-packets-per-ip\":10,"
                                          "\"output-file\":\"packetcounter_protocol_settings_test_report.txt\"}");
    require(node.node_settings_json != NULL, "report fixture did not parse");
    if (scenario == kReportPingVariants)
        require(cJSON_AddBoolToObject(node.node_settings_json, "include-ping-variants", true), "missing Ping setting");
    discard remove(path);

    twf_packet_workers_t workers;
    twfPacketWorkersSetup(&workers);
    tunnel_t *tunnel = packetcounterTunnelCreate(&node);
    require(tunnel != NULL, "report fixture creation failed");
    tunnel_t *source = tunnelCreate(NULL, 0, 0);
    require(source != NULL, "source creation failed");
    tunnel_t *nodes[] = {downstream ? tunnel : source, downstream ? source : tunnel};
    tunnelBind(nodes[0], nodes[1]);
    tunnel_chain_t *chain = twfChainCreateForWorkers(nodes, ARRAY_SIZE(nodes), true, getWorkersCount());
    tunnel->onPrepare(tunnel);
    line_t *line = tunnelchainGetWorkerPacketLine(chain, 0);
    if (downstream)
    {
        tunnelPrevDownstreamInit(source, line);
        tunnelPrevDownstreamEst(source, line);
        tunnelPacketPrevDownstreamPause(source, line);
        tunnelPacketPrevDownstreamResume(source, line);
    }
    else
    {
        tunnelNextUpstreamInit(source, line);
        tunnelNextUpstreamEst(source, line);
        tunnelPacketNextUpstreamPause(source, line);
        tunnelPacketNextUpstreamResume(source, line);
    }

    // All four malformed records carry a matching source and protocol at their usual offsets.
    submitPacket(source, line, 4, 28, 0);
    submitPacket(source, line, 8, 28, 0);
    submitPacket(source, line, 5, 27, 0);
    submitPacket(source, line, 5, 29, 0);
    const packetcounter_tstate_t *state = tunnelGetState(tunnel);
    require(state->unexpected_packets == 4 && state->received_counts[2] == 0,
            "malformed IPv4 records credited to a source");
    for (unsigned i = 0; i < 20; ++i)
        submitPacket(source, line, 5, 28, 0);
    submitPacket(source, line, 6, 28, 0); // IPv4 options
    submitPacket(source, line, 5, 28, IP_MF);
    if (scenario == kReportPingVariants)
        submitPingVariants(source, line);
    if (downstream)
    {
        // Shutdown before the reporting timer runs must still produce a report.
        tunnelPrevDownstreamFinish(source, line);
        require(! state->report_started, "packet Finish triggered a report");
    }
    else
    {
        packetcounterFinalizeReport(tunnel, false);
        submitPacket(source, line, 5, 28, 0);
        submitPacket(source, line, 4, 28, 0);
        require(state->received_counts[2] == 22 && state->unexpected_packets == 4,
                "late arrivals changed the reported counters");
        tunnelNextUpstreamFinish(source, line);
    }
    twfRequirePacketHold(line);

    // A directory at the report path prevents writes even when running as root.
    if (fail_open)
        require(createDirIfNotExists(path) == 0, "could not block the report path");
    worker_t *owner = getWorker(0);
    mutexInit(&owner->control_mutex);
    condmutexInit(&owner->control_condition_mutex);
    condvarInit(&owner->control_condition);
    GSTATE.application_shutdown = applicationShutdownCreate();
    require(GSTATE.application_shutdown && applicationShutdownCommitRuntime(), "shutdown controller setup failed");
    require(requestProgramShutdown(0) && applicationShutdownGetExitCode() == 0, "successful shutdown not accepted");
    ww_lifecycle_context_t context;
    require(applicationShutdownBeginCoordination(&context), "failed to claim report shutdown");
    tunnel->onQuiesceRequest(tunnel);
    applicationShutdownAdvancePhase(kApplicationShutdownQuiescingWorkers);
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        testWorkerBindWID(wid);
        twfBeginWorkerQuiesce(getWorker(wid));
        tunnel->onWorkerQuiesce(tunnel, wid);
    }
    testWorkerBindWID(0);
    applicationShutdownAdvancePhase(kApplicationShutdownQuiescingExternalProducers);
    tunnel->onQuiesceWait(tunnel);
    applicationShutdownAdvancePhase(kApplicationShutdownDrainingWorkers);
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        testWorkerBindWID(wid);
        twfDrainWorkerDispatch(getWorker(wid));
        tunnel->onWorkerStop(tunnel, wid);
    }
    testWorkerBindWID(0);
    applicationShutdownAdvancePhase(kApplicationShutdownStoppingComponents);
    tunnel->onStop(tunnel);

    if (fail_open)
    {
        // Make a retry visible as a new file.
        discard wwRmDir(path);
        require(! dirExists(path), "could not unblock the report path");
    }
    else
        checkReportContents(path, scenario == kReportPingVariants);

    applicationShutdownAdvancePhase(kApplicationShutdownDestroyingWorkers);
    contvarDestroy(&owner->control_condition);
    condmutexDestroy(&owner->control_condition_mutex);
    mutexDestroy(&owner->control_mutex);
    twfChainDestroy(chain);
    tunnelDestroy(source);
    twfPacketWorkersTeardown(&workers);
    int exit_code;
    require(applicationShutdownBeginFinalizing(&exit_code) && exit_code == (fail_open ? 1 : 0),
            "Stop selected the wrong final status for the report");
    packetcounterTunnelDestroy(tunnel, &context);
    require(! isFile(path), "Destroy repeated the report after Stop");
    applicationShutdownDestroy();
    GSTATE.application_shutdown = NULL;
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
}

static void checkReportContents(const char *path, bool variants)
{
    FILE *file = fopen(path, "rb");
    require(file != NULL, "report file was not written by Stop");
    char         report[4096];
    const size_t length = fread(report, 1, sizeof(report) - 1U, file);
    require(! ferror(file) && feof(file), "report could not be read completely");
    report[length] = '\0';
    require(fclose(file) == 0, "report file close failed");

    if (variants)
    {
        require(strstr(report, "expected-total-packets: 130\n") && strstr(report, "received-total-packets: 62\n") &&
                    strstr(report, "lost-total-packets: 100\n") && strstr(report, "unexpected-packets: 6\n"),
                "variant totals, fragment or wrong role credited incorrectly");
        require(strstr(report, "198.51.100.10 | 1 | 40 | 40 | 20 | 50.00%") &&
                    strstr(report, "1 | ping-echo-request | 10 | 20 | 0\n") &&
                    strstr(report, "1 | ping-echo-request-bad-checksum | 10 | 20 | 0\n") &&
                    strstr(report, "1 | ping-echo-reply | 10 | 0 | 10\n"),
                "duplicate requests masked loss or checksum variants were combined");
        require(remove(path) == 0, "report file removal failed");
        return;
    }
    require(! strstr(report, "ping-variant"), "ordinary report included Ping rows");
    require(strstr(report, "expected-total-packets: 30\n") != NULL, "report expected total is wrong");
    require(strstr(report, "received-total-packets: 22\n") != NULL, "report received total is wrong");
    require(strstr(report, "lost-total-packets: 20\n") != NULL, "report lost total is wrong");
    require(strstr(report, "unexpected-packets: 4\n") != NULL, "report unexpected total is wrong");
    const char *total = strstr(report, "198.51.100.10 | total | 30 | 22 | 20 | 66.67%");
    const char *tcp = strstr(report, "198.51.100.10 | 6 | 10 | 0 | 10 | 100.00% | [--------------------------------]");
    const char *udp = strstr(report, "198.51.100.10 | 17 | 10 | 0 | 10 | 100.00% | [--------------------------------]");
    const char *custom =
        strstr(report, "198.51.100.10 | 253 | 10 | 22 | 0 | 0.00% | [################################]");
    require(total != NULL && tcp != NULL && udp != NULL && custom != NULL, "report rows are wrong");
    require(total < tcp && tcp < udp && udp < custom, "report protocol rows are out of order");

    require(remove(path) == 0, "report file removal failed");
}

int main(void)
{
    testCaseSet("packetcounter_protocol_settings_test");
    const uint8_t single_tcp[] = {6};
    const uint8_t pair[]       = {6, 17};
    const uint8_t mixed[]      = {253, 1, 17, 6};
    const uint8_t custom_max[] = {255};
    uint8_t       all_protocols[255];
    for (uint16_t i = 0; i < 255; ++i)
    {
        all_protocols[i] = (uint8_t) i;
    }

    checkValid("\"TCP\"", single_tcp, 1);
    checkValid("6", single_tcp, 1);
    checkValid("[6,17]", pair, 2);
    checkValid("[\"TCP\",\"UDP\"]", pair, 2);
    checkValid("[253,\"ICMP\",\"UDP\",\"TCP\"]", mixed, 4);
    checkValid("255", custom_max, 1);
    checkValid("\"ALL\"", all_protocols, 255);

    checkInvalid(NULL);
    checkInvalid("[]");
    checkInvalid("[6,\"TCP\"]");
    checkInvalid("[17,17]");
    checkInvalid("[\"ALL\"]");
    checkInvalid("[\"ALL\",17]");
    checkInvalid("256");
    checkInvalid("-1");
    checkInvalid("6.5");
    checkInvalid("\"253\"");
    checkInvalid("\"SCTP\"");
    checkInvalid("true");
    checkReport(kReportBeforeStop);
    checkReport(kReportAtStop);
    checkReport(kReportPingVariants);
    checkReport(kReportFailureAtStop);

    return 0;
}
