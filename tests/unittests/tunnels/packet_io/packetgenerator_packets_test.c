/*
 * CTest waterwall.packetgenerator_packets_unit. Run the workers' contiguous
 * slices synchronously on an elapsed schedule so the sink can compare each
 * decoded carrier with its base packet. The timer fixture covers pacing.
 */
#include "PacketGenerator/interface.h"
#include "PacketGenerator/structure.h"
#include "PingCommon/ping6_wire.h"
#include "PingCommon/ping_ipv4.h"

#include "fixtures/packet_workers.h"
#include "fixtures/worker_shutdown.h"

typedef struct capture_s
{
    unsigned received;
    unsigned base_count;
    unsigned per_repeat;
    uint8_t  native_protocol;
    uint8_t  native[kPacketGeneratorTcpPacketLength];
    uint16_t native_length;
    uint8_t  echo_payload[sizeof(struct tcp_hdr) + 1];
} capture_t;

static void checkPing(sbuf_t *buf, unsigned index)
{
    static const uint8_t types[] = {8, 0, 3, 8};
    const uint8_t       *packet  = sbufGetRawPtr(buf);
    twfRequire(sbufGetLength(buf) >= IP_HLEN + kPingIpv4Overhead && packet[9] == IP_PROTO_ICMP &&
                   packet[IP_HLEN] == types[index] && packet[IP_HLEN + 1] == (index == 2 ? 3 : 0),
               "unexpected Ping type or code");
    const ping_ipv4_config_t server = {.role = kPingIpv4Server};
    if (index == 3)
    {
        twfRequire(pingipv4Decode(buf, &server, NULL, NULL) != NULL, "bad Ping checksum accepted");
        sbufSetRecalculateChecksum(buf, true);
    }
    twfRequire(pingipv4Decode(buf, &server, NULL, NULL) == NULL, "Ping carrier did not decode");
}

static bool checkPing6(capture_t *capture, sbuf_t *buf, unsigned index)
{
    ping6_wire_config_t server = {.mode = index < 3 ? kPing6WireDirect : kPing6WireIpv6InIpv4};
    if (server.mode == kPing6WireIpv6InIpv4)
        twfRequire(ping6wireParseIpv6Text("2001:db8::1", &server.peer_ipv6) &&
                       ping6wireParseIpv6Text("2001:db8::2", &server.local_ipv6),
                   "invalid fixture endpoints");

    ping6_wire_envelope_t    view;
    ping_wire_inbound_kind_t kind = ping6wireParseInbound(sbufGetRawPtr(buf), sbufGetLength(buf), &server, &view);
    if (index % 3 == 2)
    {
        twfRequire(kind == kPingWireInboundInvalidCarrier && ping6wireRecalculateCarrierChecksums(buf, &server),
                   "expected a Ping6 request with just a bad Echo checksum");
        kind = ping6wireParseInbound(sbufGetRawPtr(buf), sbufGetLength(buf), &server, &view);
    }
    twfRequire(view.sequence == 1U + capture->received / capture->per_repeat,
               "Ping6 sequence did not advance across repeats and sources");
    if (index % 3 == 1)
    {
        twfRequire(kind == kPingWireInboundEchoReply && GET_BE16(sbufGetRawPtr(buf) + 6) == 0 &&
                       view.icmp_payload_length == capture->native_length - IP_HLEN + 1 &&
                       memoryEqual(view.icmp_payload, capture->echo_payload, view.icmp_payload_length),
                   "Ping6 reply did not reflect the request payload");
        return false;
    }
    twfRequire(kind == kPingWireInboundEchoRequest && view.icmp_payload_length <= sizeof(capture->echo_payload),
               "invalid Ping6 request");
    memoryCopy(capture->echo_payload, view.icmp_payload, view.icmp_payload_length);
    twfRequire(ping6wireStripEchoRequest(buf, &view), "could not restore the native Ping6 packet");
    return true;
}

static input_result_t capturePacket(tunnel_t *sink, line_t *line, input_t *input)
{
    capture_t         *capture = tunnelGetState(sink);
    const unsigned     index   = capture->received % capture->per_repeat;
    const unsigned     source  = capture->received / (2 * capture->per_repeat);
    sbuf_t            *buf     = inputTake(input);
    const uint8_t     *packet  = sbufGetRawPtr(buf);
    ipv4_packet_view_t view;
    twfRequire(! sbufGetRecalculateChecksum(buf) && ipv4packetviewParseExact(packet, sbufGetLength(buf), &view) &&
                   view.ip_header_length == IP_HLEN && calcGenericChecksum(packet, IP_HLEN, 0) == 0,
               "expected a complete IPv4 packet with a valid header and no pending repair");
    twfRequire(GET_BE32(packet + 12) == UINT32_C(0xc6336400) + source && GET_BE32(packet + 16) == UINT32_C(0xc0000201),
               "wrong source or destination");
    if (index < capture->base_count)
    {
        const unsigned protocol = capture->base_count == 1 ? capture->native_protocol : index;
        twfRequire(view.protocol == protocol && view.ip_total_length == (protocol == IP_PROTO_TCP ? 40 : 28),
                   "base packet missing, reordered or resized");
        if (protocol == capture->native_protocol)
        {
            capture->native_length = view.ip_total_length;
            memoryCopy(capture->native, packet, capture->native_length);
        }
    }
    else
    {
        const unsigned variant = index - capture->base_count;
        bool           decoded = true;
        if (variant < 4)
            checkPing(buf, variant);
        else
            decoded = checkPing6(capture, buf, variant - 4);
        if (decoded)
            twfRequire(sbufGetLength(buf) == capture->native_length &&
                           memoryEqual(sbufGetRawPtr(buf), capture->native, capture->native_length),
                       "carrier changed the native packet");
    }
    ++capture->received;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void runPackets(tunnel_t *sender, uint8_t protocol, bool enabled)
{
    twf_packet_workers_t workers;
    twfPacketWorkersSetup(&workers);
    tunnel_t *sink = tunnelCreate(NULL, sizeof(capture_t), 0);
    twfRequire(sink != NULL, "sink construction failed");
    sink->fnInitU            = tunnelPrevDownstreamEst;
    sink->fnPayloadU         = capturePacket;
    capture_t *capture       = tunnelGetState(sink);
    capture->native_protocol = protocol == 0 ? IP_PROTO_ICMP : protocol;
    capture->base_count      = protocol == 0 ? 255 : 1;
    capture->per_repeat      = capture->base_count + (enabled ? 10 : 0);
    tunnelBind(sender, sink);
    tunnel_t            *path[]  = {sender, sink};
    tunnel_chain_t      *chain   = twfChainCreateForWorkers(path, ARRAY_SIZE(path), true, getWorkersCount());
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    sender->onPrepare(sender);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "PacketGenerator preparation failed");
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        testWorkerBindWID(wid);
        line_t *line = tunnelchainGetWorkerPacketLine(chain, wid);
        tunnelNextUpstreamInit(sender, line);
        packetgeneratorStartWorker(getWorker(wid), sender, NULL, NULL);
        twfRequireEqualU32(capture->received, (wid + 1U) * 2 * capture->per_repeat, "wrong packet count");
        twfRequirePacketHold(line);
    }
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        testWorkerBindWID(wid);
        twfBeginWorkerQuiesce(getWorker(wid));
        sender->onWorkerQuiesce(sender, wid);
    }
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        testWorkerBindWID(wid);
        twfDrainWorkerDispatch(getWorker(wid));
    }
    testWorkerBindWID(0);
    twfChainDestroy(chain);
    tunnelDestroy(sink);
    sender->onDestroy(sender, wwLifecycleProcessShutdown());
    twfPacketWorkersTeardown(&workers);
}

static void checkSetting(const char *mode, uint8_t protocol, const char *option)
{
    testCaseSet(mode);
    node_t node     = nodePacketGeneratorGet();
    cJSON *settings = cJSON_Parse("{\"source-ipv4-range\":\"198.51.100.0/31\",\"dest-ipv4\":\"192.0.2.1\","
                                  "\"duration-ms\":1,\"packets-per-ip\":2}");
    twfRequire(settings && cJSON_AddStringToObject(settings, "protocol-number", mode), "invalid fixture settings");
    if (protocol != IP_PROTO_ICMP)
    {
        cJSON_AddItemToObject(settings, "src-port", cJSON_CreateInt64(40123));
        cJSON_AddItemToObject(settings, "dest-port", cJSON_CreateInt64(40234));
    }
    cJSON *setting = option ? cJSON_Parse(option) : NULL;
    if (option)
        twfRequire(setting && cJSON_AddItemToObject(settings, "include-ping-variants", setting), "bad test option");
    node.node_settings_json = settings;
    tunnel_t *sender        = node.createHandle(&node);
    if (setting && ! cJSON_IsBool(setting))
        twfRequire(sender == NULL, "non-boolean include-ping-variants accepted");
    else
    {
        twfRequire(sender != NULL, "valid PacketGenerator configuration rejected");
        runPackets(sender, protocol, cJSON_IsTrue(setting));
    }
    cJSON_Delete(settings);
    memoryFree(node.type);
}

int main(void)
{
    checkSetting("UDP", IP_PROTO_UDP, NULL);
    checkSetting("ALL", 0, "false");
    checkSetting("ICMP", IP_PROTO_ICMP, "true");
    checkSetting("TCP", IP_PROTO_TCP, "true");
    checkSetting("UDP", IP_PROTO_UDP, "true");
    checkSetting("ALL", 0, "true");
    checkSetting("ICMP", IP_PROTO_ICMP, "1");
    checkSetting("ICMP", IP_PROTO_ICMP, "\"true\"");
    checkSetting("ICMP", IP_PROTO_ICMP, "null");
    return 0;
}
