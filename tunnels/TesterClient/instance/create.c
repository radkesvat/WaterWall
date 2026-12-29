#include "structure.h"

#include "loggers/network_logger.h"

static bool testerclientLoadUint8Setting(uint8_t *dest, const cJSON *settings, const char *key, int default_value,
                                         const char *json_path)
{
    int64_t             val    = 0;
    json_value_status_t status = jsonGetObjectIntegerInRange(settings, key, 0, UINT8_MAX, &val);
    if (status == kJsonValueMissing)
    {
        *dest = (uint8_t) default_value;
        return true;
    }
    if (status == kJsonValueInvalid)
    {
        LOGF("JSON Error: %s (int field) : expected a value between 0 and %u", json_path, (unsigned int) UINT8_MAX);
        return false;
    }

    *dest = (uint8_t) val;
    return true;
}

static uint8_t testerclientPacketIpv4ProtocolForTransport(testerclient_packet_ipv4_transport_e transport)
{
    switch (transport)
    {
    case kTesterClientPacketIpv4TransportTcp:
        return IP_PROTO_TCP;
    case kTesterClientPacketIpv4TransportUdp:
        return IP_PROTO_UDP;
    case kTesterClientPacketIpv4TransportIcmp:
        return IP_PROTO_ICMP;
    default:
        return kTesterClientPacketIpv4ProtocolDefault;
    }
}

static uint16_t testerclientPacketIpv4MinimumPacketSize(const testerclient_tstate_t *ts)
{
    switch (ts->packet_ipv4_transport)
    {
    case kTesterClientPacketIpv4TransportTcp:
        return (uint16_t) (sizeof(struct ip_hdr) + sizeof(struct tcp_hdr) + 1U);
    case kTesterClientPacketIpv4TransportUdp:
        return (uint16_t) (sizeof(struct ip_hdr) + sizeof(struct udp_hdr) + 1U);
    case kTesterClientPacketIpv4TransportIcmp:
        return (uint16_t) (sizeof(struct ip_hdr) + sizeof(struct icmp_echo_hdr) + 1U);
    default:
        return (uint16_t) (sizeof(struct ip_hdr) + 1U);
    }
}

static bool testerclientLoadPacketIpv4TransportSetting(testerclient_packet_ipv4_transport_e *dest,
                                                       const cJSON                          *packet_ipv4)
{
    char *transport = NULL;

    *dest = kTesterClientPacketIpv4TransportNone;

    if (! getStringFromJsonObject(&transport, packet_ipv4, "transport"))
    {
        return true;
    }

    if (stringCompare(transport, "tcp") == 0)
    {
        *dest = kTesterClientPacketIpv4TransportTcp;
    }
    else if (stringCompare(transport, "udp") == 0)
    {
        *dest = kTesterClientPacketIpv4TransportUdp;
    }
    else if (stringCompare(transport, "icmp") == 0)
    {
        *dest = kTesterClientPacketIpv4TransportIcmp;
    }
    else if (stringCompare(transport, "raw") == 0 || stringCompare(transport, "none") == 0)
    {
        *dest = kTesterClientPacketIpv4TransportNone;
    }
    else
    {
        LOGF("JSON Error: TesterClient->settings->packet-ipv4->transport (string field) : expected tcp, udp, icmp, "
             "raw, or none");
        memoryFree(transport);
        return false;
    }

    memoryFree(transport);
    return true;
}

static bool testerclientParseIpv4String(uint32_t *dest, const char *ipbuf, const char *json_path)
{
    ip4_addr_t parsed_ipv4;

    if (ip4AddrAddressToNetwork(ipbuf, &parsed_ipv4) == 0)
    {
        LOGF("JSON Error: %s (string field) : expected a single IPv4 address", json_path);
        return false;
    }

    *dest = ip4AddrGetU32(&parsed_ipv4);
    return true;
}

static bool testerclientLoadRequiredIpv4Setting(uint32_t *dest, const cJSON *settings, const char *key,
                                                const char *json_path)
{
    char *ipbuf = NULL;
    if (! getStringFromJsonObject(&ipbuf, settings, key))
    {
        LOGF("JSON Error: %s (string field) : expected an IPv4 address", json_path);
        return false;
    }

    const bool ok = testerclientParseIpv4String(dest, ipbuf, json_path);
    memoryFree(ipbuf);
    return ok;
}

static bool testerclientLoadPacketIpv4Settings(testerclient_tstate_t *ts, const cJSON *settings)
{
    const cJSON *packet_ipv4 = cJSON_GetObjectItemCaseSensitive(settings, "packet-ipv4");

    ts->packet_ipv4_mode               = false;
    ts->packet_ipv4_worker_affine_flow = false;
    ts->packet_ipv4_protocol           = kTesterClientPacketIpv4ProtocolDefault;
    ts->packet_ipv4_ttl                = kTesterClientPacketIpv4TtlDefault;
    ts->packet_ipv4_transport          = kTesterClientPacketIpv4TransportNone;
    atomicStoreRelaxed(&ts->packet_ipv4_identification, 0);

    if (packet_ipv4 == NULL)
    {
        return true;
    }

    if (! ts->packet_mode)
    {
        LOGF("TesterClient: settings->packet-ipv4 requires packet-mode=true");
        return false;
    }

    if (! checkJsonIsObjectAndHasChild(packet_ipv4))
    {
        LOGF("JSON Error: TesterClient->settings->packet-ipv4 (object field) : The object was empty or invalid");
        return false;
    }

    int  protocol_value = kTesterClientPacketIpv4ProtocolDefault;
    bool has_protocol   = getIntFromJsonObject(&protocol_value, packet_ipv4, "protocol");

    if (protocol_value < 0 || protocol_value > UINT8_MAX)
    {
        LOGF(
            "JSON Error: TesterClient->settings->packet-ipv4->protocol (int field) : expected a value between 0 and %u",
            (unsigned int) UINT8_MAX);
        return false;
    }

    ts->packet_ipv4_protocol = (uint8_t) protocol_value;

    if (! testerclientLoadRequiredIpv4Setting(
            &ts->packet_ipv4_source_addr, packet_ipv4, "source-ip", "TesterClient->settings->packet-ipv4->source-ip") ||
        ! testerclientLoadRequiredIpv4Setting(
            &ts->packet_ipv4_dest_addr, packet_ipv4, "dest-ip", "TesterClient->settings->packet-ipv4->dest-ip") ||
        ! testerclientLoadUint8Setting(&ts->packet_ipv4_ttl,
                                       packet_ipv4,
                                       "ttl",
                                       kTesterClientPacketIpv4TtlDefault,
                                       "TesterClient->settings->packet-ipv4->ttl") ||
        ! testerclientLoadPacketIpv4TransportSetting(&ts->packet_ipv4_transport, packet_ipv4))
    {
        return false;
    }

    if (ts->packet_ipv4_transport != kTesterClientPacketIpv4TransportNone)
    {
        uint8_t transport_protocol = testerclientPacketIpv4ProtocolForTransport(ts->packet_ipv4_transport);

        if (has_protocol && ts->packet_ipv4_protocol != transport_protocol)
        {
            LOGF("TesterClient: settings->packet-ipv4->protocol must match packet-ipv4->transport");
            return false;
        }

        ts->packet_ipv4_protocol = transport_protocol;
    }

    getBoolFromJsonObjectOrDefault(&ts->packet_ipv4_worker_affine_flow, packet_ipv4, "worker-affine-flow", false);

    /*
     * A worker-affine flow is selected by varying the request source port, which
     * only participates in flow affinity for the port-carrying transports.
     */
    if (ts->packet_ipv4_worker_affine_flow && ts->packet_ipv4_transport != kTesterClientPacketIpv4TransportTcp &&
        ts->packet_ipv4_transport != kTesterClientPacketIpv4TransportUdp)
    {
        LOGF("TesterClient: settings->packet-ipv4->worker-affine-flow requires transport tcp or udp");
        return false;
    }

    ts->packet_ipv4_mode = true;
    return true;
}

static bool testerclientLoadInitialDestContextProtocol(address_context_t *dest, const cJSON *protocol_json)
{
    char *protocol = NULL;
    if (! getStringFromJson(&protocol, protocol_json))
    {
        LOGF("JSON Error: TesterClient->settings->dest-context->protocol (string field) : expected tcp or udp");
        return false;
    }

    stringLowerCase(protocol);

    if (stringCompare(protocol, "tcp") == 0)
    {
        addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
        memoryFree(protocol);
        return true;
    }

    if (stringCompare(protocol, "udp") == 0)
    {
        addresscontextSetOnlyProtocol(dest, IP_PROTO_UDP);
        memoryFree(protocol);
        return true;
    }

    LOGF("JSON Error: TesterClient->settings->dest-context->protocol (string field) : expected tcp or udp");
    memoryFree(protocol);
    return false;
}

static bool testerclientLoadInitialDestContext(testerclient_tstate_t *ts, const cJSON *settings)
{
    const cJSON *dest_context = cJSON_GetObjectItemCaseSensitive(settings, "dest-context");
    if (dest_context == NULL)
    {
        ts->initial_dest_context_enabled = false;
        return true;
    }

    if (! checkJsonIsObjectAndHasChild(dest_context))
    {
        LOGF("JSON Error: TesterClient->settings->dest-context (object field) : The object was empty or invalid");
        return false;
    }

    address_context_t loaded = {0};

    const cJSON *address_json = cJSON_GetObjectItemCaseSensitive(dest_context, "address");
    if (address_json != NULL)
    {
        if (! cJSON_IsString(address_json) || address_json->valuestring == NULL ||
            stringLength(address_json->valuestring) == 0)
        {
            LOGF("JSON Error: TesterClient->settings->dest-context->address (string field) : expected a non-empty "
                 "IP address or domain");
            return false;
        }

        const char *address = address_json->valuestring;
        if (! addresscontextSetIpAddress(&loaded, address))
        {
            size_t len = stringLength(address);
            if (len > UINT8_MAX)
            {
                LOGF("JSON Error: TesterClient->settings->dest-context->address (string field) : domain length must "
                     "be at most %u",
                     (unsigned int) UINT8_MAX);
                return false;
            }
            addresscontextDomainSet(&loaded, address, (uint8_t) len);
        }
    }

    const cJSON *port_json = cJSON_GetObjectItemCaseSensitive(dest_context, "port");
    if (port_json != NULL)
    {
        if (! cJSON_IsNumber(port_json) || port_json->valueint <= 0 || port_json->valueint > UINT16_MAX)
        {
            LOGF("JSON Error: TesterClient->settings->dest-context->port (number field) : expected a valid port in "
                 "range [1, %u]",
                 (unsigned int) UINT16_MAX);
            addresscontextReset(&loaded);
            return false;
        }
        addresscontextSetPort(&loaded, (uint16_t) port_json->valueint);
    }

    const cJSON *protocol_json = cJSON_GetObjectItemCaseSensitive(dest_context, "protocol");
    if (protocol_json != NULL && ! testerclientLoadInitialDestContextProtocol(&loaded, protocol_json))
    {
        addresscontextReset(&loaded);
        return false;
    }

    addresscontextCopy(&ts->initial_dest_context, &loaded);
    addresscontextReset(&loaded);
    ts->initial_dest_context_enabled = true;
    return true;
}

tunnel_t *testerclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->onLineCleanup = testerclientCleanup;
    t->onProtocolProgress = testerclientBurstSettled;
    t->fnInitU         = &testerclientTunnelUpstreamInit;
    t->fnFinishU       = &testerclientTunnelUpstreamFinish;
    t->fnPayloadU      = &testerclientTunnelUpstreamPayload;
    t->fnPacketPauseU  = &testerclientTunnelUpstreamPause;
    t->fnPacketResumeU = &testerclientTunnelUpstreamResume;
    t->fnInitD         = &testerclientTunnelDownstreamInit;
    t->fnEstD          = &testerclientTunnelDownstreamEst;
    t->fnFinishD       = &testerclientTunnelDownstreamFinish;
    t->fnPayloadD      = &testerclientTunnelDownstreamPayload;

    t->onPrepare    = &testerclientTunnelOnPrepair;
    t->onWorkerStop = &testerclientTunnelOnWorkerStop;
    t->onDestroy    = &testerclientTunnelDestroy;

    testerclient_tstate_t *ts                     = tunnelGetState(t);
    const cJSON           *settings               = node->node_settings_json;
    int                    packet_start_delay_ms;
    int                    chunk_count;
    int                    max_payload_size;
    int                    split_payload_delay_ms;
    int                    split_payload_burst;

    getBoolFromJsonObjectOrDefault(&ts->allow_early_response, settings, "allow-early-response", false);
    getBoolFromJsonObjectOrDefault(&ts->packet_mode, settings, "packet-mode", false);
    node->layer_group = ts->packet_mode ? kNodeLayer3 : kNodeLayer4;
    if (ts->packet_mode)
    {
        t->fnPacketPauseD  = &testerclientTunnelDownstreamPause;
        t->fnPacketResumeD = &testerclientTunnelDownstreamResume;
        node->flags |= kNodeFlagHandlesPacketHeadInit;
        t->fnInitU = testerclientStartLine;
    }
    else
    {
        t->onRetryUpstream = testerclientOnProduce;
        t->onStart = testerclientTunnelOnStart;
    }
    getBoolFromJsonObjectOrDefault(&ts->packet_stateless, settings, "packet-stateless", false);
    getBoolFromJsonObjectOrDefault(&ts->packet_start_immediately, settings, "packet-start-immediately", false);
    getIntFromJsonObjectOrDefault(&packet_start_delay_ms, settings, "packet-start-delay-ms", 0);
    getIntFromJsonObjectOrDefault(&chunk_count, settings, "chunk-count", kTesterClientChunkCount);
    getIntFromJsonObjectOrDefault(&max_payload_size, settings, "max-payload-size", 0);
    getIntFromJsonObjectOrDefault(&split_payload_delay_ms,
                                  settings,
                                  "split-payload-delay-ms",
                                  ts->packet_mode ? 0 : kTesterClientSplitPayloadDelayMs);
    getIntFromJsonObjectOrDefault(
        &split_payload_burst, settings, "split-payload-burst", kTesterClientSplitPayloadBurst);

    if (packet_start_delay_ms < 0)
    {
        LOGF("JSON Error: TesterClient->settings->packet-start-delay-ms (int field) : expected a non-negative value");
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    ts->packet_start_delay_ms = (uint32_t) packet_start_delay_ms;

    if (chunk_count <= 0 || chunk_count > kTesterClientChunkCount)
    {
        LOGF("JSON Error: TesterClient->settings->chunk-count (int field) : expected a value between 1 and %u",
             (unsigned int) kTesterClientChunkCount);
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    ts->chunk_count = (uint8_t) chunk_count;

    if (max_payload_size < 0)
    {
        LOGF("JSON Error: TesterClient->settings->max-payload-size (int field) : expected a non-negative value");
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    ts->max_payload_size = (uint32_t) max_payload_size;

    if (split_payload_delay_ms < 0)
    {
        LOGF("JSON Error: TesterClient->settings->split-payload-delay-ms (int field) : expected a non-negative value");
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    ts->split_payload_delay_ms = (uint32_t) split_payload_delay_ms;

    if (split_payload_burst < 1)
    {
        LOGF("JSON Error: TesterClient->settings->split-payload-burst (int field) : expected a positive value");
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    ts->split_payload_burst = (uint32_t) split_payload_burst;

    if ((ts->packet_start_immediately || ts->packet_start_delay_ms > 0) && ! ts->packet_mode)
    {
        LOGF("TesterClient: packet-start-immediately and packet-start-delay-ms require packet-mode=true");
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->packet_stateless && ! ts->packet_mode)
    {
        LOGF("TesterClient: settings->packet-stateless requires packet-mode=true");
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->max_payload_size > 0 && ts->packet_stateless)
    {
        LOGF("TesterClient: settings->max-payload-size is not supported with packet-stateless=true");
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! testerclientLoadPacketIpv4Settings(ts, settings) || ! testerclientLoadInitialDestContext(ts, settings))
    {
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->packet_ipv4_mode && ts->max_payload_size > 0 &&
        ts->max_payload_size < testerclientPacketIpv4MinimumPacketSize(ts))
    {
        LOGF("TesterClient: settings->max-payload-size is too small for the configured packet-ipv4 headers");
        testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->packet_ipv4_worker_affine_flow)
    {
        ts->downstream_affinity = packetAffinityCreate(t, testerclientTunnelDownstreamPayloadAfterAffinity);
        if (ts->downstream_affinity == NULL)
        {
            LOGE("TesterClient: failed to initialize packet worker affinity");
            testerclientTunnelDestroy(t, wwLifecycleStartupRollback());
            return NULL;
        }
    }

    if (! ts->packet_mode)
    {
        const address_context_transport_t transport = addresscontextClassifyTransport(&ts->initial_dest_context);
        if (transport == kAddressContextTransportTcp)
            node->layer_group_next_node = kNodeLayer4Stream;
        else if (transport == kAddressContextTransportUdp)
            node->layer_group_next_node = kNodeLayer4Datagram;
        else
            addresscontextSetTransportOffer(&ts->initial_dest_context, kAddressContextTransportBoth);
    }
    return t;
}
