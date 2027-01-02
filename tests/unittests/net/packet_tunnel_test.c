/*
 * Covers: both directions on one chain-owned packet line. Sample holds and
 * references inside the endpoint so a temporary synchronous retain is visible.
 * Cases: testPacketTunnelLifecycleCallbacksPassThrough, testAnchorPublication, testFragmentPolicySettings
 * CTest: waterwall.packet_tunnel_unit
 */
#include "wwapi.h"

#include "fixtures/packet_workers.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

typedef enum callback_kind_e
{
    kCallbackNone,
    kCallbackInit,
    kCallbackEst,
    kCallbackFinish,
    kCallbackPause,
    kCallbackResume,
} callback_kind_t;

typedef void (*lifecycle_callback_t)(tunnel_t *, line_t *);

static callback_kind_t observed_kind;
static tunnel_t       *observed_tunnel;
static line_t         *observed_line;
static unsigned        observed_holds;
static uint32_t        observed_refs;

static void recordCallback(tunnel_t *t, line_t *l, callback_kind_t kind)
{
    require(observed_kind == kCallbackNone, "packet lifecycle event delivered twice");
    observed_kind   = kind;
    observed_tunnel = t;
    observed_line   = l;
    observed_holds  = l->lifetime_holds;
    observed_refs   = atomicLoadU32Relaxed(&l->allocation_refs);
}

static void recordInit(tunnel_t *t, line_t *l)
{
    recordCallback(t, l, kCallbackInit);
}

static void recordEst(tunnel_t *t, line_t *l)
{
    recordCallback(t, l, kCallbackEst);
}

static void recordFinish(tunnel_t *t, line_t *l)
{
    recordCallback(t, l, kCallbackFinish);
}

static void recordPause(tunnel_t *t, line_t *l)
{
    recordCallback(t, l, kCallbackPause);
}

static void recordResume(tunnel_t *t, line_t *l)
{
    recordCallback(t, l, kCallbackResume);
}

static void installRecorders(tunnel_t *t)
{
    t->fnInitU   = recordInit;
    t->fnInitD   = recordInit;
    t->fnEstU    = recordEst;
    t->fnEstD    = recordEst;
    t->fnFinishU = recordFinish;
    t->fnFinishD = recordFinish;
    t->fnPacketPauseU  = recordPause;
    t->fnPacketPauseD  = recordPause;
    t->fnPacketResumeU = recordResume;
    t->fnPacketResumeD = recordResume;
}

static void testPacketTunnelLifecycleCallbacksPassThrough(void)
{
    tunnel_t *prev          = tunnelCreate(NULL, 0, 0);
    tunnel_t *packet_tunnel = packettunnelCreate(NULL, 1);
    tunnel_t *next          = tunnelCreate(NULL, 0, 0);

    require(prev != NULL && packet_tunnel != NULL && next != NULL, "failed to create lifecycle test tunnels");
    require(tunnelGetStateSize(packet_tunnel) >= 1 && tunnelGetLineStateSize(packet_tunnel) == 0,
            "a packet tunnel must reserve only its tunnel state");
    require(packettunnelCreate(NULL, SIZE_MAX) == NULL, "unrepresentable packet tunnel state was accepted");

    tunnelBind(prev, packet_tunnel);
    tunnelBind(packet_tunnel, next);
    installRecorders(prev);
    installRecorders(next);

    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {prev, packet_tunnel, next}, 3, true);
    line_t         *line  = tunnelchainGetWorkerPacketLine(chain, 0);
    twfRequirePacketHold(line);
    require(atomicLoadU32Relaxed(&line->allocation_refs) == 1, "new packet line lacks a single chain reference");
    const struct
    {
        callback_kind_t      kind;
        lifecycle_callback_t upstream, downstream;
    } events[] = {{kCallbackInit, tunnelUpstreamInit, tunnelDownstreamInit},
                  {kCallbackEst, tunnelUpstreamEst, tunnelDownstreamEst},
                  {kCallbackPause, tunnelPacketUpstreamPause, tunnelPacketDownstreamPause},
                  {kCallbackResume, tunnelPacketUpstreamResume, tunnelPacketDownstreamResume},
                  {kCallbackFinish, tunnelUpstreamFinish, tunnelDownstreamFinish}};
    // Both Init directions and both Finish directions reuse the very same line.
    for (unsigned bypass = 0; bypass < 2; ++bypass)
    {
        if (bypass)
            tunnelBypassLine(packet_tunnel, line);
        for (size_t i = 0; i < ARRAY_SIZE(events); ++i)
        {
            for (unsigned up = 0; up < 2; ++up)
            {
                observed_kind = kCallbackNone;
                (up ? events[i].upstream : events[i].downstream)(packet_tunnel, line);
                require(observed_kind == events[i].kind && observed_line == line &&
                            observed_tunnel == (up ? next : prev),
                        "packet tunnel changed the event, direction or line");
                require(observed_holds == (bypass ? 2u : 3u), "packet bypass did not skip the disabled handler");
                require(observed_refs == 1, "synchronous packet dispatch took a physical reference");
                require(! tunnelIsTransparentForLine(packet_tunnel, line) &&
                            lineCanStartWork(line, packet_tunnel) == ! bypass,
                        "packet lifecycle event changed the bypass");
                twfRequirePacketHold(line);
                require(atomicLoadU32Relaxed(&line->allocation_refs) == 1 && lineRunnableEventCount(line) == 0,
                        "packet delivery retained a queue entry or physical reference");
            }
        }
    }

    require(packet_tunnel->fnPayloadU != tunnelDefaultUpstreamPayload,
            "packet tunnel unexpectedly inherited the upstream payload pass-through");
    require(packet_tunnel->fnPayloadD != tunnelDefaultDownstreamPayload,
            "packet tunnel unexpectedly inherited the downstream payload pass-through");

    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(packet_tunnel);
    tunnelDestroy(prev);
}

static void testFragmentPolicySettings(void)
{
    static const struct
    {
        const char              *json;
        device_fragment_policy_t expected;
    } cases[] = {
        {"{}", kDeviceFragmentReassemble},
        {"{\"fragment-policy\":\"reassemble\"}", kDeviceFragmentReassemble},
        {"{\"fragment-policy\":\"preserve-fragments\"}", kDeviceFragmentPreserve},
        {"{\"fragment-policy\":null}", kDeviceFragmentPolicyUnset},
        {"{\"fragment-policy\":false}", kDeviceFragmentPolicyUnset},
        {"{\"fragment-policy\":0}", kDeviceFragmentPolicyUnset},
        {"{\"fragment-policy\":[]}", kDeviceFragmentPolicyUnset},
        {"{\"fragment-policy\":{}}", kDeviceFragmentPolicyUnset},
        {"{\"fragment-policy\":\"\"}", kDeviceFragmentPolicyUnset},
        {"{\"fragment-policy\":\"invalid\"}", kDeviceFragmentPolicyUnset},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        cJSON *settings = cJSON_Parse(cases[i].json);
        require(settings != NULL, "failed to parse fragment policy settings");
        device_fragment_policy_t policy   = kDeviceFragmentPolicyUnset;
        const bool               accepted = packettunnelReadFragmentPolicy(settings, &policy);
        require(accepted == (cases[i].expected != kDeviceFragmentPolicyUnset),
                "fragment policy setting was incorrectly accepted or rejected");
        if (accepted)
        {
            require(policy == cases[i].expected, "fragment policy default or explicit value was not retained");
        }
        cJSON_Delete(settings);
    }
}

static bool checksumValid(const uint8_t *bytes, uint32_t length)
{
    uint32_t sum = 0;
    for (uint32_t i = 0; i < length; i += 2)
        sum += ((uint32_t) bytes[i] << 8) | (i + 1 < length ? bytes[i + 1] : 0);
    while (sum >> 16)
        sum = (sum & UINT32_C(0xffff)) + (sum >> 16);
    return sum == UINT32_C(0xffff);
}

static sbuf_t *makeChecksumPacket(void)
{
    sbuf_t *buf = sbufCreate(28);
    sbufSetLength(buf, 28);
    uint8_t *bytes = sbufGetMutablePtr(buf);
    memoryZero(bytes, 28);
    bytes[0]  = 0x45;
    bytes[8]  = 64;
    bytes[9]  = 1;
    bytes[20] = 8;
    bytes[27] = 1;
    PUT_BE16(bytes + 2, 28);
    PUT_BE32(bytes + 12, UINT32_C(0xc0000201));
    PUT_BE32(bytes + 16, UINT32_C(0xc6336401));
    return buf;
}

static void testBufferChecksumRequests(void)
{
    sbuf_t *marked   = makeChecksumPacket();
    sbuf_t *unmarked = sbufDuplicate(marked);
    uint8_t original[28];
    memoryCopy(original, sbufGetRawPtr(unmarked), sizeof(original));
    sbufSetRecalculateChecksum(marked, true);
    require(packettunnelConsumeChecksumRequest(marked), "marked ICMP packet was refused");
    require(! sbufGetRecalculateChecksum(marked), "successful repair left a request");
    const uint8_t *repaired = sbufGetRawPtr(marked);
    require(checksumValid(repaired, 20) && checksumValid(repaired + 20, 8),
            "repair did not produce valid IPv4 and ICMP checksums");
    require(packettunnelConsumeChecksumRequest(unmarked), "structurally valid unmarked packet was refused");
    require(memcmp(original, sbufGetRawPtr(unmarked), sizeof(original)) == 0,
            "unrequested checksum corruption was changed");

    for (unsigned invalid = 0; invalid < 6; ++invalid)
    {
        for (unsigned requested = 0; requested < 2; ++requested)
        {
            sbuf_t  *bad   = makeChecksumPacket();
            uint8_t *bytes = sbufGetMutablePtr(bad);
            switch (invalid)
            {
            case 0:
                sbufSetLength(bad, 19);
                break;
            case 1:
                bytes[0] = 0x65;
                break;
            case 2:
                bytes[0] = 0x44;
                break;
            case 3:
                PUT_BE16(bytes + 2, 27);
                break;
            case 4:
                PUT_BE16(bytes + 2, 29);
                break;
            case 5:
                bytes[0] = 0x4f;
                break;
            }
            sbufSetRecalculateChecksum(bad, requested != 0);
            require(! packettunnelConsumeChecksumRequest(bad), "malformed packet passed checksum boundary");
            require(! sbufGetRecalculateChecksum(bad), "terminal refusal retained a request");
            sbufDestroy(bad);
            require(! sbufGetRecalculateChecksum(unmarked), "dropped packet changed another packet's request");
        }
    }
    sbufSetRecalculateChecksum(marked, true);
    require(packettunnelTakeChecksumRequest(marked) && ! packettunnelTakeChecksumRequest(marked),
            "taking a request did not clear exactly that buffer");
    sbufDestroy(unmarked);
    sbufDestroy(marked);
}

static void testOpaqueFlowModeSettings(void)
{
    static const struct
    {
        const char               *value;
        bool                      valid;
        device_opaque_flow_mode_t expected;
    } cases[] = {{NULL, true, kDeviceOpaqueFlowPrefix},
                 {"\"prefix\"", true, kDeviceOpaqueFlowPrefix},
                 {"\"peer\"", true, kDeviceOpaqueFlowPeer},
                 {"\"spread\"", true, kDeviceOpaqueFlowSpread},
                 {"\"auto\"", true, kDeviceOpaqueFlowAuto},
                 {"null", false, kDeviceOpaqueFlowPrefix},
                 {"true", false, kDeviceOpaqueFlowPrefix},
                 {"0", false, kDeviceOpaqueFlowPrefix},
                 {"[]", false, kDeviceOpaqueFlowPrefix},
                 {"{}", false, kDeviceOpaqueFlowPrefix},
                 {"\"\"", false, kDeviceOpaqueFlowPrefix},
                 {"\"Prefix\"", false, kDeviceOpaqueFlowPrefix},
                 {"\"unknown\"", false, kDeviceOpaqueFlowPrefix},
                 {"\"prefix\\u0000suffix\"", false, kDeviceOpaqueFlowPrefix},
                 {"\"peer\\u0000suffix\"", false, kDeviceOpaqueFlowPrefix},
                 {"\"spread\\u0000suffix\"", false, kDeviceOpaqueFlowPrefix},
                 {"\"auto\\u0000suffix\"", false, kDeviceOpaqueFlowPrefix}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        cJSON *settings = cJSON_CreateObject();
        if (cases[i].value != NULL)
        {
            require(cJSON_AddItemToObject(settings, "opaque-flow-mode", cJSON_Parse(cases[i].value)),
                    "could not create opaque mode setting");
        }
        device_opaque_flow_mode_t mode = kDeviceOpaqueFlowAuto;
        require(packettunnelReadOpaqueFlowMode(settings, &mode) == cases[i].valid,
                "opaque mode setting accepted or rejected incorrectly");
        if (cases[i].valid)
        {
            require(mode == cases[i].expected, "opaque mode default or explicit request changed");
        }
        cJSON_Delete(settings);
    }

    const char *const invalid_keys[] = {"{\"opaque-flow-mode\\u0000suffix\":\"peer\"}",
                                        "{\"opaque-flow-mode\":\"prefix\",\"opaque-flow-mode\\u0000suffix\":\"peer\"}"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid_keys); ++i)
    {
        cJSON *settings = cJSON_Parse(invalid_keys[i]);
        require(settings != NULL, "could not parse embedded-NUL opaque mode key");
        device_opaque_flow_mode_t mode = kDeviceOpaqueFlowAuto;
        require(! packettunnelReadOpaqueFlowMode(settings, &mode), "opaque mode accepted an embedded-NUL key suffix");
        cJSON_Delete(settings);
    }
}

static input_result_t unusedAnchorPayload(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    discard line;
    inputDrop(input);
    return kInputReady;
}

static sbuf_t *published_packet;

static input_result_t receiveAnchorPacket(tunnel_t *t, line_t *line, input_t *input)
{
    require(t == observed_tunnel && line == observed_line, "device publication selected the wrong target");
    require(atomicLoadU32Relaxed(&line->allocation_refs) == 1, "device publication retained the packet line");
    require(! inputStream(input) && inputHasItem(input) && ! inputIsRetry(input),
            "a device packet became a stream fragment or a retry");
    sbuf_t *packet = inputTake(input);
    require(packet == published_packet && sbufGetRecalculateChecksum(packet) && ! inputHasItem(input),
            "packet relay changed the buffer, checksum request or item boundary");
    published_packet = NULL;
    lineReuseBuffer(line, packet);
    return kInputReady;
}

static void testAnchorPublication(void)
{
    tunnel_t *with_line_state = tunnelCreate(NULL, sizeof(packet_lifecycle_anchor_t), 1);
    require(with_line_state != NULL, "could not create tunnel with line state");
    require(! packettunnelConfigureLifecycleAnchor(
                with_line_state, "invalid", unusedAnchorPayload, kPacketLifecycleAnchorPublishUpstream),
            "a generic tunnel with line state became a packet anchor");
    tunnelDestroy(with_line_state);

    tunnel_t *left  = packettunnelCreate(NULL, sizeof(packet_lifecycle_anchor_t));
    tunnel_t *relay = tunnelCreate(NULL, 0, 0);
    tunnel_t *right = packettunnelCreate(NULL, sizeof(packet_lifecycle_anchor_t));
    require(left && relay && right, "could not create device anchors");
    tunnelBind(left, relay);
    tunnelBind(relay, right);
    require(packettunnelConfigureLifecycleAnchor(
                left, "left", receiveAnchorPacket, kPacketLifecycleAnchorPublishUpstream) &&
                packettunnelConfigureLifecycleAnchor(
                    right, "right", receiveAnchorPacket, kPacketLifecycleAnchorPublishDownstream) &&
                packettunnelLifecycleAnchorBind(left) && packettunnelLifecycleAnchorBind(right),
            "could not bind device publication");
    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {left, relay, right}, 3, true);
    observed_line         = tunnelchainGetWorkerPacketLine(chain, 0);
    for (unsigned up = 0; up < 2; ++up)
    {
        observed_tunnel  = up ? right : left;
        published_packet = makeChecksumPacket();
        sbufSetRecalculateChecksum(published_packet, true);
        packettunnelLifecycleAnchorPublish(up ? left : right, observed_line, published_packet);
        require(! published_packet, "device publication failed to settle the packet");
        twfRequirePacketHold(observed_line);
    }
    twfChainDestroy(chain);
    tunnelDestroy(right);
    tunnelDestroy(relay);
    tunnelDestroy(left);
}

static void testOpaqueFlowModeResolution(void)
{
    static const struct
    {
        packet_lifecycle_anchor_direction_t direction;
        const char                         *type;
        const char                         *name;
        device_opaque_flow_mode_t           expected;
    } cases[] = {
        {kPacketLifecycleAnchorPublishUpstream, "PingServer", "decoder", kDeviceOpaqueFlowPeer},
        {kPacketLifecycleAnchorPublishDownstream, "PingClient", "decoder", kDeviceOpaqueFlowPeer},
        {kPacketLifecycleAnchorPublishUpstream, "Ping6Server", "decoder", kDeviceOpaqueFlowPeer},
        {kPacketLifecycleAnchorPublishDownstream, "Ping6Client", "decoder", kDeviceOpaqueFlowPeer},
        {kPacketLifecycleAnchorPublishUpstream, "Ping6Client", "Ping6Server", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishDownstream, "Ping6Server", "Ping6Client", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishUpstream, "IpManipulator", "Ping6Server", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishDownstream, "IpManipulator", "Ping6Client", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishUpstream, "Ping6ServerWrapper", "Ping6Server", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishDownstream, "Ping6ClientWrapper", "Ping6Client", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishUpstream, "PingClient", "PingServer", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishDownstream, "PingServer", "PingClient", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishUpstream, "IpManipulator", "PingServer", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishDownstream, "IpManipulator", "PingClient", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishUpstream, "RawSocket", "PingServer", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishDownstream, "RawSocket", "PingClient", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishUpstream, "PingServerWrapper", "PingServer", kDeviceOpaqueFlowPrefix},
        {kPacketLifecycleAnchorPublishDownstream, "PingClientWrapper", "PingClient", kDeviceOpaqueFlowPrefix}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        node_t    peer_node       = {.name = (char *) cases[i].name, .type = (char *) cases[i].type};
        char      upstream_type[] = "PingServer", downstream_type[] = "PingClient";
        node_t    far_node = {.type = cases[i].direction == kPacketLifecycleAnchorPublishUpstream ? upstream_type
                                                                                                  : downstream_type};
        tunnel_t *device   = packettunnelCreate(NULL, sizeof(packet_lifecycle_anchor_t));
        tunnel_t *peer     = packettunnelCreate(&peer_node, 0);
        tunnel_t *far      = packettunnelCreate(&far_node, 0);
        require(device != NULL && peer != NULL && far != NULL, "cannot create opaque topology fixture");
        if (cases[i].direction == kPacketLifecycleAnchorPublishUpstream)
        {
            tunnelBind(device, peer);
            tunnelBind(peer, far);
        }
        else
        {
            tunnelBind(far, peer);
            tunnelBind(peer, device);
        }
        require(packettunnelConfigureLifecycleAnchor(device, "fixture", unusedAnchorPayload, cases[i].direction) &&
                    packettunnelLifecycleAnchorBind(device),
                "cannot bind opaque topology fixture");
        const char *reason = NULL;
        require(packettunnelResolveOpaqueFlowMode(device, kDeviceOpaqueFlowAuto, &reason) == cases[i].expected &&
                    reason != NULL && reason[0] != '\0',
                "auto selected wrong mode for receive direction and exact immediate type");
        if (cases[i].expected == kDeviceOpaqueFlowPrefix)
        {
            require(stringCompare(reason, "no direct Ping decoder in receive direction") == 0,
                    "non-decoder auto mode changed its legacy diagnostic reason");
        }
        for (device_opaque_flow_mode_t explicit_mode = kDeviceOpaqueFlowPrefix;
             explicit_mode <= kDeviceOpaqueFlowSpread;
             ++explicit_mode)
        {
            require(packettunnelResolveOpaqueFlowMode(device, explicit_mode, &reason) == explicit_mode,
                    "decoder adjacency overrode explicit mode or omitted prefix");
        }
        tunnelDestroy(far);
        tunnelDestroy(peer);
        tunnelDestroy(device);
    }
}

int main(void)
{
    testCaseSet("packet_tunnel_test");
    twf_packet_workers_t workers;
    twfPacketWorkersSetup(&workers);
    testPacketTunnelLifecycleCallbacksPassThrough();
    testAnchorPublication();
    twfPacketWorkersTeardown(&workers);
    testFragmentPolicySettings();
    testOpaqueFlowModeSettings();
    testOpaqueFlowModeResolution();
    testBufferChecksumRequests();
    return 0;
}
