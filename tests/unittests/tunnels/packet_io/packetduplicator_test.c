/*
 * CTest waterwall.packetduplicator_unit. Real topology, worker packet lines and
 * pooled buffers. Only node lookup and random draws use Linux link wrappers.
 * The sinks keep their packets until all branches have received the input.
 */
#include "PacketDuplicator/interface.h"

#include "fixtures/callback_trace.h"
#include "fixtures/packet_workers.h"

static node_t     duplicator, targets[3];
static const char defaults[] = "{\"upstreams\":[{\"node\":\"one\"},{\"node\":\"two\"}]}";
static tunnel_t  *entry;
static sbuf_t    *received[ARRAY_SIZE(targets)], *returned;
static unsigned   draws;
static unsigned   entry_packets;

node_t *__wrap_nodemanagerGetConfigNodeByName(node_manager_config_t *cfg, const char *name);
node_t *__wrap_nodemanagerGetConfigNodeByName(node_manager_config_t *cfg, const char *name)
{
    discard cfg;
    for (size_t i = 0; i < ARRAY_SIZE(targets); ++i)
        if (strcmp(name, targets[i].name) == 0)
            return &targets[i];
    return strcmp(name, "dup") == 0 ? &duplicator : NULL;
}

uint32_t __wrap_fastRand32(void);
uint32_t __wrap_fastRand32(void)
{
    return draws++ == 0 ? UINT16_MAX : 0x1234;
}

static void checkInvalidSettings(void)
{
    twfSetCase("top-level next");
    duplicator.node_settings_json = cJSON_Parse(defaults);
    duplicator.next               = (char *) "one";
    twfRequire(duplicator.node_settings_json && ! duplicator.createHandle(&duplicator), "top-level next accepted");
    duplicator.next = NULL;
    // NodeManager leaves node->next unset for a non-string JSON field.
    duplicator.node_json = cJSON_Parse("{\"next\":null}");
    cJSON_AddItemToObject(duplicator.node_json, "settings", duplicator.node_settings_json);
    twfRequire(! duplicator.createHandle(&duplicator), "explicit null next accepted");
    cJSON_Delete(duplicator.node_json);
    duplicator.node_json = NULL;

    static const char *const invalid[] = {
        "{}",
        "{\"up1\":{\"node\":\"one\"},\"up2\":{\"node\":\"two\"}}",
        "{\"upstreams\":null}",
        "{\"upstreams\":[]}",
        "{\"upstreams\":{\"node\":\"one\"}}",
        "{\"upstreams\":[\"one\"]}",
        "{\"upstreams\":[{\"node\":\"one\"},{}]}",
        "{\"upstreams\":[{\"node\":\"\"}]}",
        "{\"upstreams\":[{\"node\":\"one\"},{\"node\":\"two\"},{\"node\":\"one\"}]}",
        "{\"upstreams\":[{\"node\":\"dup\"}]}",
        "{\"upstreams\":[{\"node\":\"one\"},{\"node\":\"missing\"}]}",
        "{\"upstreams\":[{\"node\":\"one\\u0000more\"}]}",
        "{\"upstreams\":[{\"node\":\"one\",\"ttl\":-1}]}",
        "{\"upstreams\":[{\"node\":\"one\"},{\"node\":\"two\",\"ttl\":256}]}",
        "{\"upstreams\":[{\"node\":\"one\",\"ttl\":1.5}]}",
        "{\"upstreams\":[{\"node\":\"one\",\"ttl\":null}]}",
        "{\"upstreams\":[{\"node\":\"one\",\"invalid-checksum\":1}]}",
        "{\"upstreams\":[{\"node\":\"one\",\"ttl\":0,\"ttl\":1}]}",
        "{\"upstreams\":[{\"node\":\"one\",\"invalid_checksum\":true}]}",
        "{\"upstreams\":[{\"node\":\"one\"}],\"up1\":{}}",
        "{\"upstreams\":[{\"node\":\"one\"}],\"upstreams\":[{\"node\":\"two\"}]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        twfSetCase(invalid[i]);
        duplicator.node_settings_json = cJSON_Parse(invalid[i]);
        twfRequire(duplicator.node_settings_json && ! duplicator.createHandle(&duplicator), "bad settings accepted");
        cJSON_Delete(duplicator.node_settings_json);
    }
}

static bool describeEntry(tunnel_t *target, topology_t *graph)
{
    return topologyBefore(graph, target, entry);
}

static input_result_t passEntry(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    discard line;
    ++entry_packets;
    inputForward(input);
    return kInputReady;
}

static input_result_t capture(tunnel_t *t, line_t *line, input_t *input)
{
    twfRequire(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), line), "delivery changed packet lines");
    sbuf_t **slot = &returned;
    for (size_t i = 0; i < ARRAY_SIZE(targets); ++i)
        if (t == targets[i].instance)
            slot = &received[i];
    twfRequire(*slot == NULL, "extra packet at endpoint");
    *slot = inputTake(input);
    return kInputReady;
}

/* IPv4 options and UDP with a known checksum. The identification makes
 * both 0 and 0xffff valid IP checksums when the TTL becomes 255. */
static const uint8_t packet[] = {
    0x46, 0, 0, 40, 0xcd, 0x8d, 0,    0,    64, 17, 0xbf, 0,    192, 0,    2,    1,    198,  51,   100,  1,
    1,    1, 0, 0,  4,    0xd2, 0x16, 0x2e, 0,  16, 0x5a, 0x72, 1,   0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
};

static sbuf_t *makePacket(line_t *line, const uint8_t *bytes, bool repair)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufAppendBytesInPlace(buf, bytes, sizeof(packet));
    sbufSetRecalculateChecksum(buf, repair);
    return buf;
}

static void checkUnchanged(line_t *line, sbuf_t **slot, const uint8_t *expected, bool repair)
{
    sbuf_t *buf = *slot;
    twfRequire(buf && sbufGetLength(buf) == sizeof(packet) && memoryEqual(sbufGetRawPtr(buf), expected, sizeof(packet)),
               "expected the complete original packet");
    twfRequire(sbufGetRecalculateChecksum(buf) == repair, "changed checksum repair request");
    lineReuseBuffer(line, buf);
    *slot = NULL;
}

static void checkCopy(line_t *line, sbuf_t **slot, const uint8_t *expected, uint8_t ttl, bool invalid, bool repair)
{
    sbuf_t *buf = *slot;
    twfRequire(buf && sbufGetLength(buf) == sizeof(packet), "missing or truncated packet");
    const uint8_t *bytes = sbufGetRawPtr(buf);
    twfRequire(bytes[8] == ttl && memoryEqual(bytes, expected, 8) && bytes[9] == expected[9] &&
                   memoryEqual(bytes + 12, expected + 12, sizeof(packet) - 12),
               "wrong TTL or unrelated packet edits");
    twfRequire((calcGenericChecksum(bytes, 24, 0) != 0) == invalid, "incorrect IPv4 header checksum");
    twfRequire(sbufGetRecalculateChecksum(buf) == repair, "wrong checksum repair request");
    lineReuseBuffer(line, buf);
    *slot = NULL;
}

static void checkOverrides(tunnel_t *head, line_t *line)
{
    uint8_t bytes[sizeof(packet)];
    memoryCopy(bytes, packet, sizeof(bytes));
    bytes[30] ^= 1; // The transport checksum may only be repaired on request.
    draws = 0;
    tunnelNextUpstreamPayload(head, line, makePacket(line, bytes, false));
    twfRequire(draws != 0 && received[0] != received[1] && received[1] != received[2] && received[0] != received[2],
               "missing random draw or independent copies");
    checkCopy(line, &received[0], bytes, 0, false, false);
    checkCopy(line, &received[1], bytes, 255, true, false);
    checkUnchanged(line, &received[2], bytes, false);

    tunnelNextUpstreamPayload(head, line, makePacket(line, bytes, true));
    checkCopy(line, &received[0], bytes, 0, false, true);
    checkCopy(line, &received[1], packet, 255, true, false);
    checkUnchanged(line, &received[2], bytes, true);

    bytes[29] = 4; // UDP repair fails. Only the invalidating branch needs it now.
    tunnelNextUpstreamPayload(head, line, makePacket(line, bytes, true));
    checkCopy(line, &received[0], bytes, 0, false, true);
    twfRequire(! received[1], "forwarded a copy after failed repair");
    checkUnchanged(line, &received[2], bytes, true);

    bytes[7]  = 1; // Non-initial fragment, so those bytes are opaque payload.
    bytes[10] = 0xbe;
    bytes[11] = 0xff;
    tunnelNextUpstreamPayload(head, line, makePacket(line, bytes, true));
    checkCopy(line, &received[0], bytes, 0, false, true);
    checkCopy(line, &received[1], bytes, 255, true, false);
    checkUnchanged(line, &received[2], bytes, true);
}

static void checkFraming(tunnel_t *head, line_t *line, size_t n)
{
    static const uint8_t malformed[][2] = {{0x60, 40}, {0x44, 40}, {0x46, 39}, {0x46, 41}};
    for (size_t i = 0; i < ARRAY_SIZE(malformed); ++i)
    {
        sbuf_t *buf               = makePacket(line, packet, false);
        sbufGetMutablePtr(buf)[0] = malformed[i][0];
        sbufGetMutablePtr(buf)[3] = malformed[i][1];
        tunnelNextUpstreamPayload(head, line, buf);
        twfRequire(! received[0] && ! received[1] && ! received[2], "non-IPv4 or malformed input reached a branch");
    }
    tunnelNextUpstreamPayload(head, line, bufferpoolGetSmallBuffer(lineGetBufferPool(line)));
    twfRequire(! received[0] && ! received[1] && ! received[2], "empty input reached a branch");
    sbuf_t *ipv6               = makePacket(line, packet, false);
    sbufGetMutablePtr(ipv6)[0] = 0x60;
    tunnelPrevDownstreamPayload(targets[n - 1].instance, line, ipv6);
    twfRequire(! returned, "downstream IPv6 escaped");
    for (size_t i = 0; i < n; ++i)
    {
        tunnelPrevDownstreamPayload(targets[i].instance, line, makePacket(line, packet, true));
        checkUnchanged(line, &returned, packet, true);
    }
}

enum scenario
{
    kIncompatible,
    kSingle,
    kDefaults,
    kInvalidateFirst,
    kInvalidateSecond
};

static void checkTraffic(tunnel_t *head, line_t *line, size_t n, enum scenario scenario)
{
    entry_packets = 0;
    if (scenario == kInvalidateSecond)
        checkOverrides(head, line);
    else if (scenario == kDefaults)
    {
        // A clear repair flag does not imply a valid incoming header checksum.
        uint8_t bytes[sizeof(packet)];
        memoryCopy(bytes, packet, sizeof(bytes));
        bytes[10] ^= 1;
        tunnelNextUpstreamPayload(head, line, makePacket(line, bytes, false));
        twfRequire(received[0] != received[1], "default branches shared a packet");
        checkUnchanged(line, &received[0], bytes, false);
        checkUnchanged(line, &received[1], bytes, false);
    }
    else
    {
        tunnelNextUpstreamPayload(head, line, makePacket(line, packet, false));
        if (scenario == kSingle)
            checkCopy(line, &received[0], packet, 127, false, false);
        else
        {
            checkCopy(line, &received[0], packet, 64, true, false);
            checkCopy(line, &received[1], packet, 255, false, false);
        }
    }
    checkFraming(head, line, n);
    twfRequire(entry_packets == (scenario == kInvalidateSecond ? 4U : 1U), "last target skipped its private helper");
}

static void checkChain(const char *settings, enum scenario scenario)
{
    const bool incompatible = scenario == kIncompatible;
    twfSetCase(incompatible ? "layer 4 branch refused" : settings);
    duplicator.node_settings_json = cJSON_Parse(settings);
    twfRequire(duplicator.node_settings_json != NULL, "parse settings");
    duplicator.instance = duplicator.createHandle(&duplicator);
    twfRequire(duplicator.instance, "constructor failed");

    const size_t n =
        (size_t) cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(duplicator.node_settings_json, "upstreams"));
    twfRequire(n >= 1 && n <= ARRAY_SIZE(targets), "fixture target count");
    twf_trace_t source = {0}, traces[ARRAY_SIZE(targets)] = {0};
    node_t      head_node = {.type                  = (char *) "Head",
                             .hash_next             = 1,
                             .flags                 = kNodeFlagChainHead,
                             .layer_group           = kNodeLayer3,
                             .layer_group_prev_node = kNodeLayerNone,
                             .layer_group_next_node = kNodeLayer3};
    node_t      helper    = {.type                  = (char *) "Entry",
                             .layer_group           = kNodeLayer3,
                             .layer_group_prev_node = kNodeLayer3,
                             .layer_group_next_node = kNodeLayer3};
    if (incompatible)
    {
        helper.layer_group = helper.layer_group_prev_node = helper.layer_group_next_node = kNodeLayer4;
        targets[n - 1].layer_group = targets[n - 1].layer_group_prev_node = kNodeLayer4;
    }
    tunnel_t *head                           = twfCreatePrevTunnel(&source);
    head->node                               = &head_node;
    head_node.instance                       = head;
    head->fnPayloadD                         = capture;
    tunnel_t *roots[2 + ARRAY_SIZE(targets)] = {duplicator.instance, head};
    for (size_t i = 0; i < n; ++i)
    {
        tunnel_t *sink      = twfCreateNextTunnel(&traces[i]);
        sink->node          = &targets[i];
        sink->fnPayloadU    = capture;
        targets[i].instance = sink;
        roots[i + 2]        = sink;
    }
    entry = packettunnelCreate(&helper, 0);
    twfRequire(entry, "private entry allocation failed");
    entry->fnPayloadU                   = passEntry;
    entry->fnPayloadD                   = tunnelDefaultDownstreamPayload;
    targets[n - 1].instance->onDescribe = describeEntry;

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_chain_t *chains[ARRAY_SIZE(roots)];
    size_t          count;
    bool            built = topologyBuild(roots, n + 2, getWorkersCount(), chains, &count);
    twfRequire(built == ! incompatible && count == (size_t) built, "incorrect topology result");
    if (built)
    {
        twfRequire(duplicator.instance->next == (n == 1 ? entry : targets[0].instance), "wrong primary entry");
        twfRequire(tunnelchainFinalize(chains[0]), "packet chain did not finalize");
        duplicator.instance->onPrepare(duplicator.instance);
        duplicator.instance->onStart(duplicator.instance);
    }
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)) == built, "unexpected startup result");
    if (built)
    {
        line_t *line = tunnelchainCheckedPacketLine(chains[0], 0, kPacketLineRequired);
        tunnelNextUpstreamInit(head, line);
        tunnelNextUpstreamEst(head, line);
        tunnelPacketNextUpstreamPause(head, line);
        tunnelPacketNextUpstreamResume(head, line);
        tunnelPrevDownstreamInit(targets[n - 1].instance, line);
        tunnelPrevDownstreamEst(targets[0].instance, line);
        tunnelPacketPrevDownstreamPause(targets[n - 1].instance, line);
        tunnelPacketPrevDownstreamResume(targets[n - 1].instance, line);
        checkTraffic(head, line, n, scenario);
        const bool finish_upstream = scenario != kDefaults;
        if (finish_upstream)
            tunnelNextUpstreamFinish(head, line);
        else
            tunnelPrevDownstreamFinish(targets[n - 1].instance, line);
        for (size_t i = 0; i < n; ++i)
            twfRequireEqualText(traces[i].seq, finish_upstream ? "IEURF" : "IEUR", "branch lifecycle");
        twfRequireEqualText(source.seq, finish_upstream ? "ieur" : "ieurf", "downstream lifecycle");
        twfRequirePacketHold(line);
        twfChainDestroy(chains[0]);
    }

    for (size_t i = 0; i < n + 2; ++i)
        tunnelDestroy(roots[i]);
    tunnelDestroy(entry);
    cJSON_Delete(duplicator.node_settings_json);
    duplicator.instance = NULL;
    for (size_t i = 0; i < n; ++i)
        targets[i].instance = NULL;
    targets[n - 1].layer_group = targets[n - 1].layer_group_prev_node = kNodeLayer3;
}

int main(void)
{
    twfSetCase("PacketDuplicator setup");
    initWLibc();
    twf_packet_workers_t workers;
    twfPacketWorkersSetup(&workers);
    duplicator                       = nodePacketDuplicatorGet();
    duplicator.hash_name             = 1;
    static const char *const names[] = {"one", "two", "three"};
    for (size_t i = 0; i < ARRAY_SIZE(targets); ++i)
    {
        targets[i] = (node_t) {.type                  = (char *) "Sink",
                               .name                  = (char *) names[i],
                               .hash_name             = i + 2,
                               .flags                 = kNodeFlagChainEnd,
                               .layer_group           = kNodeLayer3,
                               .layer_group_prev_node = kNodeLayer3,
                               .layer_group_next_node = kNodeLayerNone};
    }
    checkInvalidSettings();
    checkChain(defaults, kIncompatible);
    checkChain("{\"upstreams\":[{\"node\":\"one\",\"ttl\":127}]}", kSingle);
    checkChain(defaults, kDefaults);
    checkChain("{\"upstreams\":[{\"node\":\"one\",\"invalid-checksum\":true},{\"node\":\"two\",\"ttl\":255}]}",
               kInvalidateFirst);
    checkChain("{\"upstreams\":[{\"node\":\"one\",\"ttl\":0,\"invalid-checksum\":false},"
               "{\"node\":\"two\",\"ttl\":255,\"invalid-checksum\":true},{\"node\":\"three\"}]}",
               kInvalidateSecond);
    memoryFree(duplicator.type);
    twfPacketWorkersTeardown(&workers);
    return 0;
}
