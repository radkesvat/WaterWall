/*
 * Covers: HalfDuplexClient path configuration and topology construction.
 * Setup: real constructors, topology builder and layer solver. Only config-node lookup
 * is wrapped. Synthetic branch helpers use the same description API as DNS.
 * Cases: default, distinct and identical targets in either order, helper entries,
 * invalid fields, missing nodes, cycles, occupied branches, packet-only inputs
 * and datagram-only targets on either transport.
 * Limits: runtime callback routing is covered by the framing/reentrant suites;
 * real connectors are covered by the loopback integration test.
 * CTest: waterwall.halfduplexclient_paths_unit
 */
#include "HalfDuplexClient/interface.h"
#include "HalfDuplexClient/structure.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static node_t   *configured_nodes[4];
static tunnel_t *helpers[2];

node_t *__wrap_nodemanagerGetConfigNodeByHash(node_manager_config_t *config, hash_t hash);
node_t *__wrap_nodemanagerGetConfigNodeByName(node_manager_config_t *config, const char *name);

node_t *__wrap_nodemanagerGetConfigNodeByHash(node_manager_config_t *config, hash_t hash)
{
    discard config;
    for (size_t i = 0; i < ARRAY_SIZE(configured_nodes); ++i)
        if (configured_nodes[i] != NULL && configured_nodes[i]->hash_name == hash)
            return configured_nodes[i];
    return NULL;
}

node_t *__wrap_nodemanagerGetConfigNodeByName(node_manager_config_t *config, const char *name)
{
    return __wrap_nodemanagerGetConfigNodeByHash(config, calcHashBytes(name, stringLength(name)));
}

static node_t makeNode(const char *name, unsigned flags)
{
    return (node_t) {.name                  = (char *) name,
                     .type                  = (char *) "test",
                     .hash_name             = calcHashBytes(name, stringLength(name)),
                     .flags                 = flags | kNodeFlagSupportsSplice,
                     .can_have_prev         = true,
                     .can_have_next         = true,
                     .layer_group           = kNodeLayer4,
                     .layer_group_prev_node = kNodeLayer4,
                     .layer_group_next_node = kNodeLayer4};
}

static void setConfig(node_t *node, const char *json)
{
    node->node_json = cJSON_Parse(json);
    require(node->node_json != NULL, "fixture JSON failed to parse");
    node->node_settings_json = cJSON_GetObjectItemCaseSensitive(node->node_json, "settings");
    node->next               = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(node->node_json, "next"));
    node->hash_next          = node->next != NULL ? calcHashBytes(node->next, stringLength(node->next)) : 0;
}

static void caseSettings(void)
{
    node_t client       = makeNode("client", 0);
    node_t upload       = makeNode("upload", kNodeFlagChainEnd);
    node_t download     = makeNode("download", kNodeFlagChainEnd);
    configured_nodes[0] = &client;
    configured_nodes[1] = &upload;
    configured_nodes[2] = &download;
    const struct
    {
        const char *json;
        bool        valid;
    } cases[] = {
        {"{\"next\":\"upload\"}", true},
        {"{\"next\":\"upload\",\"settings\":{}}", true},
        {"{\"settings\":{\"upload\":\"upload\",\"download\":\"download\"}}", true},
        {"{\"settings\":{\"upload\":\"upload\",\"download\":\"upload\"}}", true},
        {"{}", false},
        {"{\"next\":null}", false},
        {"{\"next\":42}", false},
        {"{\"next\":\"\"}", false},
        {"{\"next\":\"upload\\u0000suffix\"}", false},
        {"{\"next\":\"upload\",\"settings\":[]}", false},
        {"{\"settings\":{\"upload\":\"upload\"}}", false},
        {"{\"next\":\"upload\",\"settings\":{\"download\":\"download\"}}", false},
        {"{\"settings\":{\"upload\":null,\"download\":null}}", false},
        {"{\"settings\":{\"upload\":\"upload\",\"download\":false}}", false},
        {"{\"settings\":{\"upload\":\"\",\"download\":\"download\"}}", false},
        {"{\"settings\":{\"upload\":\"upload\",\"download\":\"\"}}", false},
        {"{\"settings\":{\"upload\":\"upload\\u0000suffix\",\"download\":\"download\"}}", false},
        {"{\"settings\":{\"upload\":\"missing\",\"download\":\"download\"}}", false},
        {"{\"settings\":{\"upload\":\"upload\",\"download\":\"missing\"}}", false},
        {"{\"settings\":{\"upload\":\"client\",\"download\":\"download\"}}", false},
        {"{\"settings\":{\"upload\":\"upload\",\"download\":\"client\"}}", false},
        {"{\"next\":\"upload\",\"settings\":{\"upload\":\"upload\",\"download\":\"download\"}}", false},
        {"{\"next\":null,\"settings\":{\"upload\":\"upload\",\"download\":\"download\"}}", false},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        testCaseSet(cases[i].json);
        setConfig(&client, cases[i].json);
        tunnel_t *t = halfduplexclientTunnelCreate(&client);
        require((t != NULL) == cases[i].valid, "configuration acceptance disagreed with the path contract");
        if (t != NULL)
            tunnelDestroy(t);
        cJSON_Delete(client.node_json);
    }
    memoryZero(configured_nodes, sizeof(configured_nodes));
}

static bool describeHelper(tunnel_t *target, topology_t *graph)
{
    unsigned index = target == configured_nodes[1]->instance ? 0 : 1;
    return topologyBefore(graph, target, helpers[index]);
}

enum path_fault
{
    kValidPaths,
    kOccupiedUpload,
    kUploadToClient,
    kUploadToDownload,
    kPacketUpload,
    kPacketDownload,
    kUploadToSource,
    kDatagramUpload,
    kDatagramDownload
};

static void caseTopology(unsigned mode, bool with_helpers, bool targets_first, enum path_fault fault)
{
    char label[128];
    snprintf(label,
             sizeof(label),
             "HalfDuplexClient paths mode=%u helpers=%u targets-first=%u invalid=%u",
             mode,
             with_helpers,
             targets_first,
             (unsigned) fault);
    testCaseSet(label);
    node_t client         = nodeHalfDuplexClientGet();
    client.name           = (char *) "client";
    client.hash_name      = calcHashBytes(client.name, stringLength(client.name));
    node_t nodes[]        = {makeNode("head", kNodeFlagChainHead),
                             makeNode("upload", kNodeFlagChainEnd),
                             makeNode("download", kNodeFlagChainEnd),
                             makeNode("upload.helper", 0),
                             makeNode("download.helper", 0),
                             makeNode("other", kNodeFlagChainHead)};
    configured_nodes[0]   = &client;
    configured_nodes[1]   = &nodes[1];
    configured_nodes[2]   = &nodes[2];
    configured_nodes[3]   = &nodes[0];
    const char *configs[] = {"{\"next\":\"upload\"}",
                             "{\"settings\":{\"upload\":\"upload\",\"download\":\"download\"}}",
                             "{\"settings\":{\"upload\":\"upload\",\"download\":\"upload\"}}"};
    setConfig(&client, configs[mode]);
    client.instance = halfduplexclientTunnelCreate(&client);
    require(client.instance != NULL, "valid path constructor failed");
    for (size_t i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        nodes[i].instance = tunnelCreate(&nodes[i], 0, 32);
        require(nodes[i].instance != NULL, "fixture tunnel allocation failed");
    }
    helpers[0]                     = nodes[3].instance;
    helpers[1]                     = nodes[4].instance;
    nodes[3].required_padding_left = 11;
    nodes[4].required_padding_left = 23;
    if (with_helpers)
    {
        nodes[1].instance->onDescribe = describeHelper;
        nodes[2].instance->onDescribe = describeHelper;
    }
    nodes[0].next      = client.name;
    nodes[0].hash_next = client.hash_name;
    tunnel_t *roots[]  = {client.instance, nodes[0].instance, nodes[1].instance, nodes[2].instance, nodes[5].instance};
    size_t    root_count = mode == 1 ? 4 : 3;
    if (fault == kOccupiedUpload)
    {
        nodes[5].next      = nodes[1].name;
        nodes[5].hash_next = nodes[1].hash_name;
        ++root_count;
    }
    if (fault == kUploadToClient)
        nodes[1].next = client.name;
    if (fault == kUploadToDownload)
        nodes[1].next = nodes[2].name; // Branches cannot converge onto a bound node.
    if (fault == kPacketUpload)
        nodes[1].layer_group = nodes[1].layer_group_prev_node = kNodeLayer3;
    if (fault == kPacketDownload)
        nodes[2].layer_group = nodes[2].layer_group_prev_node = kNodeLayer3;
    if (fault == kUploadToSource)
        nodes[1].next = nodes[0].name; // Return to the configured inlet.
    // A private preparation helper accepts both stream and datagram input.
    // The named endpoint still has to accept the client's byte stream.
    if (fault == kDatagramUpload)
        nodes[1].layer_group_prev_node = kNodeLayer4Datagram;
    if (fault == kDatagramDownload)
        nodes[2].layer_group_prev_node = kNodeLayer4Datagram;
    if (nodes[1].next != NULL)
        nodes[1].hash_next = calcHashBytes(nodes[1].next, stringLength(nodes[1].next));
    if (targets_first)
    {
        for (size_t i = 0; i < root_count / 2; ++i)
        {
            tunnel_t *tmp             = roots[i];
            roots[i]                  = roots[root_count - i - 1];
            roots[root_count - i - 1] = tmp;
        }
    }

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_chain_t *chains[ARRAY_SIZE(roots)];
    size_t          chain_count;
    const bool      built = topologyBuild(roots, root_count, 0, chains, &chain_count);
    require(built == (fault == kValidPaths), "path validation disagreed with the transport contract");
    halfduplexclient_tstate_t *ts = tunnelGetState(client.instance);
    if (built)
    {
        require(chain_count == 1, "transport branches must share a single chain");
        tunnel_chain_t *chain = chains[0];
        require(chain->layer_solution_ready, "transport layers were not solved");
        tunnel_t *upload   = with_helpers ? helpers[0] : nodes[1].instance;
        tunnel_t *download = mode == 1 ? (with_helpers ? helpers[1] : nodes[2].instance) : upload;
        require(ts->upload_tunnel == upload && ts->download_tunnel == download && client.instance->next == download,
                "resolved path skipped a helper or selected the wrong target");
        require(upload->prev == client.instance && download->prev == client.instance,
                "branch callbacks cannot return to their owner");
        unsigned expected = 2 + (mode == 1 ? 2 : 1) * (with_helpers ? 2 : 1);
        require(chain->tunnels.len == expected, "branch was missing or registered more than once");
        require(chain->sum_padding_left == kHLFDIntroSize + (with_helpers ? (mode == 1 ? 34 : 11) : 0),
                "branch padding was lost or counted twice");
        uint32_t offset = 0;
        for (uint16_t i = 0; i < chain->tunnels.len; ++i)
        {
            tunnel_t *t = chain->tunnels.tuns[i];
            require(t->chain == chain && t->chain_index == i && t->lstate_offset == offset,
                    "branch slot assignment is inconsistent");
            offset += t->lstate_size;
        }
        require(offset == chain->sum_line_state_size, "branch line-state layout was incomplete");
        tunnelchainDestroy(chain);
    }
    else
    {
        require(chain_count == 0 && ts->upload_tunnel == NULL && ts->download_tunnel == NULL,
                "rejected path published a chain or transport entry");
        for (size_t i = 0; i < root_count; ++i)
            require(! roots[i]->chain && ! roots[i]->prev && ! roots[i]->next, "rejected path left partial links");
        if (with_helpers)
            for (size_t i = 0; i < ARRAY_SIZE(helpers); ++i)
                require(! helpers[i]->chain && ! helpers[i]->prev && ! helpers[i]->next,
                        "rejected path linked a helper");
    }
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)) == built, "incorrect branch startup result");
    for (size_t i = 0; i < ARRAY_SIZE(nodes); ++i)
        tunnelDestroy(nodes[i].instance);
    tunnelDestroy(client.instance);
    cJSON_Delete(client.node_json);
    memoryFree(client.type);
    memoryZero(configured_nodes, sizeof(configured_nodes));
}

int main(void)
{
    caseSettings();
    for (unsigned order = 0; order < 2; ++order)
    {
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            caseTopology(mode, false, order != 0, kValidPaths);
            caseTopology(mode, true, order != 0, kValidPaths);
        }
        const enum path_fault failures[] = {kOccupiedUpload,
                                            kUploadToClient,
                                            kUploadToDownload,
                                            kUploadToSource,
                                            kPacketUpload,
                                            kPacketDownload,
                                            kDatagramUpload,
                                            kDatagramDownload};
        for (size_t i = 0; i < ARRAY_SIZE(failures); ++i)
        {
            caseTopology(1, false, order != 0, failures[i]);
            caseTopology(1, true, order != 0, failures[i]);
        }
    }
    puts("halfduplexclient_paths_test: all cases passed");
    return 0;
}
