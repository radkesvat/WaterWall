/*
 * Covers: the TCP buffer preference follows node flags across both branches.
 * A Mux type name alone must not opt in or affect an independent chain.
 * CTest: waterwall.chain_mux_presence_unit
 */
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static bool describeSelector(tunnel_t *t, topology_t *graph)
{
    tunnel_t *alternate = *(tunnel_t **) tunnelGetState(t);
    return topologyBranch(graph, t, kTunnelLayerSideNext, alternate, NULL);
}

static node_t testNode(const char *name, const char *type, enum node_flags flags)
{
    const bool prev = (flags & (kNodeFlagChainHead | kNodeFlagNoChain)) == 0;
    const bool next = (flags & (kNodeFlagChainEnd | kNodeFlagNoChain)) == 0;
    return (node_t) {
        .name                  = (char *) name,
        .type                  = (char *) type,
        .hash_name             = calcHashBytes(name, stringLength(name)),
        .flags                 = flags,
        .layer_group           = kNodeLayer4,
        .layer_group_prev_node = prev ? kNodeLayer4 : kNodeLayerNone,
        .layer_group_next_node = next ? kNodeLayer4 : kNodeLayerNone,
    };
}

static void testBranchFlags(bool primary, bool alternate)
{
    node_t nodes[] = {
        testNode("selector", "Selector", kNodeFlagChainHead),
        testNode("primary-a", "MuxClient", kNodeFlagNone),
        testNode("primary-b", "Relay", primary ? kNodeFlagPreferLargeTcpBuffers : kNodeFlagNone),
        testNode("primary-end", "Sink", kNodeFlagChainEnd),
        testNode("alternate-a", "MuxServer", kNodeFlagNone),
        testNode("alternate-b", "Relay", alternate ? kNodeFlagPreferLargeTcpBuffers : kNodeFlagNone),
        testNode("alternate-end", "Sink", kNodeFlagChainEnd),
        testNode("standalone", "BlackHole", kNodeFlagNoChain),
    };
    tunnel_t *roots[ARRAY_SIZE(nodes)];
    for (size_t i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        roots[i] = nodes[i].instance = tunnelCreate(&nodes[i], i == 0 ? sizeof(tunnel_t *) : 0, 0);
        require(roots[i] != NULL, "failed to create tunnel");
        if (nodes[i].layer_group_next_node != kNodeLayerNone)
        {
            nodes[i].next      = nodes[i + 1].name;
            nodes[i].hash_next = nodes[i + 1].hash_name;
        }
    }
    roots[0]->onDescribe                    = describeSelector;
    *(tunnel_t **) tunnelGetState(roots[0]) = roots[4];

    tunnel_chain_t *chains[ARRAY_SIZE(nodes)];
    size_t          count = 0;
    require(topologyBuild(roots, ARRAY_SIZE(roots), 0, chains, &count), "failed to build selector");
    require(count == 2 && roots[0]->chain->tunnels.len == 7 && roots[7]->chain->tunnels.len == 1,
            "wrong grouping of selector and standalone tunnel");
    for (size_t i = 0; i < count; ++i)
        require(chains[i]->layer_solution_ready && ! chains[i]->finalized, "wrong construction phase");
    require(roots[0]->chain->prefer_large_tcp_buffers == (primary || alternate),
            "TCP buffer preference must come from the flags on either branch");
    require(! roots[7]->chain->prefer_large_tcp_buffers, "TCP buffer preference escaped to another chain");
    for (size_t i = 0; i < ARRAY_SIZE(roots); ++i)
        tunnelDestroy(roots[i]);
    for (size_t i = 0; i < count; ++i)
        tunnelchainDestroy(chains[i]);
}

int main(void)
{
    testCaseSet("chain_mux_presence_test");
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    testBranchFlags(false, false);
    testBranchFlags(true, false);
    testBranchFlags(false, true);
    testBranchFlags(true, true);
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "chain construction failed");
    return 0;
}
