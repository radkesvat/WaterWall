/*
 * Covers: chain-wide Mux flags for both the ordinary path and a side branch.
 * An independent chain in the same topology must keep its own flags.
 * CTest: waterwall.chain_mux_presence_unit
 */
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static void requirePresence(const tunnel_chain_t *chain, bool client, bool server)
{
    require(chain->mux_client_tunnel_present == client, "incorrect MuxClient presence");
    require(chain->mux_server_tunnel_present == server, "incorrect MuxServer presence");
}

static bool describeSelector(tunnel_t *t, topology_t *graph)
{
    tunnel_t *alternate = *(tunnel_t **) tunnelGetState(t);
    return topologyBranch(graph, t, kTunnelLayerSideNext, alternate, NULL);
}

static node_t testNode(const char *name, const char *type, enum node_flags role)
{
    const bool prev = role != kNodeFlagChainHead && role != kNodeFlagNoChain;
    const bool next = role != kNodeFlagChainEnd && role != kNodeFlagNoChain;
    return (node_t) {
        .name                  = (char *) name,
        .type                  = (char *) type,
        .hash_name             = calcHashBytes(name, stringLength(name)),
        .flags                 = role,
        .layer_group           = kNodeLayer4,
        .can_have_prev         = prev,
        .can_have_next         = next,
        .layer_group_prev_node = prev ? kNodeLayer4 : kNodeLayerNone,
        .layer_group_next_node = next ? kNodeLayer4 : kNodeLayerNone,
    };
}

static void testBranchFlags(unsigned primary, unsigned alternate)
{
    node_t nodes[] = {
        testNode("selector", "Selector", kNodeFlagChainHead),
        testNode("primary-a", primary & 1U ? "MuxClient" : "Relay", kNodeFlagNone),
        testNode("primary-b", primary & 2U ? "MuxServer" : "Relay", kNodeFlagNone),
        testNode("primary-end", "Sink", kNodeFlagChainEnd),
        testNode("alternate-a", alternate & 1U ? "MuxClient" : "Relay", kNodeFlagNone),
        testNode("alternate-b", alternate & 2U ? "MuxServer" : "Relay", kNodeFlagNone),
        testNode("alternate-end", "Sink", kNodeFlagChainEnd),
        testNode("standalone", "BlackHole", kNodeFlagNoChain),
    };
    tunnel_t *roots[ARRAY_SIZE(nodes)];
    for (size_t i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        roots[i] = nodes[i].instance = tunnelCreate(&nodes[i], i == 0 ? sizeof(tunnel_t *) : 0, 0);
        require(roots[i] != NULL, "failed to create tunnel");
        if (nodes[i].can_have_next)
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
    const unsigned flags = primary | alternate;
    requirePresence(roots[0]->chain, (flags & 1U) != 0, (flags & 2U) != 0);
    requirePresence(roots[7]->chain, false, false);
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
    for (unsigned primary = 0; primary < 4; ++primary)
        for (unsigned alternate = 0; alternate < 4; ++alternate)
            testBranchFlags(primary, alternate);
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "chain construction failed");
    return 0;
}
