/*
 * Covers: the 256-instance limit per assembled chain, including named
 * branches and private helpers. Test large reservations without allocating pools.
 * CTest: waterwall.chain_node_limit_unit
 */
#include "loggers/internal_logger.h"
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static char log_message[1024];

static void captureLog(int level, const char *buf, int len)
{
    discard level;
    snprintf(log_message, sizeof(log_message), "%.*s", len, buf);
}

static void requireLimitFailure(ww_startup_context_t *startup)
{
    require(wwStartupContextEnd(startup).exit_code == 1, "oversized chain did not fail startup");
    require(strstr(log_message, "maximum of 256 nodes per chain") != NULL,
            "chain-limit error did not clearly state the 256-node maximum");
}

static void testInsertionLimit(void)
{
    node_t               node = {.type = (char *) "TestTunnel", .required_padding_left = 1};
    tunnel_t            *tunnels[kMaxChainLen + 1];
    tunnel_array_t       array   = {0};
    tunnel_chain_t      *chain   = tunnelchainCreate(0);
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    for (uint16_t i = 0; i < ARRAY_SIZE(tunnels); ++i)
    {
        tunnels[i] = tunnelCreate(&node, 0, 32);
        require(tunnels[i] != NULL, "failed to create tunnel");
        if (i == kMaxChainLen)
            break;
        tunnelarrayInsert(&array, tunnels[i]);
        require(array.len == i + 1 && tunnels[i]->chain == NULL, "standalone array altered membership");
        require(tunnelchainInsert(chain, tunnels[i]), "valid chain size was rejected");
        require(chain->tunnels.len == i + 1, "valid chain size lost a tunnel");
    }
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "256-node chain was rejected");

    log_message[0] = '\0';
    wwStartupContextBegin(&startup);
    tunnelarrayInsert(&array, tunnels[kMaxChainLen]);
    requireLimitFailure(&startup);
    log_message[0] = '\0';
    wwStartupContextBegin(&startup);
    require(! tunnelchainInsert(chain, tunnels[kMaxChainLen]), "accepted a 257th member");
    requireLimitFailure(&startup);
    require(array.len == 256 && chain->tunnels.len == 256, "rejected insertion changed the length");
    require(chain->sum_padding_left == 256 && chain->sum_line_state_size == 256 * 32,
            "rejected insertion changed chain requirements");
    require(tunnels[kMaxChainLen]->chain == NULL, "rejected tunnel acquired chain ownership");
    for (uint16_t i = 0; i < kMaxChainLen; ++i)
        require(array.tuns[i] == tunnels[i] && chain->tunnels.tuns[i] == tunnels[i] && tunnels[i]->chain == chain &&
                    tunnels[i]->chain_index == i && tunnels[i]->lstate_offset == 32U * i,
                "rejected insertion changed array contents, slot assignment or tunnel ownership");
    tunnelchainDestroy(chain);
    for (size_t i = 0; i < ARRAY_SIZE(tunnels); ++i)
        tunnelDestroy(tunnels[i]);
}

static bool describeBranch(tunnel_t *owner, topology_t *graph)
{
    return topologyBranch(graph, owner, kTunnelLayerSideNext, *(tunnel_t **) tunnelGetState(owner), NULL);
}

static bool describeInlet(tunnel_t *owner, topology_t *graph)
{
    return topologyBefore(graph, owner, *(tunnel_t **) tunnelGetState(owner));
}

static node_t testNode(const char *name, enum node_flags role)
{
    const bool prev = role != kNodeFlagChainHead && role != kNodeFlagNoChain;
    const bool next = role != kNodeFlagChainEnd && role != kNodeFlagNoChain;
    return (node_t) {
        .type                  = (char *) "Relay",
        .name                  = (char *) name,
        .hash_name             = calcHashBytes(name, stringLength(name)),
        .flags                 = role,
        .required_padding_left = 1,
        .layer_group           = kNodeLayer4,
        .layer_group_prev_node = prev ? kNodeLayer4 : kNodeLayerNone,
        .layer_group_next_node = next ? kNodeLayer4 : kNodeLayerNone,
        .can_have_prev         = prev,
        .can_have_next         = next,
    };
}

static void testPaths(uint16_t count, bool joined, bool private_inlet)
{
    testCaseSet(private_inlet ? "private inlet counts toward chain limit"
                : joined      ? "two paths under a selector"
                              : "two independent chains");
    enum
    {
        kBranchStart = 128
    };
    char      names[kMaxChainLen + 1][16];
    node_t    nodes[kMaxChainLen + 1];
    tunnel_t *roots[kMaxChainLen + 1];
    for (uint16_t i = 0; i < count; ++i)
    {
        snprintf(names[i], sizeof(names[i]), "node-%u", (unsigned) i);
        const bool head = i == 0 || (! joined && i == kBranchStart);
        const bool tail = i + 1 == kBranchStart || i + 1 == count;
        nodes[i]        = testNode(names[i], head ? kNodeFlagChainHead : tail ? kNodeFlagChainEnd : kNodeFlagNone);
        if (i != 0 && i != kBranchStart)
        {
            nodes[i - 1].next      = names[i];
            nodes[i - 1].hash_next = nodes[i].hash_name;
        }
        roots[i] = nodes[i].instance = tunnelCreate(&nodes[i], sizeof(tunnel_t *), 32);
        require(roots[i] != NULL, "failed to create configured tunnel");
    }
    if (joined)
    {
        roots[0]->onDescribe                    = describeBranch;
        *(tunnel_t **) tunnelGetState(roots[0]) = roots[kBranchStart];
    }
    node_t helper = testNode("inlet", kNodeFlagNone);
    if (private_inlet)
    {
        helper.instance = tunnelCreate(&helper, 0, 32);
        require(helper.instance != NULL, "failed to create private inlet");
        roots[kBranchStart]->onDescribe                    = describeInlet;
        *(tunnel_t **) tunnelGetState(roots[kBranchStart]) = helper.instance;
    }
    tunnel_chain_t *chains[ARRAY_SIZE(roots)];
    size_t          chain_count  = 0;
    log_message[0]               = '\0';
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    bool built = topologyBuild(roots, count, 0, chains, &chain_count);
    if (joined && count + private_inlet > kMaxChainLen)
    {
        requireLimitFailure(&startup);
        require(! built && chain_count == 0, "oversized group published a chain");
        for (uint16_t i = 0; i < count; ++i)
            require(! roots[i]->chain && ! roots[i]->prev && ! roots[i]->next,
                    "oversized group leaked membership or links");
        if (private_inlet)
            require(! helper.instance->chain && ! helper.instance->prev && ! helper.instance->next,
                    "rejected inlet retained links or membership");
    }
    else
    {
        require(wwStartupSucceeded(wwStartupContextEnd(&startup)) && built, "valid components were rejected");
        require(chain_count == (joined ? 1 : 2), "wrong number of chains");
        require((roots[0]->chain == roots[kBranchStart]->chain) == joined, "branch grouped incorrectly");
        if (private_inlet)
            require(helper.instance->prev == roots[0] && helper.instance->next == roots[kBranchStart] &&
                        helper.instance->chain == roots[0]->chain &&
                        helper.instance->chain->tunnels.len == kMaxChainLen,
                    "last-slot helper lost its chain or branch links");
        for (size_t i = 0; i < chain_count; ++i)
        {
            const tunnel_chain_t *chain = chains[i];
            require(chain->layer_solution_ready && ! chain->finalized && ! chain->masterpool_line_pool,
                    "builder did not solve the graph before pool finalization");
            require(chain->sum_padding_left == chain->tunnels.len &&
                        chain->sum_line_state_size == chain->tunnels.len * 32U,
                    "component lost padding or state reservations");
        }
        for (uint16_t i = 0; i < count; ++i)
        {
            const tunnel_chain_t *chain = roots[i < kBranchStart ? 0 : kBranchStart]->chain;
            require(roots[i]->chain == chain && roots[i]->chain_index < chain->tunnels.len &&
                        chain->tunnels.tuns[roots[i]->chain_index] == roots[i],
                    "component lost an indexed member");
        }
        for (size_t i = 0; i < chain_count; ++i)
            tunnelchainDestroy(chains[i]);
    }
    for (uint16_t i = 0; i < count; ++i)
        tunnelDestroy(roots[i]);
    if (private_inlet)
        tunnelDestroy(helper.instance);
}

typedef struct
{
    tunnel_t *helpers[kCpuLineCacheSize / sizeof(void *)];
} helper_set_t;

static bool describeHelpers(tunnel_t *owner, topology_t *graph)
{
    const helper_set_t *state = tunnelGetState(owner);
    for (size_t i = 0; i < ARRAY_SIZE(state->helpers); ++i)
        if (! topologyShare(graph, owner, state->helpers[i]))
            return false;
    return true;
}

static void testAggregateOverflow(bool padding)
{
    // One unrelated component precedes the failing group. Neither can escape rollback.
    testCaseSet(padding ? "aggregate padding overflow" : "stateless helpers overflow dispatch storage");
    const uint64_t limit = min((uint64_t) UINT32_MAX, (uint64_t) SIZE_MAX - kCpuLineCacheSize);
    const uint32_t item  = (uint32_t) (limit & ~((uint64_t) kCpuLineCacheSize - 1U));
    const uint32_t size  = padding ? 0 : item - lineStateOffset(1);
    uint32_t       single_item;
    require(tunnelchainTryComputeLineItemSize(size, 1, &single_item), "single owner must fit");
    node_t unrelated                 = testNode("other", kNodeFlagNoChain);
    node_t owner_node                = testNode("owner", kNodeFlagNoChain);
    node_t helper                    = testNode("helper", kNodeFlagNoChain);
    owner_node.required_padding_left = padding ? UINT16_MAX - 31 : 0;
    tunnel_t *owner = owner_node.instance = tunnelCreate(&owner_node, sizeof(helper_set_t), size);
    unrelated.instance                    = tunnelCreate(&unrelated, 0, 0);
    require(owner && unrelated.instance, "failed to create aggregate-size fixture");
    owner->onDescribe   = describeHelpers;
    helper_set_t *state = tunnelGetState(owner);
    for (size_t i = 0; i < ARRAY_SIZE(state->helpers); ++i)
    {
        state->helpers[i] = tunnelCreate(&helper, 0, 0);
        require(state->helpers[i] != NULL, "failed to create stateless helper");
    }
    tunnel_t            *roots[] = {unrelated.instance, owner};
    tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
    size_t               count   = 0;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(! topologyBuild(roots, ARRAY_SIZE(roots), 0, chains, &count), "oversized component was accepted");
    require(wwStartupContextEnd(&startup).exit_code == 1 && count == 0, "oversized component escaped rollback");
    require(! owner->chain && ! unrelated.instance->chain, "failed topology retained a component");
    for (size_t i = 0; i < ARRAY_SIZE(state->helpers); ++i)
    {
        require(state->helpers[i]->chain == NULL, "failed topology retained a helper");
        tunnelDestroy(state->helpers[i]);
    }
    tunnelDestroy(owner);
    tunnelDestroy(unrelated.instance);
}

int main(void)
{
    testCaseSet("chain_node_limit_test");
    logger_t *logger = loggerCreate();
    require(logger != NULL, "failed to create logger");
    loggerSetHandler(logger, captureLog);
    setInternalLogger(logger);
    testInsertionLimit();
    testPaths(256, true, false);
    testPaths(257, true, false);
    testPaths(255, true, true);
    testPaths(256, true, true);
    testPaths(257, false, false);
    testAggregateOverflow(false);
    testAggregateOverflow(true);
    internaloggerDestroy();
    return 0;
}
