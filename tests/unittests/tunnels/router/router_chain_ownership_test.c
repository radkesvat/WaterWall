/*
 * Both selectors must resolve a target to the same entry in every declaration
 * order. Exercise the real description callbacks with pre-parsed rule tables.
 * CTest: waterwall.router_chain_ownership_unit
 */
#include "Router/structure.h"
#include "SniffRouter/structure.h"
#include "loggers/internal_logger.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static node_t testNode(const char *name, enum node_flags flags)
{
    return (node_t) {
        .name                  = (char *) name,
        .type                  = (char *) "TestTunnel",
        .hash_name             = calcHashBytes(name, stringLength(name)),
        .flags                 = flags,
        .layer_group           = kNodeLayer4,
        .layer_group_prev_node = flags == kNodeFlagChainHead ? kNodeLayerNone : kNodeLayer4,
        .layer_group_next_node = flags == kNodeFlagChainEnd ? kNodeLayerNone : kNodeLayer4,
        .can_have_prev         = flags != kNodeFlagChainHead,
        .can_have_next         = flags != kNodeFlagChainEnd,
    };
}

static void setNext(node_t *node, const node_t *next)
{
    node->next      = next->name;
    node->hash_next = next->hash_name;
}

static tunnel_t *makeTunnel(node_t *node, size_t state_size)
{
    node->instance = tunnelCreate(node, state_size, 0);
    require(node->instance != NULL, "failed to create test tunnel");
    return node->instance;
}

typedef struct
{
    router_rule_t       rules[5];
    sniffrouter_route_t routes[5];
} test_routes_t;

static tunnel_t *makeSelector(node_t *node, bool sniff, test_routes_t *table, node_t *const *targets, uint32_t count)
{
    require(count <= ARRAY_SIZE(table->rules) && count <= ARRAY_SIZE(table->routes), "too many test targets");
    if (sniff)
    {
        node->type                   = (char *) "SniffRouter";
        tunnel_t             *router = makeTunnel(node, sizeof(sniffrouter_tstate_t));
        sniffrouter_tstate_t *ts     = tunnelGetState(router);
        for (uint32_t i = 0; i < count; ++i)
            table->routes[i].node = targets[i];
        ts->routes         = table->routes;
        ts->routes_count   = count;
        router->onDescribe = sniffrouterTunnelDescribe;
        return router;
    }

    node->type              = (char *) "Router";
    tunnel_t        *router = makeTunnel(node, sizeof(router_tstate_t));
    router_tstate_t *ts     = tunnelGetState(router);
    for (uint32_t i = 0; i < count; ++i)
        table->rules[i].target_node = targets[i];
    ts->rules          = table->rules;
    ts->rules_count    = count;
    router->onDescribe = routerTunnelDescribe;
    return router;
}

typedef struct
{
    tunnel_t *helper;
    unsigned  visits;
} test_inlet_t;

static bool describeInlet(tunnel_t *t, topology_t *graph)
{
    test_inlet_t *inlet = tunnelGetState(t);
    ++inlet->visits;
    return topologyBefore(graph, t, inlet->helper);
}

static test_inlet_t *addInlet(tunnel_t *t, tunnel_t *helper)
{
    test_inlet_t *inlet = tunnelGetState(t);
    inlet->helper       = helper;
    t->onDescribe       = describeInlet;
    return inlet;
}

/* Place two private predecessors on either the default or the first
 * alternative. The other route tests repeated targets without helpers. */
static void testRoutes(bool sniff, bool default_helpers, bool reverse)
{
    testCaseSet(sniff ? "SniffRouter routes" : "Router rules");
    node_t source   = testNode("source", kNodeFlagChainHead);
    node_t selector = testNode("selector", kNodeFlagNone);
    node_t fallback = testNode("fallback", kNodeFlagChainEnd);
    node_t first    = testNode("first", kNodeFlagNone);
    node_t tail     = testNode("tail", kNodeFlagChainEnd);
    node_t second   = testNode("second", kNodeFlagChainEnd);
    node_t prepare  = testNode("prepare", kNodeFlagNone);
    node_t resolve  = testNode("resolve", kNodeFlagNone);
    setNext(&source, &selector);
    setNext(&selector, &fallback);
    setNext(&first, &tail);

    node_t       *targets[] = {&first, &fallback, &first, &second, &fallback};
    test_routes_t table     = {0};
    tunnel_t     *router    = makeSelector(&selector, sniff, &table, targets, ARRAY_SIZE(targets));
    tunnel_t     *roots[]   = {
        makeTunnel(&source, 0),
        router,
        makeTunnel(&fallback, sizeof(test_inlet_t)),
        makeTunnel(&first, sizeof(test_inlet_t)),
        makeTunnel(&tail, 0),
        makeTunnel(&second, 0),
    };
    if (reverse)
    {
        for (size_t i = 0; i < ARRAY_SIZE(roots) / 2; ++i)
        {
            tunnel_t *tmp                    = roots[i];
            roots[i]                         = roots[ARRAY_SIZE(roots) - i - 1];
            roots[ARRAY_SIZE(roots) - i - 1] = tmp;
        }
    }

    tunnel_t            *wrapped = default_helpers ? fallback.instance : first.instance;
    test_inlet_t        *inner   = addInlet(wrapped, makeTunnel(&resolve, sizeof(test_inlet_t)));
    test_inlet_t        *outer   = addInlet(resolve.instance, makeTunnel(&prepare, 0));
    tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
    size_t               count   = 0;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(topologyBuild(roots, ARRAY_SIZE(roots), 0, chains, &count), "failed to assemble router graph");
    require(count == 1 && chains[0]->tunnels.len == ARRAY_SIZE(roots) + 2, "branches did not share one layout");
    require(chains[0]->layer_solution_ready && ! chains[0]->finalized, "expected solved routes before pool setup");
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "startup failed for valid targets");

    require(inner->visits == 1 && outer->visits == 1, "repeated target caused repeated descriptions");
    require(source.instance->next == router && router->prev == source.instance, "lost router inlet");
    require(router->next == (default_helpers ? prepare.instance : fallback.instance), "default route changed");
    require(prepare.instance->prev == router && prepare.instance->next == resolve.instance &&
                resolve.instance->prev == prepare.instance && resolve.instance->next == wrapped &&
                wrapped->prev == resolve.instance,
            "lost private predecessor");
    require(first.instance->next == tail.instance && tail.instance->prev == first.instance, "lost branch continuation");
    for (size_t i = 0; i < ARRAY_SIZE(targets); ++i)
    {
        tunnel_t *entry  = sniff ? table.routes[i].tunnel : table.rules[i].target_tunnel;
        tunnel_t *target = targets[i]->instance;
        require(entry == (target == wrapped ? prepare.instance : target) && entry->prev == router,
                "selected entry skipped a private helper or lost its selector");
    }
    for (uint16_t i = 0; i < chains[0]->tunnels.len; ++i)
    {
        tunnel_t *member = chains[0]->tunnels.tuns[i];
        require(member->chain == chains[0] && member->chain_index == i, "missing or duplicated chain slot");
    }

    tunnelchainDestroy(chains[0]);
    tunnelDestroy(prepare.instance);
    tunnelDestroy(resolve.instance);
    for (size_t i = 0; i < ARRAY_SIZE(roots); ++i)
        tunnelDestroy(roots[i]);
}

/* The outer router can name its default (the nested router) but cannot
 * also claim either the nested router's default or its named branch. */
static void testConflict(bool sniff, bool named, bool reverse)
{
    testCaseSet(sniff ? "SniffRouter conflicting target" : "Router conflicting target");
    node_t source   = testNode("source", kNodeFlagChainHead);
    node_t selector = testNode("selector", kNodeFlagNone);
    node_t nested   = testNode("nested", kNodeFlagNone);
    node_t fallback = testNode("fallback", kNodeFlagChainEnd);
    node_t branch   = testNode("branch", kNodeFlagChainEnd);
    node_t later    = testNode("later", kNodeFlagChainEnd);
    setNext(&source, &selector);
    setNext(&selector, &nested);
    setNext(&nested, &fallback);

    node_t       *targets[]       = {&nested, named ? &branch : &fallback, &later};
    node_t       *inner_targets[] = {&branch};
    test_routes_t outer = {0}, inner = {0};
    tunnel_t     *a       = makeSelector(&selector, sniff, &outer, targets, ARRAY_SIZE(targets));
    tunnel_t     *b       = makeSelector(&nested, false, &inner, inner_targets, ARRAY_SIZE(inner_targets));
    tunnel_t     *roots[] = {
        makeTunnel(&source, 0),
        reverse ? b : a,
        reverse ? a : b,
        makeTunnel(&fallback, 0),
        makeTunnel(&branch, 0),
        makeTunnel(&later, 0),
    };

    tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
    size_t               count   = 0;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(! topologyBuild(roots, ARRAY_SIZE(roots), 0, chains, &count), "accepted another selector's target");
    require(! wwStartupSucceeded(wwStartupContextEnd(&startup)) && count == 0, "published an invalid chain");
    require(inner.rules[0].target_tunnel == NULL, "published a nested entry on failure");
    for (size_t i = 0; i < ARRAY_SIZE(targets); ++i)
        require((sniff ? outer.routes[i].tunnel : outer.rules[i].target_tunnel) == NULL,
                "published a route on failure");
    for (size_t i = 0; i < ARRAY_SIZE(roots); ++i)
    {
        require(roots[i]->chain == NULL && roots[i]->prev == NULL && roots[i]->next == NULL,
                "conflicting declarations left partial links");
        tunnelDestroy(roots[i]);
    }
}

/* A selector cannot feed normal-line traffic to a packet-only inlet.
 * The configured target is L4, but the helper it publishes accepts L3. */
static void testIncompatibleEntry(bool sniff)
{
    testCaseSet("reject packet-only inlet on a normal route");
    node_t source               = testNode("source", kNodeFlagChainHead);
    node_t selector             = testNode("selector", kNodeFlagNone);
    node_t fallback             = testNode("default", kNodeFlagChainEnd);
    node_t alternate            = testNode("alternate", kNodeFlagChainEnd);
    node_t inlet                = testNode("packet-to-stream", kNodeFlagNone);
    inlet.layer_group           = kNodeLayerAnything;
    inlet.layer_group_prev_node = kNodeLayer3;
    setNext(&source, &selector);
    setNext(&selector, &fallback);
    node_t       *target  = &alternate;
    test_routes_t table   = {0};
    tunnel_t     *roots[] = {
        makeTunnel(&source, 0),
        makeSelector(&selector, sniff, &table, &target, 1),
        makeTunnel(&fallback, 0),
        makeTunnel(&alternate, sizeof(test_inlet_t)),
    };
    addInlet(alternate.instance, makeTunnel(&inlet, 0));

    tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
    size_t               count;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(! topologyBuild(roots, ARRAY_SIZE(roots), 0, chains, &count),
            "accepted packet-only entry from a normal router");
    require(! wwStartupSucceeded(wwStartupContextEnd(&startup)) && count == 0, "published an incompatible chain");
    require((sniff ? table.routes[0].tunnel : table.rules[0].target_tunnel) == NULL,
            "published a route before validating the entry");
    require(! inlet.instance->chain && ! inlet.instance->prev && ! inlet.instance->next,
            "incompatible branch retained a private helper");
    for (size_t i = 0; i < ARRAY_SIZE(roots); ++i)
        require(! roots[i]->chain && ! roots[i]->prev && ! roots[i]->next, "incompatible branch left partial links");
    tunnelDestroy(inlet.instance);
    for (size_t i = 0; i < ARRAY_SIZE(roots); ++i)
        tunnelDestroy(roots[i]);
}

/* Every configured next path ends at a sink. Only the two named
 * alternatives form a cycle, outside the ordinary source's path. */
static void testMutualRoutes(void)
{
    testCaseSet("cycle between Router and SniffRouter rules");
    node_t source    = testNode("source", kNodeFlagChainHead);
    node_t sink      = testNode("sink", kNodeFlagChainEnd);
    node_t a         = testNode("a", kNodeFlagNone);
    node_t b         = testNode("b", kNodeFlagNone);
    node_t default_a = testNode("default-a", kNodeFlagChainEnd);
    node_t default_b = testNode("default-b", kNodeFlagChainEnd);
    setNext(&source, &sink);
    setNext(&a, &default_a);
    setNext(&b, &default_b);

    test_routes_t first = {0}, second = {0};
    node_t       *first_target  = &b;
    node_t       *second_target = &a;
    tunnel_t     *roots[]       = {
        makeTunnel(&source, 0),
        makeTunnel(&sink, 0),
        makeSelector(&a, false, &first, &first_target, 1),
        makeSelector(&b, true, &second, &second_target, 1),
        makeTunnel(&default_a, 0),
        makeTunnel(&default_b, 0),
    };

    tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
    size_t               count   = 0;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(! topologyBuild(roots, ARRAY_SIZE(roots), 0, chains, &count), "accepted a cycle between named branches");
    require(! wwStartupSucceeded(wwStartupContextEnd(&startup)) && count == 0, "published an incomplete graph");
    require(first.rules[0].target_tunnel == NULL && second.routes[0].tunnel == NULL, "published a cyclic route");
    for (size_t i = 0; i < ARRAY_SIZE(roots); ++i)
    {
        require(roots[i]->chain == NULL, "cyclic configuration published a chain");
        tunnelDestroy(roots[i]);
    }
}

int main(void)
{
    logger_t *logger = loggerCreate();
    require(logger != NULL, "failed to create internal logger");
    setInternalLogger(logger);
    for (unsigned sniff = 0; sniff < 2; ++sniff)
    {
        testIncompatibleEntry(sniff);
        for (unsigned reverse = 0; reverse < 2; ++reverse)
        {
            testRoutes(sniff, false, reverse);
            testRoutes(sniff, true, reverse);
            testConflict(sniff, false, reverse);
            testConflict(sniff, true, reverse);
        }
    }
    testMutualRoutes();
    internaloggerDestroy();
    return 0;
}
