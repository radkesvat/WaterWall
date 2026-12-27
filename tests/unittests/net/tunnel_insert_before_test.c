/*
 * Covers: ordinary and alternative paths through private helpers. An owner
 * with a private successor forwards its default through the successor while
 * the alternative still starts at the owner. No lines or pools are needed.
 * CTest: waterwall.tunnel_insert_before_unit
 */
#include "loggers/internal_logger.h"
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

typedef struct
{
    tunnel_t *before, *after, *target, *entry;
    unsigned  visits;
    bool      reject;
} description_t;

static bool describe(tunnel_t *self, topology_t *graph)
{
    description_t *local = tunnelGetState(self);
    ++local->visits;
    require(! self->chain && ! self->next && ! self->prev, "a description saw a partial graph");
    if (local->before && ! topologyBefore(graph, self, local->before))
        return false;
    if (local->after && ! topologyAfter(graph, self, local->after))
        return false;
    if (local->reject)
        return false;
    if (local->target == NULL)
        return true;
    if (topologyNext(graph, self) == local->target)
        return topologyConnect(graph, self, local->target, &local->entry);
    return topologyBranch(graph, self, kTunnelLayerSideNext, local->target, &local->entry);
}

static tunnel_t *createTunnel(node_t *node, size_t line_state_size)
{
    tunnel_t *t = node->instance = tunnelCreate(node, sizeof(description_t), line_state_size);
    require(t != NULL, "failed to create tunnel");
    t->onDescribe = describe;
    return t;
}

static node_t testNode(const char *name, enum node_flags role, uint16_t padding)
{
    return (node_t) {
        .type                  = (char *) "TestTunnel",
        .name                  = (char *) name,
        .hash_name             = calcHashBytes(name, stringLength(name)),
        .flags                 = role,
        .required_padding_left = padding,
        .layer_group           = kNodeLayer4,
        .layer_group_prev_node = role == kNodeFlagChainHead ? kNodeLayerNone : kNodeLayer4,
        .layer_group_next_node = role == kNodeFlagChainEnd ? kNodeLayerNone : kNodeLayer4,
        .can_have_prev         = role != kNodeFlagChainHead,
        .can_have_next         = role != kNodeFlagChainEnd,
    };
}

static void setNext(node_t *from, const node_t *to)
{
    from->next      = to->name;
    from->hash_next = to->hash_name;
}

static void testInsertion(bool side_branch)
{
    testCaseSet(side_branch ? "private output and side branch" : "private input on ordinary path");
    node_t nodes[] = {
        testNode("source", kNodeFlagChainHead, 3),
        testNode("sink", kNodeFlagChainEnd, 3),
        testNode("other", kNodeFlagChainEnd, 0),
    };
    node_t before_node = testNode("before", kNodeFlagNone, 7);
    node_t after_node  = testNode("after", kNodeFlagNone, 5);
    setNext(&nodes[0], side_branch ? &nodes[2] : &nodes[1]);
    tunnel_t      *source   = createTunnel(&nodes[0], 32);
    tunnel_t      *target   = createTunnel(&nodes[1], 32);
    tunnel_t      *before   = createTunnel(&before_node, 64);
    tunnel_t      *after    = side_branch ? createTunnel(&after_node, 0) : NULL;
    tunnel_t      *other    = side_branch ? createTunnel(&nodes[2], 0) : NULL;
    description_t *sender   = tunnelGetState(source);
    description_t *receiver = tunnelGetState(target);
    sender->target          = target;
    sender->after           = after;
    receiver->before        = before;

    tunnel_t            *roots[] = {target, source, other};
    const size_t         n       = side_branch ? 3 : 2;
    tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
    size_t               count   = 0;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    startupFailureRecord(7);
    require(! topologyBuild(roots, n, 0, chains, &count), "assembly ignored a prior startup failure");
    require(wwStartupContextEnd(&startup).exit_code == 7 && count == 0, "assembly changed the pending failure");
    require(! sender->entry && ! sender->visits && ! receiver->visits, "assembly started after failure");

    wwStartupContextBegin(&startup);
    require(topologyBuild(roots, n, 0, chains, &count), "helper assembly failed");
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)) && count == 1, "wrong startup result or chain count");
    tunnel_chain_t *chain = chains[0];
    require(source->next == (side_branch ? after : before), "insertion changed the wrong successor");
    if (side_branch)
        require(after->prev == source && after->next == other && other->prev == after, "lost ordinary output helper");
    require(sender->entry == before && before->prev == source && before->next == target && target->prev == before,
            "callable entry bypassed the private predecessor");
    require(chain->tunnels.len == (side_branch ? 5 : 3) && chain->sum_padding_left == (side_branch ? 18 : 13) &&
                chain->sum_line_state_size == 128,
            "expanded layout omitted or duplicated a helper");
    require(chain->layer_solution_ready && ! chain->finalized && ! chain->masterpool_line_pool,
            "expected solved helper topology without pools");
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
    {
        tunnel_t            *t     = chain->tunnels.tuns[i];
        const description_t *local = tunnelGetState(t);
        require(local->visits == 1 && t->chain == chain && t->chain_index == i, "incorrect description or indexing");
        tunnelDestroy(t);
    }
    tunnelchainDestroy(chain);
}

typedef enum
{
    kRejectDescription,
    kConflictingInput,
    kIncompatiblePayload,
    kRejectValidation
} refusal_t;

static unsigned validations;

static bool rejectValidation(const tunnel_t *owner)
{
    const description_t *local = tunnelGetConstState(owner);
    require(owner->chain->layer_solution_ready && owner->next != NULL && local->entry == owner->next &&
                local->entry != local->target,
            "validator did not see the solved helper entry");
    ++validations;
    return false;
}

static void testFailure(refusal_t refusal)
{
    static const char *cases[] = {
        [kRejectDescription]   = "description fails after declaring helper",
        [kConflictingInput]    = "two ordinary inputs claim one inlet",
        [kIncompatiblePayload] = "private inlet cannot accept the configured stream",
        [kRejectValidation]    = "validation refusal restores the original entry",
    };
    const bool conflicting_input = refusal == kConflictingInput;
    testCaseSet(cases[refusal]);
    node_t nodes[] = {
        testNode("first", kNodeFlagChainHead, 0),
        testNode("second", kNodeFlagChainHead, 0),
        testNode("sink", kNodeFlagChainEnd, 0),
    };
    setNext(&nodes[0], &nodes[2]);
    setNext(&nodes[1], &nodes[2]);
    node_t helper_node = testNode("before", kNodeFlagNone, 0);
    if (refusal == kIncompatiblePayload)
    {
        // The named endpoints agree. The actual first hop cannot take the input.
        nodes[0].layer_group_next_node    = kNodeLayer4Stream;
        nodes[2].layer_group_prev_node    = kNodeLayer4Stream;
        helper_node.layer_group_prev_node = kNodeLayer4Datagram;
    }
    tunnel_t      *first    = createTunnel(&nodes[0], 32);
    tunnel_t      *second   = conflicting_input ? createTunnel(&nodes[1], 0) : NULL;
    tunnel_t      *sink     = createTunnel(&nodes[2], 0);
    tunnel_t      *helper   = createTunnel(&helper_node, 0);
    description_t *sender   = tunnelGetState(first);
    sender->target          = sink;
    description_t *receiver = tunnelGetState(sink);
    receiver->before        = helper;
    receiver->reject        = refusal == kRejectDescription;
    validations             = 0;
    if (refusal == kRejectValidation)
    {
        first->onValidateTopology = rejectValidation;
        sender->entry             = sink;
    }

    tunnel_t            *roots[] = {first, sink, second};
    tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
    size_t               count   = 0;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(! topologyBuild(roots, conflicting_input ? 3 : 2, 0, chains, &count), "invalid topology accepted");
    require(wwStartupContextEnd(&startup).exit_code == 1 && ! count, "failed assembly published chains");
    require(validations == (refusal == kRejectValidation) &&
                sender->entry == (refusal == kRejectValidation ? sink : NULL),
            "wrong validation count or failed to restore the entry");
    if (refusal == kRejectDescription)
        require(((description_t *) tunnelGetState(helper))->visits == 0, "builder continued after failed description");
    if (refusal == kIncompatiblePayload)
        require(((description_t *) tunnelGetState(helper))->visits == 1, "L4 refusal missed the inlet");
    tunnel_t *instances[] = {first, sink, helper, second};
    for (size_t i = 0; i < ARRAY_SIZE(instances); ++i)
    {
        tunnel_t *t = instances[i];
        if (t == NULL)
            continue;
        require(! t->chain && ! t->prev && ! t->next && ! t->chain_index && ! t->lstate_offset,
                "failed assembly published links, membership or layout");
        tunnelDestroy(t);
    }
}

static bool describeDetachedPair(tunnel_t *owner, topology_t *graph)
{
    tunnel_t **pair = tunnelGetState(owner);
    return topologyConnect(graph, pair[0], pair[1], NULL);
}

static void testDetachedPair(void)
{
    // Both configured roots belong to one chain. Counting groups alone would
    // allow a second, entirely private group to escape the owner check.
    testCaseSet("private group disconnected from configured owner");
    node_t source = testNode("source", kNodeFlagChainHead, 0);
    node_t sink   = testNode("sink", kNodeFlagChainEnd, 0);
    node_t head   = testNode("private-source", kNodeFlagChainHead, 0);
    node_t tail   = testNode("private-sink", kNodeFlagChainEnd, 0);
    setNext(&source, &sink);
    source.instance = tunnelCreate(&source, 2 * sizeof(tunnel_t *), 0);
    require(source.instance != NULL, "failed to create owner");
    source.instance->onDescribe = describeDetachedPair;
    tunnel_t **pair             = tunnelGetState(source.instance);
    pair[0] = head.instance = tunnelCreate(&head, 0, 0);
    pair[1] = tail.instance = tunnelCreate(&tail, 0, 0);
    require(pair[0] && pair[1], "failed to create helper pair");

    tunnel_t            *roots[] = {source.instance, createTunnel(&sink, 0)};
    tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
    size_t               count   = 0;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(! topologyBuild(roots, ARRAY_SIZE(roots), 0, chains, &count), "detached helper group accepted");
    require(wwStartupContextEnd(&startup).exit_code == 1 && count == 0, "detached helper group retained chains");
    require(! source.instance->chain && ! sink.instance->chain && ! pair[0]->chain && ! pair[1]->chain &&
                ! source.instance->next && ! pair[0]->next,
            "detached group partially committed the topology");
    tunnelDestroy(pair[0]);
    tunnelDestroy(pair[1]);
    tunnelDestroy(source.instance);
    tunnelDestroy(sink.instance);
}

int main(void)
{
    testCaseSet("tunnel_insert_before_test");
    logger_t *logger = loggerCreate();
    require(logger != NULL, "failed to create logger");
    setInternalLogger(logger);
    testInsertion(false);
    testInsertion(true);
    testFailure(kRejectDescription);
    testFailure(kConflictingInput);
    testFailure(kIncompatiblePayload);
    testFailure(kRejectValidation);
    testDetachedPair();
    internaloggerDestroy();
    return 0;
}
