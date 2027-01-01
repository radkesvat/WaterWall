/*
 * Check private TLS identity, rollback and lifecycle forwarding on two workers.
 * CTest: waterwall.ipmanipulator_internal_tls_child_unit
 */
#include "IpManipulator/interface.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "IpManipulator/structure.h"
#include "fixtures/packet_workers.h"
#include "fixtures/worker_shutdown.h"

static tunnel_t *createManipulator(node_t *node, const char *name, const char *next, const char *sni)
{
    *node                    = nodeIpManipulatorGet();
    node->name               = stringDuplicate(name);
    node->next               = stringDuplicate(next);
    node->hash_name          = calcHashBytes(node->name, stringLength(node->name));
    node->hash_next          = calcHashBytes(node->next, stringLength(node->next));
    node->node_settings_json = cJSON_CreateObject();
    if (sni)
        cJSON_AddStringToObject(node->node_settings_json, "synfin-sni", sni);
    else
        cJSON_AddNumberToObject(node->node_settings_json, "packet-duplicate", 1);
    require(nodemanagerCreateTunnelInstance(node), "failed to create IpManipulator");
    return node->instance;
}

static void destroyManipulator(node_t *node, const ww_lifecycle_context_t *context)
{
    node->instance->onDestroy(node->instance, context);
    node->instance = NULL;
    cJSON_Delete(node->node_settings_json);
    memoryFree(node->name);
    memoryFree(node->type);
    memoryFree(node->next);
    memoryZero(node, sizeof(*node));
}

static node_t *privateChild(tunnel_t *t)
{
    ipmanipulator_tstate_t *state = tunnelGetState(t);
    return &state->internal_tls_client_node;
}

static void requirePrivateChild(tunnel_t *t, const char *expected_name, const char *expected_sni)
{
    const node_t *child = privateChild(t);
    const cJSON  *sni   = cJSON_GetObjectItemCaseSensitive(child->node_settings_json, "sni");
    require(child->instance != NULL && child->instance->node == child, "private TLS instance lost its descriptor");
    require(stringCompare(child->name, expected_name) == 0, "private child name lost its owner");
    require(cJSON_IsString(sni) && stringCompare(sni->valuestring, expected_sni) == 0,
            "structured child settings did not preserve the exact SNI");
}

static const node_t     *observed;
static TunnelLifecycleCb destroyChild;
static unsigned          visits;

static void requireOneVisit(const char *stage)
{
    require(visits == 1, stage);
    visits = 0;
}

static void observeChild(tunnel_t *t)
{
    require(t == observed->instance && t->chain == NULL, "lifecycle did not reach the unchained TLS client");
    ++visits;
}

static void observeShutdown(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    require(context->scope == kWwLifecycleOwnedChildStop && context->close_policy == kWwLifecycleCloseAbortive,
            "TLS helper received the parent's shutdown context");
    observeChild(t);
}

static void observeWorker(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    require(currentThreadOwnsWorker(wid), "TLS child received the wrong worker ID");
    observeShutdown(t, context);
}

static void observeDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    observeShutdown(t, context);
    require(cJSON_IsString(cJSON_GetObjectItemCaseSensitive(observed->node_settings_json, "sni")),
            "TLS settings released before child destruction");
    destroyChild(t, context);
}

/* The TLS client's default stage hooks have no observable effect. Count visits
 * through the parent while a second instance without a child runs alongside it. */
static void testLifecycle(tunnel_t *owner, tunnel_t *plain)
{
    tunnel_t head = {0}, tail = {0};
    tunnelBind(&head, owner);
    tunnelBind(owner, plain);
    tunnelBind(plain, &tail);
    tunnel_t                     *path[]  = {&head, owner, plain, &tail};
    tunnel_chain_t               *chain   = twfChainCreateForWorkers(path, ARRAY_SIZE(path), true, getWorkersCount());
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();

    require(! privateChild(plain)->instance && ! privateChild(plain)->node_settings_json,
            "an unrelated packet setting created a TLS child");
    observed                = privateChild(owner);
    tunnel_t *child         = observed->instance;
    child->onPrepare        = observeChild;
    child->onStart          = observeChild;
    child->onQuiesceRequest = observeShutdown;
    child->onWorkerQuiesce  = observeWorker;
    child->onQuiesceWait    = observeShutdown;
    child->onWorkerStop     = observeWorker;
    child->onStop           = observeShutdown;
    destroyChild            = child->onDestroy;
    child->onDestroy        = observeDestroy;

    owner->onPrepare(owner);
    plain->onPrepare(plain);
    requireOneVisit("TLS prepare count");
    chain->started = true;
    owner->onStart(owner);
    plain->onStart(plain);
    requireOneVisit("TLS start count");
    owner->onQuiesceRequest(owner, context);
    plain->onQuiesceRequest(plain, context);
    requireOneVisit("TLS quiesce request count");
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        testWorkerBindWID(wid);
        twfBeginWorkerQuiesce(getWorker(wid));
        owner->onWorkerQuiesce(owner, wid, context);
        plain->onWorkerQuiesce(plain, wid, context);
        requireOneVisit("TLS worker quiesce count");
    }
    testWorkerBindWID(0);
    owner->onQuiesceWait(owner, context);
    plain->onQuiesceWait(plain, context);
    requireOneVisit("TLS quiesce wait count");
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        testWorkerBindWID(wid);
        twfDrainWorkerDispatch(getWorker(wid));
        owner->onWorkerStop(owner, wid, context);
        plain->onWorkerStop(plain, wid, context);
        requireOneVisit("TLS worker stop count");
    }
    testWorkerBindWID(0);
    owner->onStop(owner, context);
    plain->onStop(plain, context);
    requireOneVisit("TLS stop count");
    twfChainDestroy(chain);
    destroyManipulator(owner->node, context);
    destroyManipulator(plain->node, context);
    requireOneVisit("TLS destroy count");
    observed = NULL;
}

int main(void)
{
    testCaseSet("ipmanipulator_internal_tls_child_test");
    CORE_DEFAULT_MTU                          = 1500;
    static const char           special_sni[] = "quote\"-slash\\-line\n.example";
    node_t                      first, second, plain;
    static twf_packet_workers_t workers;
    twfPacketWorkersSetup(&workers);

    require(globalstateInitializeSecureRandom(), "the operating system random source is unavailable");
    require(frandGlobalInit(), "fast random initialization failed");
    frandInit();

    tunnel_t *first_t  = createManipulator(&first, "ipm-first", "normal-next", special_sni);
    tunnel_t *second_t = createManipulator(&second, "ipm-second", "normal-next", special_sni);

    requirePrivateChild(first_t, "ipm-first.synfin-sni-tls-client", special_sni);
    requirePrivateChild(second_t, "ipm-second.synfin-sni-tls-client", special_sni);
    require(stringCompare(privateChild(first_t)->name, privateChild(second_t)->name) != 0,
            "two parent nodes with the same SNI received colliding child names");
    destroyManipulator(&second, wwLifecycleStartupRollback());

    tunnel_t *plain_t = createManipulator(&plain, "normal-next", "sink", NULL);
    testLifecycle(first_t, plain_t);
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    twfPacketWorkersTeardown(&workers);
    return 0;
}
