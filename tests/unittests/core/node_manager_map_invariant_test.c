/*
 * Covers: node manager map invariant; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: testMaximumFitsWithoutGrowth, testExceedMaximumRecordsStartupFailure,
 * testFrozenMapMutationRecordsStartupFailure, testRejectedNodeOwnership
 * CTest: waterwall.node_manager_map_invariant_unit
 */
/*
 * NodeManager's config map is a fixed, load-time-only registry. Internal child
 * nodes are owned by their parent tunnel and must never be inserted here.
 */

#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

// Each descriptor owns its copied name, type and next strings.
enum
{
    kNodeAllocations = 4
};
static void  *pending_frees[2 * kNodeAllocations];
static size_t captured;
static bool   tracking;

static void *trackAllocation(void *ptr)
{
    if (tracking)
    {
        require(captured < ARRAY_SIZE(pending_frees), "unexpected node allocation");
        pending_frees[captured++] = ptr;
    }
    return ptr;
}

static bool trackString(char **dest, const cJSON *object, const char *key)
{
    if (! getStringFromJsonObject(dest, object, key))
        return false;
    trackAllocation(*dest);
    return true;
}

static void trackFree(void *ptr)
{
    for (size_t i = 0; i < captured; ++i)
        if (pending_frees[i] == ptr)
            pending_frees[i] = NULL;
    memoryFree(ptr);
}

#define getStringFromJsonObject  trackString
#define memoryAllocateZero(size) trackAllocation(memoryAllocateZero(size))
#define memoryFree               trackFree
#include "managers/node_manager.c" // NOLINT: exercises the private map invariants
#undef memoryFree
#undef memoryAllocateZero
#undef getStringFromJsonObject

static char test_config_path[] = "node-manager-map-invariant-test.json";
static char test_config_name[] = "node-manager-map-invariant-test";
static char test_node_name[]   = "configured-node";

static node_manager_config_t *createTestConfig(config_file_t *config_file)
{
    *config_file = (config_file_t) {
        .file_path = test_config_path,
        .name      = test_config_name,
    };
    return createNodeManagerConfig(config_file);
}

static void initializeTestNode(node_t *node, size_t index)
{
    *node = (node_t) {
        .name      = test_node_name,
        .hash_name = (hash_t) index + 1U,
    };
}

static void destroyTestConfig(node_manager_config_t *cfg)
{
    map_node_t_drop(&cfg->node_map);
    vec_chains_t_drop(&cfg->chains);
    memoryFree(cfg);
}

static void testMaximumFitsWithoutGrowth(void)
{
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);

    config_file_t          config_file          = {0};
    node_manager_config_t *cfg                  = createTestConfig(&config_file);
    node_t                *nodes                = memoryAllocateZero(sizeof(*nodes) * kMaxNodesPerConfig);
    const isize_t          initial_bucket_count = map_node_t_bucket_count(&cfg->node_map);

    require(map_node_t_capacity(&cfg->node_map) >= kMaxNodesPerConfig,
            "the config node map did not reserve the logical maximum");

    for (size_t i = 0; i < kMaxNodesPerConfig; ++i)
    {
        initializeTestNode(&nodes[i], i);
        require(registerNodeInMap(&nodes[i], cfg), "NodeManager refused an allowed node");
        require(map_node_t_bucket_count(&cfg->node_map) == initial_bucket_count,
                "the config node map grew while loading an allowed node");
    }

    require(map_node_t_size(&cfg->node_map) == kMaxNodesPerConfig,
            "the config node map did not retain every allowed node");
    freezeNodeMap(cfg);
    require(cfg->node_map_phase == kNodeMapPhaseFrozen, "the config node map did not enter the frozen phase");
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    require(wwStartupSucceeded(result), "NodeManager rejected a valid maximum-sized node map");

    destroyTestConfig(cfg);
    memoryFree(nodes);
}

static void testExceedMaximumRecordsStartupFailure(void)
{
    config_file_t          config_file = {0};
    node_manager_config_t *cfg         = createTestConfig(&config_file);
    node_t                *nodes       = memoryAllocateZero(sizeof(*nodes) * (kMaxNodesPerConfig + 1U));

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    for (size_t i = 0; i <= kMaxNodesPerConfig; ++i)
    {
        initializeTestNode(&nodes[i], i);
        require(registerNodeInMap(&nodes[i], cfg) == (i < kMaxNodesPerConfig),
                "NodeManager transferred ownership at the wrong capacity");
    }
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    require(result.exit_code == 1, "NodeManager did not report a node beyond the configured maximum");
    require(map_node_t_size(&cfg->node_map) == kMaxNodesPerConfig,
            "NodeManager inserted a node beyond the configured maximum");

    destroyTestConfig(cfg);
    memoryFree(nodes);
}

static void testFrozenMapMutationRecordsStartupFailure(void)
{
    config_file_t          config_file = {0};
    node_manager_config_t *cfg         = createTestConfig(&config_file);
    node_t                 node        = {0};

    freezeNodeMap(cfg);
    initializeTestNode(&node, 0);
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(! registerNodeInMap(&node, cfg), "frozen config accepted ownership");
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    require(result.exit_code == 1, "NodeManager did not report mutation after freezing the config map");
    require(map_node_t_size(&cfg->node_map) == 0, "NodeManager mutated the frozen config map");

    destroyTestConfig(cfg);
}

static void testRejectedNodeOwnership(bool singleton)
{
    node_t type    = {.type = stringDuplicate("MapProbe"), .flags = singleton ? kNodeFlagSingleton : 0};
    type.hash_type = calcHashBytes(type.type, strlen(type.type));
    nodelibraryRegister(type);
    config_file_t *file = memoryAllocateZero(sizeof(*file));
    require(mutexTryInit(&file->guard), "config guard creation failed");
    file->file_path = stringDuplicate(test_config_path);
    file->name      = stringDuplicate(test_config_name);
    file->root      = cJSON_Parse("[{\"name\":\"same\",\"type\":\"MapProbe\",\"next\":\"first\"},"
                                  "{\"type\":\"MapProbe\",\"next\":\"second\"}]");
    require(file->root != NULL, "test node JSON construction failed");
    file->nodes   = file->root;
    cJSON *second = file->nodes->child->next;
    require(cJSON_AddStringToObject(second, "name", singleton ? "other" : "same") != NULL,
            "second node name setup failed");

    node_manager_config_t *cfg     = createNodeManagerConfig(file);
    ww_startup_context_t   startup = {0};
    wwStartupContextBegin(&startup);
    captured = 0;
    tracking = true;
    nodemanagerCreateNodeInstance(cfg, file->nodes->child);
    node_t *first = nodemanagerGetConfigNodeByName(cfg, "same");
    require(first != NULL && ! startupFailurePending() && captured == kNodeAllocations,
            "first node was not registered");
    nodemanagerCreateNodeInstance(cfg, second);
    tracking = false;
    require(wwStartupContextEnd(&startup).exit_code == 1, "duplicate name or singleton was accepted");
    require(captured == ARRAY_SIZE(pending_frees) && map_node_t_size(&cfg->node_map) == 1 &&
                nodemanagerGetConfigNodeByName(cfg, "same") == first,
            "duplicate replaced the original node");
    for (size_t i = 0; i < kNodeAllocations; ++i)
    {
        require(pending_frees[i] != NULL, "duplicate rejection freed an original allocation");
        require(pending_frees[i + kNodeAllocations] == NULL, "duplicate rejection leaked a node allocation");
    }
    nodemanagerDestroyConfig(cfg);
    for (size_t i = 0; i < kNodeAllocations; ++i)
        require(pending_frees[i] == NULL, "config rollback leaked the original node");
    nodelibraryCleanup();
}

int main(void)
{
    testCaseSet("node_manager_map_invariant_test");
    testMaximumFitsWithoutGrowth();
    testExceedMaximumRecordsStartupFailure();
    testFrozenMapMutationRecordsStartupFailure();
    testRejectedNodeOwnership(false);
    testRejectedNodeOwnership(true);
    return 0;
}
