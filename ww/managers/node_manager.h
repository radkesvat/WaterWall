#pragma once

/*
 * Node manager APIs for parsing node configs, building chains, and lifecycle.
 */

#include "cJSON.h"
#include "node_builder/config_file.h"
#include "node_builder/node_library.h"
#include "startup.h"
#include "wlibc.h"
#include "worker.h"

//  configFile:
//      info
//
//      Node1:
//              info
//              tunnel1
//      Node2:
//              info
//              tunnel2
//      Node3:
//              info
//              tunnel3
//
//
// * Nodes inside each file are isaloted.

struct node_manager_s;
struct node_manager_config_s;
typedef struct node_manager_config_s node_manager_config_t;

/**
 * @brief Run one node in a config chain context.
 *
 * @param cfg Node manager config.
 * @param n1 Node to run.
 * @param chain_index Chain index.
 */
void nodemanagerRunNode(node_manager_config_t *cfg, node_t *n1, uint8_t chain_index);

/**
 * @brief Find a node in config by hashed name.
 *
 * @param cfg Node manager config.
 * @param hash_node_name Hashed node name.
 * @return node_t* Found node or NULL.
 */
node_t *nodemanagerGetConfigNodeByHash(node_manager_config_t *cfg, hash_t hash_node_name);

/**
 * @brief Find a node in config by plain name.
 *
 * @param cfg Node manager config.
 * @param name Node name.
 * @return node_t* Found node or NULL.
 */
node_t *nodemanagerGetConfigNodeByName(node_manager_config_t *cfg, const char *name);

/**
 * @brief Allocate and zero-initialize a new node object.
 *
 * @return node_t* Allocated node.
 */
node_t *nodemanagerNewNode(void);

/**
 * @brief Build a top-level config node from one node JSON object.
 *
 * This API is only valid while NodeManager is loading the config's declared
 * nodes. A tunnel that owns an internal child node should keep that child
 * private. Configure it with nodeConfigureChild() and destroy it with
 * nodeDestroyChild(). Finalized chains include their children in lifecycle
 * traversal. Internal children do not belong in the config node map.
 *
 * @param cfg Node manager config.
 * @param node_json Node JSON object.
 */
void nodemanagerCreateNodeInstance(node_manager_config_t *cfg, cJSON *node_json);

/**
 * @brief Construct and validate the instance of a configured or private node.
 *
 * Start with an empty instance. The constructor returns a tunnel or NULL.
 * Only this function publishes the result, after validating the callback
 * table. The owner handles descriptor cleanup on either result.
 *
 * @param node Node whose createHandle is invoked.
 * @return true when node->instance is ready, false when it remains NULL.
 */
WW_MUST_USE bool nodemanagerCreateTunnelInstance(node_t *node);

/**
 * @brief Build and finalize a parsed config without calling prepare/start hooks.
 *
 * @param config_file Parsed config file.
 */
ww_startup_result_t nodemanagerBuildConfigFile(config_file_t *config_file);

/* Once all configurations are built and shared buffers are ready, prepare and
 * start every configuration. No further configurations may be built afterward. */
ww_startup_result_t nodemanagerStartConfigs(void);

/**
 * @brief Stop finalized chains. The main thread owns request, wait and Stop.
 * Each pass runs once. Each worker separately quiesces its local resources
 * after its loop and dispatcher have closed ordinary admission.
 */
void nodemanagerQuiesceRequest(const ww_lifecycle_context_t *context);
void nodemanagerQuiesceWorker(wid_t wid, const ww_lifecycle_context_t *context);
void nodemanagerQuiesceWait(const ww_lifecycle_context_t *context);
void nodemanagerStop(const ww_lifecycle_context_t *context);

/**
 * @brief Stop worker-local resources owned by all loaded tunnel instances.
 *
 * Must be called on the worker identified by @p wid before that worker's loop
 * and pools are destroyed.
 *
 * @param wid Worker whose local tunnel resources should be stopped.
 */
void nodemanagerStopWorkerResources(wid_t wid, const ww_lifecycle_context_t *context);

/**
 * @brief Get global node manager state pointer.
 *
 * @return struct node_manager_s* Current global state.
 */
struct node_manager_s *nodemanagerGetState(void);

/**
 * @brief Set global node manager state pointer.
 *
 * @param state External state object.
 */
void nodemanagerSetState(struct node_manager_s *state);

/**
 * @brief Create and initialize global node manager state.
 *
 * @return struct node_manager_s* Created manager state.
 */
struct node_manager_s *nodemanagerCreate(void);

/**
 * @brief Destroy one node and its runtime instance.
 *
 * @param node Node object.
 */
void nodemanagerDestroyNode(node_t *node);

// stop workers that running config files before calling this
/**
 * @brief Destroy one node-manager config and all owned resources.
 *
 * @param cfg Config object.
 */
void nodemanagerDestroyConfig(node_manager_config_t *cfg);

// stop workers that running config files before calling this
/**
 * @brief Destroy global node manager and all loaded configs.
 */
void nodemanagerDestroy(void);

/* API selectors only inspect declared top-level nodes. Configuration names are
 * logical JSON names, never paths; ambiguity precedes permissions/registration. */
typedef enum node_api_target_status_e
{
    kNodeApiTargetFound = 0,
    kNodeApiTargetNotFound,
    kNodeApiTargetAmbiguous
} node_api_target_status_t;
node_api_target_status_t nodemanagerResolveApiTarget(const char *config, const char *node, tunnel_t **target,
                                                     const char **resolved_config);
/* Borrowed immutable logical name; NULL for a missing/unnamed configuration. */
const char *nodemanagerConfigName(const node_manager_config_t *config);
