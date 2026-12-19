#pragma once

#include "fixtures/managed_lines.h"
#include "fixtures/worker_registry_fixture.h"

/* Two registered workers with loops and buffer pools for synchronous
 * packet dispatch. The caller supplies any timer hooks. Use a worker-loop
 * fixture for queued messages, deferred wakes or autonomous producers. */
typedef struct twf_packet_workers_s
{
    test_worker_registry_t registry;
    buffer_pool_t         *pools[2];
    master_pool_t         *large;
    master_pool_t         *medium;
    master_pool_t         *small;
} twf_packet_workers_t;

static inline void twfPacketWorkersSetup(twf_packet_workers_t *env)
{
    memoryZero(env, sizeof(*env));
    env->large  = masterpoolCreateWithCapacity(8);
    env->medium = masterpoolCreateWithCapacity(8);
    env->small  = masterpoolCreateWithCapacity(8);
    twfRequire(env->large && env->medium && env->small, "packet master pools missing");
    GSTATE.workers_count         = ARRAY_SIZE(env->pools);
    GSTATE.shortcut_buffer_pools = env->pools;
    testWorkerRegistryInstallForDispatch(&env->registry);
    for (wid_t wid = 0; wid < ARRAY_SIZE(env->pools); ++wid)
    {
        testWorkerBindWID(wid);
        env->pools[wid] = bufferpoolCreate(env->large, env->medium, env->small, 4, 4096, 2048, 512, 4096, 4096);
        twfRequire(env->pools[wid] != NULL, "packet buffer pool creation failed");
        GSTATE.workers[wid].buffer_pool = env->pools[wid];
    }
    testWorkerBindWID(0);
}

static inline void twfPacketWorkersTeardown(twf_packet_workers_t *env)
{
    for (wid_t wid = 0; wid < ARRAY_SIZE(env->pools); ++wid)
    {
        testWorkerBindWID(wid);
        bufferpoolDestroy(env->pools[wid]);
    }
    testWorkerUnbindWID();
    testWorkerRegistryRestore(&env->registry);
    GSTATE.workers_count         = 0;
    GSTATE.shortcut_buffer_pools = NULL;
    masterpoolMakeEmpty(env->large);
    masterpoolMakeEmpty(env->medium);
    masterpoolMakeEmpty(env->small);
    masterpoolDestroy(env->large);
    masterpoolDestroy(env->medium);
    masterpoolDestroy(env->small);
}
