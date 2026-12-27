/*
 * Covers: worker registry fixture; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and cleanup;
 * this header has no independent CTest entry.
 * Cases: testWorkerRegistryInstall, testWorkerRegistryInstallForDispatch, testWorkerBindWID, testWorkerRegistryRestore,
 * testWorkerRegistryInstallTable
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network or
 * application-throughput behavior.
 * CTest: owning suite registration in tests/cmake/native/; this is a helper/conditional source, not a
 * separate selectable test
 */
#pragma once
#include "fixtures/dispatch_timers.h"

/*
 * Test-only fake worker registry.
 *
 * Unit tests that stub GSTATE instead of calling createGlobalState() set
 * GSTATE.workers_count and GSTATE.shortcut_* by hand. The worker identity
 * predicates require an initialized runtime and a worker table, so a stub
 * without a table is correctly reported as "not a worker" and every
 * checked accessor - getCurrentWorkerBufferPool(), reuseBuffer(),
 * lineIsOnCurrentWorker(), the tunnel-API helpers - refuses to run.
 *
 * This fixture publishes a table that matches the stubbed counts: slots
 * [0, getWorkersCount()) are registered workers, matching production.
 *
 * Usage:
 *
 *     GSTATE.workers_count = 1;                  // 1 worker
 *     testWorkerRegistryInstall(&env->registry); // publish the table
 *     testWorkerBindWID(0);
 *     ...
 *     testWorkerRegistryRestore(&env->registry);
 */

#include "global_state.h"
#include "wloop.h"
#include "worker.h"

enum
{
    kTestWorkerRegistryMaxSlots = 8
};

typedef struct test_worker_registry_s
{
    worker_t  slots[kTestWorkerRegistryMaxSlots];
    worker_t *saved_workers;
    wloop_t  *loops[kTestWorkerRegistryMaxSlots];
    wloop_t **saved_loops;
    wid_t     loop_count;
    uint32_t  saved_close_timeout;
    uint8_t   saved_flag_initialized;
    bool      installed;
} test_worker_registry_t;

/**
 * @brief Publishes a fake worker table matching the current GSTATE.workers_count.
 *
 * Call after GSTATE.workers_count has been stubbed. Slots below
 * getWorkersCount() are registered workers; the caller supplies needed resources.
 */
static inline void testWorkerRegistryInstall(test_worker_registry_t *registry)
{
    assert(registry != NULL);
    assert(GSTATE.workers_count >= 1 && GSTATE.workers_count <= kTestWorkerRegistryMaxSlots);

    registry->saved_close_timeout    = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms     = 600000;
    registry->saved_workers          = GSTATE.workers;
    registry->saved_flag_initialized = GSTATE.flag_initialized;
    registry->loop_count             = 0;
    registry->installed              = true;

    const wid_t total = getWorkersCount();

    for (wid_t wid = 0; wid < total; ++wid)
    {
        registry->slots[wid] = (worker_t) {.wid = wid};
        atomicStoreRelaxed(&registry->slots[wid].message_admission_open, false);
    }

    GSTATE.workers          = registry->slots;
    GSTATE.flag_initialized = 1;
}

/* Synchronous tunnel dispatch needs a real callback boundary on every worker.
 * The loops are never polled and own no I/O. Restore destroys them. */
static inline void testWorkerRegistryInstallForDispatch(test_worker_registry_t *registry)
{
    testWorkerRegistryInstall(registry);
    registry->saved_loops = GSTATE.shortcut_loops;
    registry->loop_count  = getWorkersCount();
    for (wid_t wid = 0; wid < registry->loop_count; ++wid)
    {
        registry->loops[wid]      = wloopCreate(0, NULL, wid);
        registry->slots[wid].loop = registry->loops[wid];
    }
    GSTATE.shortcut_loops = registry->loops;
}

/**
 * @brief Publishes a caller-owned worker table.
 *
 * For tests that need real loops, pools or message queues in their worker slots
 * and therefore build the table themselves. It only takes care of publishing it
 * together with flag_initialized, which the identity predicates also require.
 */
static inline void testWorkerRegistryInstallTable(test_worker_registry_t *registry, worker_t *workers)
{
    assert(registry != NULL && workers != NULL);

    registry->saved_close_timeout    = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms     = 600000;
    registry->saved_workers          = GSTATE.workers;
    registry->saved_flag_initialized = GSTATE.flag_initialized;
    registry->loop_count             = 0;
    registry->installed              = true;

    GSTATE.workers          = workers;
    GSTATE.flag_initialized = 1;
}

/**
 * @brief Restores whatever worker table was published before the fixture ran.
 */
static inline void testWorkerRegistryRestore(test_worker_registry_t *registry)
{
    assert(registry != NULL);
    if (! registry->installed)
    {
        return;
    }

    if (registry->loop_count != 0)
    {
        for (wid_t wid = 0; wid < registry->loop_count; ++wid)
        {
            const wid_t saved = getWID();
            testWorkerBindWID(wid);
            tunnelDispatchQuiesce(&registry->slots[wid]);
            tunnelDispatchDrain(&registry->slots[wid]);
            wloopDestroy(&registry->loops[wid]);
            testWorkerBindWID(saved);
            registry->slots[wid].loop = NULL;
        }
        GSTATE.shortcut_loops = registry->saved_loops;
    }
    GSTATE.line_close_timeout_ms = registry->saved_close_timeout;
    GSTATE.workers          = registry->saved_workers;
    GSTATE.flag_initialized = registry->saved_flag_initialized;
    registry->installed     = false;
}
