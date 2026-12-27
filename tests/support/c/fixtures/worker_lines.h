#pragma once
#include "fixtures/dispatch_timers.h"

/* Explicit worker-zero pools/loop and normal-line fixtures. The scenario owns line shutdown and visible teardown. */
#include "fixtures/buffer_ledger.h"
#include "fixtures/raw_line.h"
#include "fixtures/splice_inventory.h"
#include "wevent.h"
#include "wwapi.h"

// ---------------------------------------------------------------------------
// worker environment
// ---------------------------------------------------------------------------

typedef struct twf_worker_env_s
{
    master_pool_t             *large_master;
    master_pool_t             *small_master;
    master_pool_t             *medium_master;
    master_pool_t             *splice_master;
    master_pool_t             *wios_master;
    buffer_pool_t             *pool;
    buffer_pool_t             *pool_shortcut[1];
    threadsafe_generic_pool_t *wios_pool;
    threadsafe_generic_pool_t *wios_shortcut[1];
    wloop_t                   *loop;
    wloop_t                   *loop_shortcut[1];
    worker_t                   worker;
} twf_worker_env_t;

enum
{
    kTwfDefaultSmallBufferSize = 1024
};

/**
 * Publish a single-worker environment: one buffer pool and one real event loop, both reachable through the
 * GSTATE shortcuts that lineGetBufferPool() and getWorkerLoop() use.
 *
 * @param left_padding left padding every pooled buffer must reserve, mirroring what the chain would have summed
 *                     from the nodes' required_padding_left. Tunnels that prepend headers need it.
 * @param small_buffer_size small-buffer size. Packet-side tunnels validate this against
 *                          kMaxAllowedPacketLength, so they need more than the default.
 */
static void twfWorkerEnvSetupWithBufferSizes(twf_worker_env_t *env, uint32_t large_buffer_size,
                                             uint32_t small_buffer_size, uint16_t left_padding, uint32_t splice_limit,
                                             uint32_t waiting_budget_basis)
{
    memoryZero(env, sizeof(*env));
    testSpliceInventoryInitialize(left_padding);

    GSTATE.flag_initialized = true;

    // The total is exactly the number of event workers.
    GSTATE.workers_count = 1;
    GSTATE.line_close_timeout_ms = 600000;

    env->large_master  = masterpoolCreateWithCapacity(8);
    env->small_master  = masterpoolCreateWithCapacity(8);
    env->medium_master = masterpoolCreateWithCapacity(8);
    env->splice_master = masterpoolCreateWithCapacity(8);
    env->wios_master   = masterpoolCreateWithCapacity(8);
    twfRequire(env->large_master != NULL && env->small_master != NULL && env->wios_master != NULL,
               "failed to create the test master pools");

    env->pool = bufferpoolCreate(env->large_master,
                                 env->medium_master,
                                 env->small_master,
                                 4,
                                 large_buffer_size,
                                 MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                 small_buffer_size,
                                 splice_limit,
                                 waiting_budget_basis);
    twfRequire(env->pool != NULL, "failed to create the test buffer pool");

    // Must happen before any buffer leaves the pool, exactly like the runtime does it during chain finalization.
    bufferpoolUpdateAllocationPaddings(env->pool, left_padding, left_padding, left_padding, left_padding);

    env->pool_shortcut[0]        = env->pool;
    GSTATE.shortcut_buffer_pools = env->pool_shortcut;

    env->wios_pool = threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(env->wios_master, sizeof(wio_t), 8);
    twfRequire(env->wios_pool != NULL, "failed to create the test wios pool");
    env->wios_shortcut[0]      = env->wios_pool;
    GSTATE.shortcut_wios_pools = env->wios_shortcut;

    env->loop = wloopCreate(WLOOP_FLAG_AUTO_FREE, env->pool, 0);
    twfRequire(env->loop != NULL, "failed to create the test event loop");
    /* Scenarios drive this loop directly instead of entering wloopRun(). */
    atomicStoreExplicit(&env->loop->status, WLOOP_STATUS_RUNNING, memory_order_release);

    env->loop_shortcut[0] = env->loop;
    GSTATE.shortcut_loops = env->loop_shortcut;

    env->worker    = (worker_t) {.wid = 0, .buffer_pool = env->pool, .wios_pool = env->wios_pool, .loop = env->loop};
    GSTATE.workers = &env->worker;
    testWorkerBindWID(0);

    twfBufferLedgerReset();
}

static void twfWorkerEnvSetupWithSmallBuffers(twf_worker_env_t *env, uint32_t large_buffer_size,
                                              uint32_t small_buffer_size, uint16_t left_padding)
{
    twfWorkerEnvSetupWithBufferSizes(env,
                                     large_buffer_size,
                                     small_buffer_size,
                                     left_padding,
                                     min(large_buffer_size, (uint32_t) SPLICE_PAYLOAD_LIMIT),
                                     large_buffer_size);
}

static void twfWorkerEnvSetup(twf_worker_env_t *env, uint32_t large_buffer_size, uint16_t left_padding)
{
    twfWorkerEnvSetupWithSmallBuffers(env, large_buffer_size, kTwfDefaultSmallBufferSize, left_padding);
}

static inline size_t twfWorkerRunnableCount(const twf_worker_env_t *env)
{
    const struct list_head *queue = &env->worker.dispatch.runnable;
    if (queue->next == NULL)
        return 0;
    size_t                  count = 0;
    const struct list_node *node;
    list_for_each(node, queue)
    {
        ++count;
    }
    return count;
}

static void twfWorkerEnvTeardown(twf_worker_env_t *env)
{
    twfRequireNoLeakedBuffers();

    // Fixtures that install worker messages detach the queue and loop together.
    env->worker.loop = env->loop;
    tunnelDispatchQuiesce(&env->worker);
    tunnelDispatchDrain(&env->worker);
    wloopDestroy(&env->loop);
    testWorkerUnbindWID();
    GSTATE.flag_initialized      = false;
    GSTATE.workers               = NULL;
    GSTATE.shortcut_buffer_pools = NULL;
    GSTATE.shortcut_wios_pools   = NULL;
    GSTATE.shortcut_loops        = NULL;

    threadsafegenericpoolDestroy(env->wios_pool);
    bufferpoolDestroy(env->pool);
    masterpoolMakeEmpty(env->large_master);
    masterpoolMakeEmpty(env->small_master);
    masterpoolMakeEmpty(env->medium_master);
    masterpoolMakeEmpty(env->splice_master);
    masterpoolMakeEmpty(env->wios_master);
    masterpoolDestroy(env->large_master);
    masterpoolDestroy(env->small_master);
    masterpoolDestroy(env->medium_master);
    masterpoolDestroy(env->splice_master);
    masterpoolDestroy(env->wios_master);
}

// ---------------------------------------------------------------------------
// lines
// ---------------------------------------------------------------------------

/**
 * Allocate bare storage for isolated state helpers. Use a managed
 * chain and a registered creator for flow events.
 */
static line_t *twfLineCreate(uint32_t lstate_size)
{
    line_t *l = memoryAllocateCacheAlignedZero(sizeof(line_t) + lstate_size);
    twfRequire(l != NULL, "failed to allocate a test line");
    testRawLineInit(l, 0);
    return l;
}

static uint32_t twfLineRefCount(const line_t *l)
{
    return (uint32_t) atomicLoadU32Relaxed(&((line_t *) (uintptr_t) l)->allocation_refs);
}

static void twfLineDestroy(line_t *l)
{
    addresscontextReset(&l->routing_context.src_ctx);
    addresscontextReset(&l->routing_context.dest_ctx);
    lineClearUsers(l);
    memoryFreeAligned(l);
}

/**
 * Require that a tunnel's line state is entirely zero, which is the terminal shape every LinestateDestroy() and
 * every failing LinestateInitialize() must leave behind.
 */
static void twfRequireLineStateZeroed(const line_t *l, const tunnel_t *t, const char *message)
{
    const uint8_t *state = (const uint8_t *) lineGetState((line_t *) (uintptr_t) l, (tunnel_t *) (uintptr_t) t);
    for (uint32_t i = 0; i < t->lstate_size; ++i)
    {
        twfRequire(state[i] == 0, message);
    }
}

// ---------------------------------------------------------------------------
// pool-backed lines
// ---------------------------------------------------------------------------
//
// Standalone pools exercise raw allocations without runtime slots.
// Use the indexed chain in managed_lines.h for dispatch.

typedef struct twf_line_pool_s
{
    master_pool_t  *master;
    generic_pool_t *pools[1];
} twf_line_pool_t;

/**
 * Publish a single-worker pool for raw lifetime and storage checks.
 *
 * @param lstate_size Aligned storage following the raw line header.
 */
static void twfLinePoolSetup(twf_line_pool_t *lp, uint32_t lstate_size, uint32_t capacity)
{
    memoryZero(lp, sizeof(*lp));

    lp->master = masterpoolCreateWithCapacity(2 * capacity);
    twfRequire(lp->master != NULL, "failed to create the test line master pool");

    lp->pools[0] = genericpoolCreateWithDefaultCacheAlignedAllocatorAndCapacity(
        lp->master, sizeof(line_t) + lstate_size, capacity);
    twfRequire(lp->pools[0] != NULL, "failed to create the test line pool");
}

static line_t *twfLinePoolCreateLine(twf_line_pool_t *lp)
{
    line_t *l = lineCheckout(0, lp->pools, 0, 0);
    twfRequire(l != NULL, "failed to create a pooled test line");
    return l;
}

/**
 * Release the pool after every creator and observer reference is settled.
 */
static void twfLinePoolTeardown(twf_line_pool_t *lp)
{
    genericpoolDestroy(lp->pools[0]);
    masterpoolDestroy(lp->master);
}

// ---------------------------------------------------------------------------
// the owner Finish postcondition
// ---------------------------------------------------------------------------

/**
 * After retirement, only the observer may still retain the allocation.
 *
 * The line goes back to its pool here, so @p l is dangling on return. A caller that keeps the pointer in a
 * fixture must clear it before any teardown that would inspect it.
 */
static void twfRequireOwnedLineReclaimed(line_t *l, const char *what)
{
    char message[192];

    twfRequire(! lineIsAlive(l), "observer outlived a missing retirement");
    snprintf(message, sizeof(message), "%s did not leave exactly the observer reference", what);
    twfRequireEqualU32(twfLineRefCount(l), 1, message);

    lineUnref(l);
}
