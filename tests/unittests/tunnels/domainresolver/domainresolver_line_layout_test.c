/*
 * Covers: domainresolver line layout; the explicit inputs, callbacks and expected results below define
 * this suite.
 * CTest: waterwall.domainresolver_line_layout_unit
 */
#include "DomainResolver/structure.h"

#include "fixtures/single_worker.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static bool user_destroyed;

static void destroyUserState(tunnel_t *resolver, tunnel_t *owner, line_t *line, void *state)
{
    discard owner;
    require(lineIsAlive(line) && ! lineCanStartWork(line, resolver), "cleanup left protocol admission open");
    require(*(uint8_t *) state == 0x5A, "user destroy hook received the wrong embedded state");
    user_destroyed = true;
}

int main(void)
{
    testCaseSet("domainresolver_line_layout_test");
    twfRuntimeSetup();
    node_t    node     = {.type = (char *) "DomainResolver"};
    tunnel_t *resolver = tunnelCreate(&node, sizeof(domainresolver_tstate_t), sizeof(domainresolver_lstate_t));
    require(resolver != NULL, "failed to create resolver layout fixture");
    domainresolverTunnelSetPrepareHook(resolver, NULL, 1, NULL, destroyUserState);
    domainresolver_tstate_t *ts = tunnelGetState(resolver);
    require(ts->user_lstate_size == 32, "embedded user state was not rounded to 32 bytes");
    require(ts->user_lstate_offset == tunnelGetCorrectAlignedLineStateSize(sizeof(domainresolver_lstate_t)),
            "embedded user state has the wrong offset");
    require(resolver->lstate_size == ts->user_lstate_offset + 32, "resolver reservation differs from embedded layout");

    /* The resolver creates only its own slot. Two real neighboring
     * reservations expose a write past either end, even in Release. */
    tunnel_t *before = tunnelCreate(NULL, 0, 32);
    tunnel_t *after  = tunnelCreate(NULL, 0, 32);
    require(before != NULL && after != NULL, "failed to create layout sentinels");
    tunnelBind(before, resolver);
    tunnelBind(resolver, after);
    tunnel_t       *path[]    = {before, resolver, after};
    tunnel_chain_t *chain     = twfChainCreate(path, ARRAY_SIZE(path), false);
    const uint32_t following = resolver->lstate_offset + resolver->lstate_size;
    require(resolver->lstate_offset == 32 && after->lstate_offset == following,
            "resolver did not receive the expected adjacent reservations");
    uint32_t item_size;
    require(tunnelchainTryComputeLineItemSize(following + 32, chain->tunnels.len, &item_size),
            "resolver line item overflowed");
    require(genericpoolGetItemSize(chain->line_pools[0]) == item_size, "finalized line has the wrong reservation");
    line_t  *line   = twfObservedLine(resolver);
    uint8_t *states = lineGetState(line, before);
    memorySet(states, 0xA5, 32);
    memorySet(states + following, 0xA5, 32);

    domainresolver_lstate_t *ls = lineGetState(line, resolver);
    require((uintptr_t) ls % kCpuLineCacheSize == 32, "resolver fixture starts on a cache boundary");
    void *user = domainresolverTunnelGetUserLineState(resolver, line);
    memorySet(user, 0x5A, ts->user_lstate_size);
    domainresolverLinestateInitialize(resolver, ls);
    for (size_t i = 0; i < ts->user_lstate_size; ++i)
    {
        require(((uint8_t *) user)[i] == 0, "resolver initialization did not clear embedded user state");
    }
    *(uint8_t *) user = 0x5A;
    tunnelCloseFrom(resolver, line, domainresolverLinestateDestroy);
    require(user_destroyed, "resolver did not invoke embedded-state destruction");
    for (size_t i = 0; i < following + 32; ++i)
    {
        const uint8_t expected = i < 32 || i >= following ? 0xA5 : 0;
        require(states[i] == expected, "resolver initialization or destruction overwrote a neighboring slot");
    }
    memoryZeroAligned32(states, 32);
    memoryZeroAligned32(states + following, 32);
    require(! lineIsAlive(line) && ! lineTunnelIsAttached(line, resolver), "creator survived slot cleanup");
    twfReleaseObservedLine(line);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "resolver line was not reclaimed");
    twfChainDestroy(chain);
    tunnelDestroy(after);
    tunnelDestroy(resolver);
    tunnelDestroy(before);
    twfRuntimeTeardown();
    return 0;
}
