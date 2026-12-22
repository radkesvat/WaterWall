/*
 * Covers: line state index through 255, distinct dense slots, large offsets and complete line geometry.
 * Cases: large offsets, dense slot clearing, size limits, physical references and domain release.
 * CTest: waterwall.line_state_index_unit
 */
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#ifdef OS_LINUX
#include <sys/wait.h>
#include <unistd.h>
#endif

enum
{
    kTunnelCount   = kMaxChainLen,
    kLineStateSize = 3712
};

static void testLargeOffsets(void)
{
    node_t node = {
        .name        = (char *) "line-state-index-test",
        .type        = (char *) "TestTunnel",
        .layer_group = kNodeLayer4,
    };
    tunnel_chain_t *chain = tunnelchainCreate(0);
    tunnel_t       *tunnels[kTunnelCount];

    require(chain != NULL, "failed to create test chain");

    for (uint16_t i = 0; i < kTunnelCount; ++i)
    {
        tunnels[i] = tunnelCreate(&node, 0, kLineStateSize);
        require(tunnels[i] != NULL, "failed to create test tunnel");
        require(tunnels[i]->lstate_size == kLineStateSize, "unexpected aligned line-state size");
        tunnelchainInsert(chain, tunnels[i]);
    }

    uint32_t mem_offset = 0;
    for (uint16_t i = 0; i < kTunnelCount; ++i)
    {
        tunnels[i]->onIndex(tunnels[i], i, &mem_offset);
    }

    require(tunnels[18]->lstate_offset == 66816U, "19th line-state offset wrapped below 64 KiB");
    require(tunnels[255]->chain_index == 255 && tunnels[255]->lstate_offset == 946560U,
            "high-index line-state slot was truncated or wrapped");
    require(mem_offset == kTunnelCount * kLineStateSize, "indexed line-state total is incorrect");
    require(mem_offset == chain->sum_line_state_size, "indexed and accumulated line-state totals differ");

    tunnelchainDestroy(chain);
    for (uint16_t i = 0; i < kTunnelCount; ++i)
    {
        tunnelDestroy(tunnels[i]);
    }
}

#ifdef WW_TEST_LINE_DOMAIN_RELEASE
static const char  constant_domain[] = "borrowed.example";
static const char *pending_domain_frees[2];

void __real_memoryFree(void *ptr);
void __wrap_memoryFree(void *ptr);
void __wrap_memoryFree(void *ptr)
{
    require(ptr != constant_domain, "line teardown freed a constant domain");
    for (size_t i = 0; i < ARRAY_SIZE(pending_domain_frees); ++i)
        if (ptr == pending_domain_frees[i])
            pending_domain_frees[i] = NULL;
    __real_memoryFree(ptr);
}

static void testLineDomainRelease(generic_pool_t **pools, bool owns_source, bool owns_dest)
{
    line_t            *line       = lineCreateForWorker(0, pools, 0);
    address_context_t *contexts[] = {lineGetSourceAddressContext(line), lineGetDestinationAddressContext(line)};
    const bool         owned[]    = {owns_source, owns_dest};
    for (size_t i = 0; i < ARRAY_SIZE(contexts); ++i)
    {
        if (owned[i])
        {
            addresscontextDomainSetByString(contexts[i], "owned.example");
            pending_domain_frees[i] = contexts[i]->domain;
        }
        else
            addresscontextDomainSetConstMem(contexts[i], constant_domain, sizeof(constant_domain) - 1);
    }

    lineRef(line);
    lineReleaseUnregistered(line);
    for (size_t i = 0; i < ARRAY_SIZE(owned); ++i)
        require((pending_domain_frees[i] != NULL) == owned[i], "line released a domain before the final reference");
    lineUnref(line);
    require(! pending_domain_frees[0], "final line release leaked its source domain");
    require(! pending_domain_frees[1], "final line release leaked its destination domain");
}
#endif

#ifdef OS_LINUX
static void requireReferenceFailure(line_t *line, uint32_t allocation_refs, void (*operation)(line_t *),
                                    const char *message)
{
    const pid_t child = fork();
    require(child >= 0, "failed to fork invalid-reference test");
    if (child == 0)
    {
        if (allocation_refs != 1)
            atomicStoreU32Relaxed(&line->allocation_refs, allocation_refs);
        operation(line);
        _Exit(0);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1, message);
}
#endif

static void testRawLifetime(generic_pool_t **pools)
{
    line_t *line = lineCreateForWorker(0, pools, 0);
    require(lineIsAlive(line) && atomicLoadU32Relaxed(&line->allocation_refs) == 1, "invalid initial line lifetime");
#ifdef OS_LINUX
    // Corrupt only the physical count. The line still passes the logical check.
    requireReferenceFailure(line, 0, lineRef, "lineRef accepted a zero reference count");
    requireReferenceFailure(line, LINE_ALLOCATION_REFS_MAX, lineRef, "lineRef accepted reference overflow");
    requireReferenceFailure(line, 0, lineUnref, "lineUnref accepted reference underflow");
    requireReferenceFailure(line, 1, lineUnref, "lineUnref reclaimed a live allocation");
#endif

    // The observer protects the allocation after disposal. Retaining it cannot reopen the line.
    lineRef(line);
    lineReleaseUnregistered(line);
    require(! lineIsAlive(line) && ! lineCanStartWork(line, NULL) && atomicLoadU32Relaxed(&line->allocation_refs) == 1,
            "raw disposal left a live line or consumed the observer");
    lineRetainAllocation(line);
    require(! lineIsAlive(line) && ! lineCanStartWork(line, NULL) && atomicLoadU32Relaxed(&line->allocation_refs) == 2,
            "physical retention revived the line or lost a reference");
    lineUnref(line);
#ifdef OS_LINUX
    requireReferenceFailure(line, 1, lineRef, "lineRef accepted a dead line");
    requireReferenceFailure(line, 1, lineReleaseUnregistered, "lineReleaseUnregistered allowed duplicate disposal");
#endif
    lineUnref(line);
    require(genericpoolGetInUse(pools[0]) == 0, "observer release left a raw line checked out");
}

static void testDenseSlots(void)
{
    static const uint32_t size_pattern[] = {0, 1, 31, 32, 33, 63, 64, 65, 96, 97};
    static const uint32_t slot_pattern[] = {0, 32, 32, 32, 64, 64, 64, 96, 96, 128};
    uint32_t              sizes[kMaxChainLen];
    uint32_t              reserved[kMaxChainLen];
    tunnel_t             *tunnels[kMaxChainLen];
    for (unsigned i = 0; i < kMaxChainLen; ++i)
    {
        sizes[i]    = size_pattern[i % ARRAY_SIZE(size_pattern)];
        reserved[i] = slot_pattern[i % ARRAY_SIZE(slot_pattern)];
    }
    node_t          node  = {.type = (char *) "TestTunnel"};
    tunnel_chain_t *chain = tunnelchainCreate(1);
    require(chain != NULL, "failed to create dense chain");

    uint32_t offset = 0;
    for (uint16_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
    {
        tunnels[i] = tunnelCreate(&node, 1, sizes[i]);
        require(tunnels[i] != NULL, "failed to create dense tunnel");
        require(tunnels[i]->tstate_size == kCpuLineCacheSize, "tunnel-wide alignment changed");
        require(tunnels[i]->lstate_size == reserved[i], "line-state reservation is not dense");
        tunnelchainInsert(chain, tunnels[i]);
        const uint32_t expected_offset = offset;
        tunnels[i]->onIndex(tunnels[i], i, &offset);
        require(tunnels[i]->chain_index == i && tunnels[i]->lstate_offset == expected_offset &&
                    offset == expected_offset + reserved[i],
                "dense line-state indexing truncated or overlapped a slot");
    }
    require(offset == chain->sum_line_state_size, "dense indexed and reserved totals differ");
    require(tunnels[255]->lstate_size != 0 && tunnels[255]->lstate_offset > tunnels[192]->lstate_offset,
            "fixture did not reserve distinct nonzero high-index line state");

    uint32_t item_size;
    require(tunnelchainTryComputeLineItemSize(offset, &item_size), "dense line item size failed");
    require(item_size % kCpuLineCacheSize == 0, "complete line item is not cache rounded");
    require(item_size >= sizeof(line_t) + offset && item_size - sizeof(line_t) - offset < kCpuLineCacheSize,
            "complete line has excessive or insufficient terminal padding");

    master_pool_t *master = masterpoolCreateWithCapacity(4);
    require(master != NULL, "failed to create dense master pool");
    generic_pool_t *pools[] = {genericpoolCreateWithDefaultCacheAlignedAllocatorAndCapacity(master, item_size, 2)};
    require(pools[0] != NULL, "failed to create dense line pool");

    testRawLifetime(pools);
#ifdef WW_TEST_LINE_DOMAIN_RELEASE
    testLineDomainRelease(pools, true, true);
    testLineDomainRelease(pools, true, false);
    testLineDomainRelease(pools, false, true);
#endif

    // This fixture creates and owns normal lines. Exercise recycling as well as first allocation.
    for (unsigned int iteration = 0; iteration < 3; ++iteration)
    {
        line_t *line = lineCreateForWorker(0, pools, 0);
        require(lineIsAlive(line) && lineCanStartWork(line, NULL) && line->lifetime_holds == 1 &&
                    line->creator == NULL && ! lineHasParticipants(line),
                "fresh allocation did not have one raw hold and no participants");
        for (size_t word = 0; word < kTunnelMaskWordCount; ++word)
            require(line->attached_tunnels_mask[word] == 0 && line->enabled_tunnels_mask[word] == UINT64_MAX,
                    "new or recycled line inherited a slot");
        require(! linePrefersOrdinaryReadUpstream(line) && ! linePrefersOrdinaryReadDownstream(line),
                "new or recycled line inherited ordinary-read preferences");
        require(! lineIsFallback(line) && ! lineHasPeerWriteShutdown(line),
                "new or recycled line inherited fallback or peer write-shutdown state");
        require(! line->watch_eof_while_paused && ! line->wants_datagram_peer,
                "new or recycled line inherited an adapter request");
        require(line->selected_route == NULL && line->pending_init == NULL && ! line->aborting,
                "new or recycled line inherited a route or pending dispatch state");
        require(lineGetMark(line) == NULL && ! line->is_packet_line, "new normal line inherited a mark or packet role");
        require(sizeof(line->allocation_refs) == sizeof(uint32_t) && atomicLoadU32Relaxed(&line->allocation_refs) == 1,
                "new line did not start with one 32-bit reference");
        lineRef(line);
        require(atomicLoadU32Relaxed(&line->allocation_refs) == 2, "lineRef did not retain the line");
        lineUnref(line);
        require(atomicLoadU32Relaxed(&line->allocation_refs) == 1 && lineIsAlive(line),
                "lineUnref released the creator reference");
        require((uintptr_t) line % kCpuLineCacheSize == 0, "line allocation is not cache aligned");
        uint8_t *states = line->tunnels_line_state;
        require(states == (uint8_t *) line + sizeof(line_t) && (uintptr_t) states % kCpuLineCacheSize == 0,
                "line-state storage must start at the cache-aligned end of the header");
        for (size_t byte = 0; byte < item_size - sizeof(line_t); ++byte)
        {
            require(states[byte] == 0, "line creation left state or terminal padding dirty");
        }

        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
        {
            void *state = lineGetState(line, tunnels[i]);
            require(state == states + tunnels[i]->lstate_offset, "line-state offset is not measured in bytes");
            require((uintptr_t) state % 32 == 0, "line-state pointer is not 32-byte aligned");
            memorySet(state, 0xA5, reserved[i]);
        }
        uint8_t *padded_state = lineGetState(line, tunnels[2]);
        require((uintptr_t) padded_state % kCpuLineCacheSize == 32,
                "fixture did not exercise a state inside a cache line");
        lineZeroState(padded_state, sizes[2]);
        require(padded_state[sizes[2]] == 0, "line-state clearing left the slot's padding dirty");
        require(states[tunnels[2]->lstate_offset - 1] == 0xA5 && padded_state[reserved[2]] == 0xA5,
                "line-state clearing changed a neighboring slot");
        memorySet(padded_state, 0xA5, reserved[2]);

        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
        {
            lineZeroState(lineGetState(line, tunnels[i]), sizes[i]);
            const size_t cleared = tunnels[i]->lstate_offset + reserved[i];
            for (size_t byte = 0; byte < item_size - sizeof(line_t); ++byte)
            {
                const uint8_t expected = byte >= cleared && byte < offset ? 0xA5 : 0;
                require(states[byte] == expected, "line-state clearing crossed a slot boundary");
            }
            require(lineIsAlive(line) && lineGetWID(line) == 0, "slot clearing damaged the line header");
        }
        // This fixture has no event-worker binding; seed old pooled storage to
        // prove creation clears the flags without invoking owner-only setters.
        line->prefer_ordinary_read_upstream   = true;
        line->prefer_ordinary_read_downstream = true;
        line->fallback_mode                   = true;
        line->peer_write_shutdown             = true;
        line->has_mark                        = true;
        line->watch_eof_while_paused          = true;
        line->wants_datagram_peer             = true;
        lineReleaseUnregistered(line);
        require(masterpoolGetCheckedOut(master) == 0, "dense line was not returned to its pool");
    }

    genericpoolDestroy(pools[0]);
    masterpoolMakeEmpty(master);
    masterpoolDestroy(master);
    tunnelchainDestroy(chain);
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
    {
        tunnelDestroy(tunnels[i]);
    }
}

static void testSizeLimits(void)
{
    uint32_t       value          = 123;
    const uint32_t max_line_state = UINT32_MAX - 31U;
    require(tunnelTryAlignLineStateSize(max_line_state, &value) && value == max_line_state,
            "largest line-state size was rejected");
    value = 123;
    require(! tunnelTryAlignLineStateSize((size_t) max_line_state + 1U, &value) && value == 123,
            "line-state overflow changed its output");
    require(! tunnelTryAlignLineStateSize(SIZE_MAX, &value), "size_t line-state overflow was accepted");
    require(! tunnelTryAlignLineStateSize(0, NULL), "null line-state output was accepted");
    require(tunnelCreate(NULL, 0, UINT32_MAX) == NULL, "constructor accepted line-state alignment overflow");
    require(tunnelCreate(NULL, UINT32_MAX, 0) == NULL, "constructor accepted tunnel-state alignment overflow");

    const uint64_t allocator_limit = min((uint64_t) UINT32_MAX, (uint64_t) SIZE_MAX - kCpuLineCacheSize);
    const uint32_t max_item        = (uint32_t) (allocator_limit & ~((uint64_t) kCpuLineCacheSize - 1U));
    const uint32_t max_aggregate   = max_item - (uint32_t) sizeof(line_t);
    require(tunnelchainTryComputeLineItemSize(max_aggregate, &value) && value == max_item,
            "largest representable complete line item was rejected");
    value = 123;
    require(! tunnelchainTryComputeLineItemSize(max_aggregate + 1U, &value) && value == 123,
            "complete line rounding or allocator overhead overflow was accepted");
    require(! tunnelchainTryComputeLineItemSize(UINT32_MAX, &value), "complete line header overflow was accepted");
    require(! tunnelchainTryComputeLineItemSize(0, NULL), "null line-item output was accepted");
    require(tunnelchainTryComputeLineItemSize(32, &value) && value == sizeof(line_t) + kCpuLineCacheSize,
            "single short slot did not preserve the complete line boundary");
}

int main(void)
{
    testCaseSet("line_state_index_test");
    testLargeOffsets();
    testDenseSlots();
    testSizeLimits();
    return 0;
}
