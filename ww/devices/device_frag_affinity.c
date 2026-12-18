#include "devices/device_frag_affinity.h"
#include "devices/device_flow_hash.h"
#include "devices/device_packet_checksum_internal.h"
#include "global_state.h"
#include "loggers/internal_logger.h"
#include "loggers/log_rate_limiter.h"
#include "net/line_types.h"

enum
{
    kDeviceFragAffinityIpv4MoreFragments = 0x2000,
    kDeviceFragAffinityIpv4OffsetMask    = 0x1fff,
    kDeviceFragAffinityMaxPayloadEnd     = UINT16_MAX - 20U
};
typedef struct device_frag_range_s
{
    uint32_t begin, end;
} device_frag_range_t;
typedef struct device_frag_affinity_entry_s
{
    uint32_t            src, dst;
    uint16_t            ident;
    uint8_t             proto;
    bool                in_use, poisoned, wid_known, saw_last;
    wid_t               wid;
    uint64_t            expires_at_ms;
    uint64_t            zero_flow_hash;
    uint32_t            final_end;
    uint16_t            fragments;
    uint8_t             range_count, staged_count;
    device_frag_range_t ranges[kDeviceFragAffinityMaxRanges];
    sbuf_t             *staged[kDeviceFragAffinityMaxStagedPerEntry];
    routing_context_t  *routes[kDeviceFragAffinityMaxStagedPerEntry];
    sbuf_t             *assembly;
} device_frag_affinity_entry_t;
typedef struct device_frag_discard_s
{
    const char *reason;
    const char *unit;
    size_t      usage;
    size_t      requested;
    size_t      limit;
    size_t      packet_bytes;
} device_frag_discard_t;
struct device_frag_affinity_table_s
{
    buffer_pool_t               *release_pool;
    bool                         shared;
    uint16_t                     shared_padding;
    wmutex_t                     lock;
    bool                         generation_open;
    bool                         trusted_ipv4_header;
    device_fragment_policy_t     policy;
    size_t                       retained_bytes;
    uint32_t                     staged_total;
    log_rate_limiter_t           discard_limiter;
    device_frag_discard_t        last_discard;
    device_frag_affinity_entry_t entries[kDeviceFragAffinityMaxEntries];
};

static void deviceFragReportDiscard(log_rate_limiter_report_t report, device_frag_discard_t diagnostic)
{
    if (! report.should_log)
        return;
    if (diagnostic.limit != 0)
        LOGW("Device fragments: rejected %llu incoming fragment(s) "
             "(last_reason=%s, last_packet_bytes=%zu, last_usage=%zu, last_requested=%zu, "
             "last_limit=%zu, last_unit=%s, total_refusals=%llu)",
             LLU(report.events),
             diagnostic.reason,
             diagnostic.packet_bytes,
             diagnostic.usage,
             diagnostic.requested,
             diagnostic.limit,
             diagnostic.unit,
             LLU(report.total));
    else if (diagnostic.unit != NULL)
        LOGW("Device fragments: rejected %llu incoming fragment(s) "
             "(last_reason=%s, last_packet_bytes=%zu, last_requested=%zu, last_unit=%s, total_refusals=%llu)",
             LLU(report.events),
             diagnostic.reason,
             diagnostic.packet_bytes,
             diagnostic.requested,
             diagnostic.unit,
             LLU(report.total));
    else
        LOGW("Device fragments: rejected %llu incoming fragment(s) "
             "(last_reason=%s, last_packet_bytes=%zu, total_refusals=%llu)",
             LLU(report.events),
             diagnostic.reason,
             diagnostic.packet_bytes,
             LLU(report.total));
}

typedef struct device_frag_view_s
{
    uint32_t src;
    uint32_t dst;
    uint16_t ident;
    uint16_t offset;
    uint16_t payload_len;
    uint8_t  proto;
    bool     more_fragments;
} device_frag_view_t;

typedef enum device_frag_parse_result_e
{
    kDeviceFragParseNotFragment,
    kDeviceFragParseInvalid,
    kDeviceFragParseValid
} device_frag_parse_result_t;

static device_frag_parse_result_t deviceFragAffinityParse(const uint8_t *packet, uint32_t length,
                                                          bool trusted_ipv4_header, device_frag_view_t *out)
{
    if (packet == NULL || length < 20 || (packet[0] >> 4U) != 4)
    {
        return kDeviceFragParseNotFragment;
    }

    const uint16_t fragment_field = GET_BE16(packet + 6);
    if ((fragment_field & (kDeviceFragAffinityIpv4MoreFragments | kDeviceFragAffinityIpv4OffsetMask)) == 0)
    {
        return kDeviceFragParseNotFragment;
    }

    /* Preserve the association key even for a malformed fragment. */
    out->src            = GET_BE32(packet + 12);
    out->dst            = GET_BE32(packet + 16);
    out->proto          = packet[9];
    out->ident          = GET_BE16(packet + 4);
    out->offset         = (uint16_t) ((fragment_field & kDeviceFragAffinityIpv4OffsetMask) * 8U);
    out->more_fragments = (fragment_field & kDeviceFragAffinityIpv4MoreFragments) != 0;

    const uint32_t ip_header_len = (uint32_t) (packet[0] & 0x0FU) * 4U;
    const uint32_t ip_total_len  = GET_BE16(packet + 2);
    if (ip_header_len != 20 || ip_total_len <= ip_header_len || ip_total_len != length ||
        (! trusted_ipv4_header && ! deviceIpv4HeaderChecksumValid(packet, ip_header_len)))
    {
        return kDeviceFragParseInvalid;
    }

    out->payload_len = (uint16_t) (ip_total_len - ip_header_len);

    const uint32_t end = (uint32_t) out->offset + out->payload_len;
    if (out->payload_len == 0 || (out->more_fragments && (out->payload_len % 8U) != 0) ||
        end > (uint32_t) kDeviceFragAffinityMaxPayloadEnd)
    {
        return kDeviceFragParseInvalid;
    }

    return kDeviceFragParseValid;
}

/* Rejects overlap exactly as the reassembler does; adjacency is merged. */
typedef enum device_frag_account_result_e
{
    kDeviceFragAccountOk,
    kDeviceFragAccountOverlap,
    kDeviceFragAccountConflict,
    kDeviceFragAccountCapacity
} device_frag_account_result_t;

static device_frag_account_result_t deviceFragAffinityAddRange(device_frag_affinity_entry_t *entry, uint32_t begin,
                                                               uint32_t end)
{
    uint8_t insert = 0;
    while (insert < entry->range_count && entry->ranges[insert].end <= begin)
    {
        ++insert;
    }

    if (insert < entry->range_count && entry->ranges[insert].begin < end && entry->ranges[insert].end > begin)
    {
        return kDeviceFragAccountOverlap;
    }

    uint32_t merged_begin = begin;
    uint32_t merged_end   = end;
    uint8_t  erase_begin  = insert;
    uint8_t  erase_end    = insert;

    if (insert > 0 && entry->ranges[insert - 1].end == begin)
    {
        erase_begin  = (uint8_t) (insert - 1);
        merged_begin = entry->ranges[insert - 1].begin;
    }
    if (insert < entry->range_count && entry->ranges[insert].begin == end)
    {
        erase_end  = (uint8_t) (insert + 1);
        merged_end = entry->ranges[insert].end;
    }

    if (erase_begin == erase_end)
    {
        if (entry->range_count >= (uint8_t) kDeviceFragAffinityMaxRanges)
        {
            return kDeviceFragAccountCapacity;
        }
        memoryMove(&entry->ranges[insert + 1],
                   &entry->ranges[insert],
                   (size_t) (entry->range_count - insert) * sizeof(entry->ranges[0]));
        ++entry->range_count;
    }
    else
    {
        const uint8_t erased = (uint8_t) (erase_end - erase_begin);
        memoryMove(&entry->ranges[erase_begin + 1],
                   &entry->ranges[erase_end],
                   (size_t) (entry->range_count - erase_end) * sizeof(entry->ranges[0]));
        entry->range_count = (uint8_t) (entry->range_count - erased + 1);
        insert             = erase_begin;
    }

    entry->ranges[insert] = (device_frag_range_t) {.begin = merged_begin, .end = merged_end};
    return kDeviceFragAccountOk;
}

static bool deviceFragAffinityIsComplete(const device_frag_affinity_entry_t *entry)
{
    return entry->saw_last && entry->range_count == 1 && entry->ranges[0].begin == 0 &&
           entry->ranges[0].end == entry->final_end;
}

static device_frag_account_result_t deviceFragAffinityAccount(device_frag_affinity_entry_t *entry,
                                                              const device_frag_view_t     *view)
{
    const uint32_t end = (uint32_t) view->offset + view->payload_len;

    if (! view->more_fragments)
    {
        if (entry->saw_last && entry->final_end != end)
        {
            return kDeviceFragAccountConflict;
        }
        if (! entry->saw_last && entry->range_count != 0 && entry->ranges[entry->range_count - 1].end > end)
        {
            return kDeviceFragAccountConflict;
        }
    }
    else if (entry->saw_last && end > entry->final_end)
    {
        return kDeviceFragAccountConflict;
    }

    const device_frag_account_result_t range_result = deviceFragAffinityAddRange(entry, view->offset, end);
    if (range_result != kDeviceFragAccountOk)
    {
        return range_result;
    }

    if (! view->more_fragments)
    {
        entry->saw_last  = true;
        entry->final_end = end;
    }
    return kDeviceFragAccountOk;
}

static bool deviceFragAffinityHashAsWhole(uint8_t *packet, uint32_t length, uint64_t *out_hash, wid_t *out_wid)
{
    const uint16_t saved       = GET_BE16(packet + 6);
    uint32_t       worker_hash = 0;

    PUT_BE16(packet + 6, 0);
    const bool ok =
        deviceFlowAffinityHash(packet, length, out_hash) && deviceFlowWorkerHash(packet, length, &worker_hash);
    PUT_BE16(packet + 6, saved);
    if (ok)
    {
        *out_wid = (wid_t) (worker_hash % getWorkersCount());
    }
    return ok;
}

static void deviceFragRecycle(device_frag_affinity_table_t *table, sbuf_t *buf)
{
    if (table->shared)
        sbufDestroy(buf);
    else
        bufferpoolReuseBuffer(table->release_pool, buf);
}

static size_t deviceFragStagedCharge(const sbuf_t *buf, const routing_context_t *route)
{
    const size_t storage  = sbufGetAllocationCharge(buf);
    const size_t metadata = route == NULL ? 0 : routingcontextSnapshotCharge(route);
    return storage > SIZE_MAX - metadata ? SIZE_MAX : storage + metadata;
}

static void deviceFragReleaseStorage(device_frag_affinity_table_t *table, device_frag_affinity_entry_t *entry)
{
    for (unsigned i = 0; i < entry->staged_count; ++i)
    {
        routing_context_t *route = entry->routes[i];
        table->retained_bytes -= deviceFragStagedCharge(entry->staged[i], route);
        if (route != NULL)
        {
            routingcontextReset(route);
            memoryFree(route);
            entry->routes[i] = NULL;
        }
        deviceFragRecycle(table, entry->staged[i]);
    }
    table->staged_total -= entry->staged_count;
    entry->staged_count = 0;
    if (entry->assembly)
    {
        table->retained_bytes -= sbufGetAllocationCharge(entry->assembly);
        deviceFragRecycle(table, entry->assembly);
        entry->assembly = NULL;
    }
}
static void deviceFragPoison(device_frag_affinity_table_t *table, device_frag_affinity_entry_t *entry, uint64_t now)
{
    deviceFragReleaseStorage(table, entry);
    if (! entry->poisoned)
    {
        entry->poisoned      = true;
        entry->expires_at_ms = now + kDeviceFragAffinityTimeoutMs;
    }
}
static void deviceFragSweep(device_frag_affinity_table_t *table, uint64_t now)
{
    for (unsigned i = 0; i < kDeviceFragAffinityMaxEntries; ++i)
    {
        device_frag_affinity_entry_t *entry = &table->entries[i];
        if (! entry->in_use || now < entry->expires_at_ms)
            continue;
        if (entry->poisoned)
        {
            deviceFragReleaseStorage(table, entry);
            *entry = (device_frag_affinity_entry_t) {0};
        }
        else
        {
            /* Expired payload gets one fixed local poison interval. No stack receipt. */
            uint64_t expiry = entry->expires_at_ms;
            deviceFragPoison(table, entry, expiry);
            if (now >= entry->expires_at_ms)
                *entry = (device_frag_affinity_entry_t) {0};
        }
    }
}
static device_frag_affinity_table_t *deviceFragCreate(buffer_pool_t *pool, device_fragment_policy_t policy, bool shared,
                                                      uint16_t padding)
{
    if (policy != kDeviceFragmentReassemble && policy != kDeviceFragmentPreserve)
        return NULL;
    if (! pool && ! shared)
        return NULL;
    device_frag_affinity_table_t *table = memoryAllocateZero(sizeof(*table));
    if (! table)
        return NULL;
    if (! mutexTryInit(&table->lock))
    {
        memoryFree(table);
        return NULL;
    }
    table->release_pool    = pool;
    table->policy          = policy;
    table->generation_open = true;
    table->shared          = shared;
    table->shared_padding  = padding;
    return table;
}
device_frag_affinity_table_t *deviceFragAffinityCreate(buffer_pool_t *pool, device_fragment_policy_t policy)
{
    return deviceFragCreate(pool, policy, false, 0);
}
device_frag_affinity_table_t *deviceFragAffinityCreateShared(device_fragment_policy_t policy, uint16_t padding)
{
    return deviceFragCreate(NULL, policy, true, padding);
}
void deviceFragAffinityEnableShared(device_frag_affinity_table_t *table, uint16_t padding)
{
    assert(table != NULL && table->retained_bytes == 0);
    table->shared         = true;
    table->shared_padding = padding;
}

void deviceFragAffinityTrustIpv4HeaderChecksum(device_frag_affinity_table_t *table)
{
    assert(table != NULL);
#ifndef NDEBUG
    for (unsigned i = 0; i < kDeviceFragAffinityMaxEntries; ++i)
        assert(! table->entries[i].in_use);
#endif
    table->trusted_ipv4_header = true;
}
void deviceFragAffinityBeginGeneration(device_frag_affinity_table_t *table)
{
    if (! table)
        return;
    mutexLock(&table->lock);
    table->generation_open = true;
    mutexUnlock(&table->lock);
}
void deviceFragAffinityEndGeneration(device_frag_affinity_table_t *table)
{
    if (! table)
        return;
    uint64_t now = getHRTimeUs() / 1000ULL;
    mutexLock(&table->lock);
    table->generation_open = false;
    for (unsigned i = 0; i < kDeviceFragAffinityMaxEntries; ++i)
    {
        device_frag_affinity_entry_t *entry = &table->entries[i];
        /* Lifecycle thread never accesses the reader's pool. */
        if (entry->in_use && ! entry->poisoned)
        {
            entry->poisoned      = true;
            entry->expires_at_ms = now + kDeviceFragAffinityTimeoutMs;
        }
    }
    mutexUnlock(&table->lock);
}
void deviceFragAffinityReleaseStagedBuffers(device_frag_affinity_table_t *table)
{
    if (! table)
        return;
    mutexLock(&table->lock);
    for (unsigned i = 0; i < kDeviceFragAffinityMaxEntries; ++i)
        deviceFragReleaseStorage(table, &table->entries[i]);
    assert(table->retained_bytes == 0 && table->staged_total == 0);
    mutexUnlock(&table->lock);
}
void deviceFragAffinityRetireReleasePool(device_frag_affinity_table_t *table)
{
    if (! table)
        return;
    deviceFragAffinityReleaseStagedBuffers(table);
    mutexLock(&table->lock);
    table->generation_open = false;
    table->release_pool    = NULL;
    mutexUnlock(&table->lock);
}
void deviceFragAffinityDestroy(device_frag_affinity_table_t *table)
{
    if (! table)
        return;
    deviceFragAffinityReleaseStagedBuffers(table);
    deviceFragReportDiscard(logRateLimiterFlush(&table->discard_limiter), table->last_discard);
    mutexDestroy(&table->lock);
    memoryFree(table);
}

/* Caller holds the mutex and owns the reader pool. Rejections consume input. */
static device_frag_affinity_action_t deviceFragOfferLocked(
    device_frag_affinity_table_t *table, const device_frag_view_t *view, device_frag_parse_result_t parsed, sbuf_t *buf,
    device_frag_affinity_result_t *out, uint64_t now, device_frag_discard_t *diagnostic, const routing_context_t *route,
    routing_context_t **released_routes)
{
    device_frag_affinity_entry_t *entry = NULL, *free_entry = NULL;
    if (! table->generation_open)
        goto drop;
    deviceFragSweep(table, now);
    for (unsigned i = 0; i < kDeviceFragAffinityMaxEntries; ++i)
    {
        device_frag_affinity_entry_t *candidate = &table->entries[i];
        if (! candidate->in_use)
        {
            if (! free_entry)
                free_entry = candidate;
            continue;
        }
        if (candidate->src == view->src && candidate->dst == view->dst && candidate->ident == view->ident &&
            candidate->proto == view->proto)
        {
            entry = candidate;
            break;
        }
    }
    if (! entry)
    {
        if (! free_entry)
        {
            *diagnostic = (device_frag_discard_t) {.reason    = "association_table_full",
                                                   .unit      = "associations",
                                                   .usage     = kDeviceFragAffinityMaxEntries,
                                                   .requested = 1,
                                                   .limit     = kDeviceFragAffinityMaxEntries};
            goto drop;
        }
        entry  = free_entry;
        *entry = (device_frag_affinity_entry_t) {.src           = view->src,
                                                 .dst           = view->dst,
                                                 .ident         = view->ident,
                                                 .proto         = view->proto,
                                                 .in_use        = true,
                                                 .expires_at_ms = now + kDeviceFragAffinityTimeoutMs};
    }
    if (entry->poisoned)
    {
        diagnostic->reason = "poisoned_association";
        goto drop;
    }
    if (parsed == kDeviceFragParseInvalid)
    {
        diagnostic->reason = "malformed_ipv4_fragment";
        goto poison;
    }
    if (entry->fragments == kDeviceFragAffinityMaxFragments)
    {
        *diagnostic = (device_frag_discard_t) {.reason    = "association_fragment_limit",
                                               .unit      = "fragments",
                                               .usage     = entry->fragments,
                                               .requested = 1,
                                               .limit     = kDeviceFragAffinityMaxFragments};
        goto poison;
    }
    uint64_t zero_hash = 0;
    wid_t    zero_wid  = 0;
    if (table->policy == kDeviceFragmentPreserve && view->offset == 0)
    {
        if (! deviceFragAffinityHashAsWhole(sbufGetMutablePtr(buf), sbufGetLength(buf), &zero_hash, &zero_wid) ||
            (entry->wid_known && entry->zero_flow_hash != zero_hash))
        {
            diagnostic->reason = "invalid_or_conflicting_fragment_zero";
            goto poison;
        }
    }
    /* Account into a candidate so allocation refusal never publishes unwritten coverage. */
    device_frag_affinity_entry_t candidate = *entry;
    device_frag_account_result_t accounted = deviceFragAffinityAccount(&candidate, view);
    if (accounted != kDeviceFragAccountOk)
    {
        diagnostic->reason = accounted == kDeviceFragAccountOverlap    ? "overlapping_fragment"
                             : accounted == kDeviceFragAccountConflict ? "conflicting_fragment_end"
                                                                       : "association_range_limit";
        if (accounted == kDeviceFragAccountCapacity)
        {
            diagnostic->unit      = "ranges";
            diagnostic->usage     = entry->range_count;
            diagnostic->requested = 1;
            diagnostic->limit     = kDeviceFragAffinityMaxRanges;
        }
        if (accounted != kDeviceFragAccountOverlap || (view->offset == 0 && ! entry->wid_known))
            goto poison;
        goto drop;
    }
    if (table->policy == kDeviceFragmentReassemble)
    {
        const uint32_t need = 20U + (uint32_t) view->offset + view->payload_len;
        const uint16_t padding =
            table->shared ? table->shared_padding : bufferpoolGetLargeBufferPadding(table->release_pool);
        if (! entry->assembly || need > sbufGetWritableCapacity(entry->assembly))
        {
            buffer_pool_fit_t fit = {0};
            size_t            capacity;
            const bool        fits = table->shared ? sbufTryComputeCapacity(need, padding, &capacity) &&
                                                  sbufTryComputeQueueCharge(capacity, &fit.allocation_charge)
                                                   : bufferpoolQueryBestFit(table->release_pool, need, padding, &fit);
            if (! fits)
            {
                *diagnostic = (device_frag_discard_t) {
                    .reason = "unrepresentable_assembly_geometry", .unit = "payload_bytes", .requested = need};
                goto poison;
            }
            if (fit.allocation_charge > kDeviceFragAffinityMaxAssemblyBytes - table->retained_bytes)
            {
                *diagnostic = (device_frag_discard_t) {.reason    = "device_assembly_storage_budget",
                                                       .unit      = "allocation_bytes",
                                                       .usage     = table->retained_bytes,
                                                       .requested = fit.allocation_charge,
                                                       .limit     = kDeviceFragAffinityMaxAssemblyBytes};
                goto poison;
            }
            /* Reserve the full replacement, including the still-live old allocation. */
            table->retained_bytes += fit.allocation_charge;
            sbuf_t *grown = table->shared ? sbufCreateWithPadding(need, padding)
                                          : bufferpoolGetBestFit(table->release_pool, need, padding);
            if (UNLIKELY(sbufGetAllocationCharge(grown) != fit.allocation_charge ||
                         sbufGetWritableCapacity(grown) < need || sbufGetHeadroom(grown) < padding))
            {
                LOGF("Device fragment assembly: best-fit allocation geometry changed");
                abortProgramNow(1);
            }
            if (entry->assembly)
            {
                if (entry->wid_known)
                    memoryCopy(sbufGetMutablePtr(grown), sbufGetRawPtr(entry->assembly), 20);
                for (unsigned i = 0; i < entry->range_count; ++i)
                {
                    device_frag_range_t r = entry->ranges[i];
                    memoryCopy(sbufGetMutablePtr(grown) + 20 + r.begin,
                               sbufGetRawPtr(entry->assembly) + 20 + r.begin,
                               r.end - r.begin);
                }
                table->retained_bytes -= sbufGetAllocationCharge(entry->assembly);
                deviceFragRecycle(table, entry->assembly);
            }
            candidate.assembly = grown;
        }
        uint8_t *bytes = sbufGetMutablePtr(candidate.assembly);
        if (view->offset == 0)
        {
            memoryCopy(bytes, sbufGetRawPtr(buf), 20);
            candidate.wid_known = true;
        }
        memoryCopy(bytes + 20 + view->offset, sbufGetRawPtr(buf) + 20, view->payload_len);
        ++candidate.fragments;
        *entry = candidate;
        deviceFragRecycle(table, buf);
        if (! entry->wid_known || ! deviceFragAffinityIsComplete(entry))
            return kDeviceFragAffinityStaged;
        /* Fragment zero is authoritative for TOS/TTL/DF/reserved bits; clear only MF/offset. */
        PUT_BE16(bytes + 2, 20U + entry->final_end);
        PUT_BE16(bytes + 6, GET_BE16(bytes + 6) & 0xc000U);
        PUT_BE16(bytes + 10, 0);
        PUT_BE16(bytes + 10, deviceIpv4HeaderChecksum(bytes, 20));
        sbufSetLength(entry->assembly, 20U + entry->final_end);
        out->completed = entry->assembly;
        table->retained_bytes -= sbufGetAllocationCharge(entry->assembly);
        *entry = (device_frag_affinity_entry_t) {0};
        return kDeviceFragAffinityComplete;
    }
    if (view->offset == 0 && ! entry->wid_known)
    {
        candidate.zero_flow_hash = zero_hash;
        candidate.wid            = zero_wid;
        candidate.wid_known      = true;
    }
    if (! candidate.wid_known)
    {
        size_t charge = deviceFragStagedCharge(buf, route);
        if (candidate.staged_count == kDeviceFragAffinityMaxStagedPerEntry)
        {
            *diagnostic = (device_frag_discard_t) {.reason    = "association_staged_fragment_limit",
                                                   .unit      = "packets",
                                                   .usage     = candidate.staged_count,
                                                   .requested = 1,
                                                   .limit     = kDeviceFragAffinityMaxStagedPerEntry};
            goto poison;
        }
        if (table->staged_total == kDeviceFragAffinityMaxStaged)
        {
            *diagnostic = (device_frag_discard_t) {.reason    = "device_staged_fragment_limit",
                                                   .unit      = "packets",
                                                   .usage     = table->staged_total,
                                                   .requested = 1,
                                                   .limit     = kDeviceFragAffinityMaxStaged};
            goto poison;
        }
        if (charge > kDeviceFragAffinityMaxStagedBytes - table->retained_bytes)
        {
            *diagnostic = (device_frag_discard_t) {.reason    = "device_staged_storage_budget",
                                                   .unit      = "allocation_bytes",
                                                   .usage     = table->retained_bytes,
                                                   .requested = charge,
                                                   .limit     = kDeviceFragAffinityMaxStagedBytes};
            goto poison;
        }
        if (route != NULL)
        {
            routing_context_t *snapshot              = memoryAllocate(sizeof(*snapshot));
            *snapshot                                = routingcontextSnapshot(route);
            candidate.routes[candidate.staged_count] = snapshot;
        }
        candidate.staged[candidate.staged_count++] = buf;
        ++table->staged_total;
        table->retained_bytes += charge;
        ++candidate.fragments;
        *entry = candidate;
        return kDeviceFragAffinityStaged;
    }
    out->wid            = candidate.wid;
    out->released_count = candidate.staged_count;
    for (unsigned i = 0; i < candidate.staged_count; ++i)
    {
        out->released[i] = candidate.staged[i];
        table->retained_bytes -= deviceFragStagedCharge(candidate.staged[i], candidate.routes[i]);
        assert((released_routes != NULL) == (candidate.routes[i] != NULL));
        if (released_routes != NULL)
            released_routes[i] = candidate.routes[i];
        candidate.routes[i] = NULL;
    }
    table->staged_total -= candidate.staged_count;
    candidate.staged_count = 0;
    ++candidate.fragments;
    *entry = candidate;
    if (deviceFragAffinityIsComplete(entry))
        *entry = (device_frag_affinity_entry_t) {0};
    return kDeviceFragAffinityDispatch;
poison:
    deviceFragPoison(table, entry, now);
drop:
    deviceFragRecycle(table, buf);
    return kDeviceFragAffinityConsumedDrop;
}

static device_frag_affinity_action_t deviceFragOffer(device_frag_affinity_table_t *table, const uint8_t *packet,
                                                     uint32_t length, sbuf_t *buf, device_frag_affinity_result_t *out,
                                                     const routing_context_t *route,
                                                     routing_context_t      **released_routes)
{
    *out                            = (device_frag_affinity_result_t) {0};
    device_frag_view_t         view = {0};
    device_frag_parse_result_t parsed =
        deviceFragAffinityParse(packet, length, table != NULL && table->trusted_ipv4_header, &view);
    if (parsed == kDeviceFragParseNotFragment)
        return kDeviceFragAffinityNotFragment;
    assert(table && (table->shared || table->release_pool));
    device_frag_discard_t     diagnostic = {0};
    log_rate_limiter_report_t report     = {0};
    mutexLock(&table->lock);
    device_frag_affinity_action_t result = deviceFragOfferLocked(
        table, &view, parsed, buf, out, getHRTimeUs() / 1000ULL, &diagnostic, route, released_routes);
    if (diagnostic.reason != NULL)
    {
        diagnostic.packet_bytes = length;
        table->last_discard     = diagnostic;
        /* Malformed and resource-refused fragments arrive in attacker-controlled packet bursts. */
        report = logRateLimiterRecordImmediate(&table->discard_limiter, 1000);
    }
    mutexUnlock(&table->lock);
    deviceFragReportDiscard(report, diagnostic);
    return result;
}

device_frag_affinity_action_t deviceFragAffinityOffer(device_frag_affinity_table_t *table, const uint8_t *packet,
                                                      uint32_t length, sbuf_t *buf, device_frag_affinity_result_t *out)
{
    return deviceFragOffer(table, packet, length, buf, out, NULL, NULL);
}

device_frag_affinity_action_t deviceFragAffinityOfferRouted(device_frag_affinity_table_t *table, sbuf_t *buf,
                                                            const routing_context_t       *route,
                                                            device_frag_affinity_result_t *out,
                                                            routing_context_t            **released_routes)
{
    assert(table->shared && table->policy == kDeviceFragmentPreserve && route != NULL && released_routes != NULL);
    return deviceFragOffer(table, sbufGetRawPtr(buf), sbufGetLength(buf), buf, out, route, released_routes);
}
