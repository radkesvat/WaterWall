#pragma once
#include "buffer_pool.h"
#include "devices/device_fragment_policy.h"
#include "worker.h"

typedef struct device_frag_affinity_table_s device_frag_affinity_table_t;
enum
{
    kDeviceFragAffinityMaxEntries        = 256,
    kDeviceFragAffinityMaxStagedPerEntry = 16,
    kDeviceFragAffinityMaxRanges         = 16,
    kDeviceFragAffinityMaxStaged         = 256,
    kDeviceFragAffinityMaxStagedBytes    = 32U * 1024U * 1024U,
    kDeviceFragAffinityMaxAssemblyBytes  = 4U * 1024U * 1024U,
    kDeviceFragAffinityMaxFragments      = 8192,
    kDeviceFragAffinityTimeoutMs         = 15000
};
typedef enum device_frag_affinity_action_e
{
    kDeviceFragAffinityNotFragment,  /* Input remains caller-owned. */
    kDeviceFragAffinityDispatch,     /* Raw input and released tails transfer to caller. */
    kDeviceFragAffinityStaged,       /* Input consumed; no output. */
    kDeviceFragAffinityConsumedDrop, /* Input recycled; no output. */
    kDeviceFragAffinityComplete      /* Input consumed; completed is caller-owned. */
} device_frag_affinity_action_t;
typedef struct device_frag_affinity_result_s
{
    sbuf_t  *released[kDeviceFragAffinityMaxStagedPerEntry];
    uint8_t  released_count;
    wid_t    wid;
    sbuf_t  *completed;
} device_frag_affinity_result_t;
device_frag_affinity_table_t *deviceFragAffinityCreate(buffer_pool_t *pool, device_fragment_policy_t policy);
/* Shared detached storage, with no borrowed worker pool. */
device_frag_affinity_table_t *deviceFragAffinityCreateShared(device_fragment_policy_t policy, uint16_t padding);
/* Exclusive startup: use detached allocations under the table mutex so several
 * worker readers can share the existing device-wide fragment limits. */
void deviceFragAffinityEnableShared(device_frag_affinity_table_t *table, uint16_t padding);
/* Only before publishing a fresh table to its reader. Trust is fixed for its
 * lifetime; fragment shape/bounds and reconstructed header sums remain intact. */
void deviceFragAffinityTrustIpv4HeaderChecksum(device_frag_affinity_table_t *table);
void deviceFragAffinityDestroy(device_frag_affinity_table_t *table);
void deviceFragAffinityBeginGeneration(device_frag_affinity_table_t *table);
/* Metadata only; never recycle from the lifecycle thread before reader join. */
void deviceFragAffinityEndGeneration(device_frag_affinity_table_t *table);
/* Caller has joined the reader and reset exclusive pool ownership. */
void deviceFragAffinityReleaseStagedBuffers(device_frag_affinity_table_t *table);
void deviceFragAffinityRetireReleasePool(device_frag_affinity_table_t *table);
/* Released raw tails belong to the caller and remain in its result storage;
 * another reader's offer cannot overwrite that array. */
device_frag_affinity_action_t deviceFragAffinityOffer(device_frag_affinity_table_t *table, const uint8_t *packet,
                                                      uint32_t length, sbuf_t *buf, device_frag_affinity_result_t *out);

/* A packet consumer's preserve-only table stages the route with each tail.
 * The offered context stays borrowed. On Dispatch, the caller also owns one
 * snapshot per released tail in the same order. Keep device reader tables
 * separate, using deviceFragAffinityOffer() throughout their lifetime. */
struct routing_context_s;
device_frag_affinity_action_t deviceFragAffinityOfferRouted(device_frag_affinity_table_t *table, sbuf_t *buf,
                                                            const struct routing_context_s *route,
                                                            device_frag_affinity_result_t  *out,
                                                            struct routing_context_s      **released_routes);
