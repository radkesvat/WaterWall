#pragma once

#include "tunnel_progress.h"
#include "wwapi.h"

enum
{
    kHLFDCmdUpload                   = 127,
    kHLFDCmdDownload                 = 128,
    kHLFDCommandOffset               = 0,
    kHLFDPairIdOffset                = 1,
    kHLFDPairIdSize                  = 16,
    kHLFDIntroSize                   = kHLFDPairIdOffset + kHLFDPairIdSize,
    kHmapCap                         = 16 * 4,
    kMaxBuffering                    = (65535 * 2),
    kHalfDuplexServerDetachedUploads = 64,
    kHalfDuplexServerDetachedCharge  = 8 * 1024 * 1024,
};

typedef struct halfduplex_pair_id_s
{
    uint8_t bytes[kHLFDPairIdSize];
} halfduplex_pair_id_t;

static inline size_t halfduplexPairIdHash(const halfduplex_pair_id_t *pair_id)
{
    return (size_t) calcHashBytes(pair_id->bytes, sizeof(pair_id->bytes));
}

static inline bool halfduplexPairIdEqual(const halfduplex_pair_id_t *left, const halfduplex_pair_id_t *right)
{
    return memoryCompare(left->bytes, right->bytes, sizeof(left->bytes)) == 0;
}

#define i_type hmap_cons_t                        // NOLINT
#define i_key  halfduplex_pair_id_t               // NOLINT
#define i_val  struct halfduplexserver_lstate_s * // NOLINT
#define i_hash halfduplexPairIdHash               // NOLINT
#define i_eq   halfduplexPairIdEqual              // NOLINT
#include "stc/hmap.h"
#undef i_eq
#undef i_hash
#undef i_val
#undef i_key
#undef i_type

typedef enum halfduplexserver_state_e
{
    kHalfDuplexAwaitingIntro,
    kHalfDuplexUploadWaiting,
    kHalfDuplexUploadPaired,
    kHalfDuplexDownloadWaiting,
    kHalfDuplexDownloadPaired,
    kHalfDuplexTransportMigrated,
    kHalfDuplexTransportFinishPending,
    kHalfDuplexService,
    kHalfDuplexServiceFinishPending,
    kHalfDuplexUploadDetached
} halfduplexserver_state_t;

typedef struct halfduplexserver_worker_s
{
    struct halfduplexserver_lstate_s *services;
    close_drain_t                    *drains;
} halfduplexserver_worker_t;

typedef struct halfduplexserver_tstate_s
{
    node_t                   *pair_node;
    tunnel_t                 *owner;
    wmutex_t                  pending_line_maps_mutex;
    hmap_cons_t               upload_line_map;
    hmap_cons_t               download_line_map;
    bool                      pending_line_maps_mutex_initialized;
    size_t                    detached_count;
    size_t                    detached_charge;
    halfduplexserver_worker_t workers[];
} halfduplexserver_tstate_t;

typedef struct halfduplexserver_lstate_s
{
    // A transport records its own line, ingress and service. Only the
    // service maps both transport lines to their respective ingresses.
    line_t                  *upload_line;
    line_t                  *download_line;
    line_t                  *main_line;
    tunnel_t                *ingress_tunnel;
    tunnel_t                *upload_tunnel;
    tunnel_t                *download_tunnel;
    halfduplexserver_state_t state;

    halfduplex_pair_id_t pair_id;
    // A validated upload can outlive its transport. A service or the
    // detached rendezvous entry owns these pieces only after upload EOF.
    buffer_queue_t                     detached;
    size_t                             initial_bytes;
    bool                               startup_active;
    struct halfduplexserver_lstate_s  *next_service;
    struct halfduplexserver_lstate_s **service_link;
    close_drain_t                      close_drain;
    tunnel_wake_t                      wake;
} halfduplexserver_lstate_t;

typedef struct halfduplexserver_detached_upload_s
{
    halfduplexserver_lstate_t entry;
    tunnel_t                 *owner;
    wid_t                     worker;
    size_t                    charge;
} halfduplexserver_detached_upload_t;

typedef enum halfduplexserver_pending_result_e
{
    kHalfDuplexServerPendingInserted,
    kHalfDuplexServerPendingDuplicate,
    kHalfDuplexServerPendingMatchedLocal,
    kHalfDuplexServerPendingMatchedRemote
} halfduplexserver_pending_result_e;

typedef struct halfduplexserver_pending_decision_s
{
    halfduplexserver_pending_result_e result;
    halfduplexserver_lstate_t        *peer;
    wid_t                             target_wid;
} halfduplexserver_pending_decision_t;

enum
{
    kTunnelStateSize = sizeof(halfduplexserver_tstate_t),
    kLineStateSize   = sizeof(halfduplexserver_lstate_t)
};

WW_EXPORT void         halfduplexserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *halfduplexserverTunnelCreate(node_t *node);

bool halfduplexserverTunnelDescribe(tunnel_t *t, topology_t *graph);
void halfduplexserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void halfduplexserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t halfduplexserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void halfduplexserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void halfduplexserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t halfduplexserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

halfduplexserver_lstate_t *halfduplexserverCreateService(tunnel_t *owner, halfduplexserver_lstate_t *download);
void                       halfduplexserverLinestateDestroy(halfduplexserver_lstate_t *ls);

static inline tunnel_t *halfduplexserverOwner(tunnel_t *t)
{
    halfduplexserver_tstate_t *ts = tunnelGetState(t);
    assert(ts->owner != NULL);
    return ts->owner;
}

#ifdef WW_HALFDUPLEXSERVER_RENDEZVOUS_TEST_SEAM
halfduplexserver_pending_decision_t halfduplexserverTestPendingClaim(halfduplexserver_tstate_t *ts,
                                                                     halfduplexserver_lstate_t *ls, bool is_upload);
void                                halfduplexserverPendingBeforeLockTestSeam(bool is_upload);
void                                halfduplexserverPendingMissTestSeam(bool is_upload);
#endif

/* Pool geometry is finalized before payload, not during construction. */
static inline uint64_t halfduplexserverWaitingLimit(line_t *line)
{
    const uint64_t basis = bufferpoolGetWaitingBudgetBasis(lineGetBufferPool(line));
    return (uint64_t) kMaxBuffering * max(UINT64_C(1), (basis + 32767) / 32768);
}

void halfduplexserverProgress(tunnel_t *t, line_t *line);
void halfduplexserverCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);
void halfduplexserverBindService(halfduplexserver_lstate_t *service);
void halfduplexserverScheduleStartup(tunnel_t *t, line_t *main);
void halfduplexserverCloseGroup(tunnel_t *actor, line_t *main, line_t *finished, const char *reason);
bool halfduplexserverTakeDetachedUpload(tunnel_t *t, line_t *line, buffer_queue_t *queue);
void halfduplexserverDetachWaitingUpload(tunnel_t *t, line_t *line);
void halfduplexserverBeginServiceClose(tunnel_t *t, line_t *main, uint64_t deadline_ms);
void halfduplexserverQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void halfduplexserverStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
