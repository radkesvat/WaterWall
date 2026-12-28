#pragma once

#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "wwapi.h"

enum
{
    kHLFDCmdUpload     = 127,
    kHLFDCmdDownload   = 128,
    kHLFDCommandOffset = 0,
    kHLFDPairIdOffset  = 1,
    kHLFDPairIdSize    = 16,
    kHLFDIntroSize     = kHLFDPairIdOffset + kHLFDPairIdSize
};

typedef struct halfduplexclient_tstate_s
{
    node_t        *upload_node;
    node_t        *download_node;
    tunnel_t      *upload_tunnel;
    tunnel_t      *download_tunnel;
    struct halfduplexclient_pair_s *pairs[];
} halfduplexclient_tstate_t;

typedef enum halfduplexclient_intro_phase_e
{
    kHalfDuplexIntroPending,
    kHalfDuplexDownloadIntroPrepared,
    kHalfDuplexDownloadIntroDelivered,
    kHalfDuplexBothIntrosPrepared
} halfduplexclient_intro_phase_t;

typedef struct halfduplexclient_pair_s
{
    tunnel_t                        *tunnel;
    line_t                          *main;
    line_t                          *upload;
    line_t                          *download;
    buffer_queue_t                   pending;
    buffer_budget_t                  budget;
    uint8_t                          pair_id[kHLFDPairIdSize];
    close_drain_t                    deadline;
    unsigned                         refs;
    struct halfduplexclient_pair_s  *next;
    struct halfduplexclient_pair_s **link;
    wloop_deferred_t                 wake;
    halfduplexclient_intro_phase_t   intro_phase;
    bool                             ending;
    bool                             est_forwarded;
} halfduplexclient_pair_t;

typedef struct halfduplexclient_lstate_s
{
    halfduplexclient_pair_t *pair;
} halfduplexclient_lstate_t;

enum
{
    kHalfDuplexClientMaxPendingBytes  = 2 * 1024 * 1024,
    kHalfDuplexClientMaxPendingCharge = 8U * 1024U * 1024U,
    kTunnelStateSize                  = sizeof(halfduplexclient_tstate_t),
    kLineStateSize                    = sizeof(halfduplexclient_lstate_t)
};

WW_EXPORT tunnel_t    *halfduplexclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t halfduplexclientTunnelApi(tunnel_t *instance, sbuf_t *message);

bool halfduplexclientTunnelDescribe(tunnel_t *t, topology_t *graph);

void halfduplexclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void halfduplexclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void halfduplexclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void halfduplexclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void halfduplexclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void halfduplexclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

static inline bool halfduplexclientTransportPaused(const halfduplexclient_pair_t *pair)
{
    return (pair->upload && tunnelConsumerPaused(pair->tunnel, pair->upload, true)) ||
           (pair->download && tunnelConsumerPaused(pair->tunnel, pair->download, true));
}

static inline halfduplexclient_pair_t *halfduplexclientGetPair(tunnel_t *t, line_t *line)
{
    halfduplexclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->pair != NULL);
    return ls->pair;
}

static inline void halfduplexclientSetPair(tunnel_t *t, line_t *line, halfduplexclient_pair_t *pair)
{
    halfduplexclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->pair == NULL);
    ++pair->refs;
    ls->pair = pair;
}

halfduplexclient_pair_t *halfduplexclientCreatePair(tunnel_t *t, line_t *main);
void                     halfduplexclientReleasePair(halfduplexclient_pair_t *pair);
void                     halfduplexclientDiscardUpload(halfduplexclient_pair_t *pair);
void                     halfduplexclientProgress(tunnel_t *t, line_t *line);
void                     halfduplexclientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);
void                     halfduplexclientEndPair(halfduplexclient_pair_t *pair, const char *reason);
bool                     halfduplexclientBeginDrain(halfduplexclient_pair_t *pair, uint64_t deadline);
void                     halfduplexclientBindPair(halfduplexclient_pair_t *pair);
void                     halfduplexclientSchedulePump(halfduplexclient_pair_t *pair);
void                     halfduplexclientQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void                     halfduplexclientStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
