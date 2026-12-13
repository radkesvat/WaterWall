#pragma once

#include "ReverseClient/reverseclient_activation.h"
#include "ReverseClient/reverseclient_handshake.h"
#include "wwapi.h"

typedef enum reverseserver_phase_e
{
    kReverseHalfClosed,
    kReverseHalfOpening,
    kReverseHalfWaiting,
    kReverseHalfPaired,
    kReverseHalfDraining
} reverseserver_phase_t;

typedef struct reverseserver_lstate_s
{
    struct reverseserver_lstate_s *prev;
    struct reverseserver_lstate_s *next;
    /* Only the opening side is set until pairing. Both lines are borrowed. */
    line_t *user_line;
    line_t *reverse_line;
    /* Source FIFO while waiting or paired, outbound FIFO on the survivor during close. */
    buffer_queue_t        pending;
    buffer_budget_t       pending_budget;
    sbuf_t               *activation;
    close_drain_t         close_drain;
    tunnel_t             *drain_tunnel;
    unsigned              handoff_depth;
    uint64_t              replay_admitted;
    uint32_t              replay_admitted_buffers;
    uint32_t              handshake_read;
    reverseserver_phase_t phase;
    bool                  handshake_mismatch;
    bool                  migrated;
    bool                  replaying;
    bool                  output_paused;
    bool                  source_paused;
} reverseserver_lstate_t;

typedef struct reverseserver_waitlist_s
{
    reverseserver_lstate_t *head;
    reverseserver_lstate_t *tail;
    atomic_uint             count; /* Eligible for remote matching. Companions stay local. */
} reverseserver_waitlist_t;

typedef struct reverseserver_worker_state_s
{
    reverseserver_waitlist_t users;
    reverseserver_waitlist_t reverse_links;
    atomic_uint              incoming; /* Transfers reserved against waiting users until replay completes. */
    close_drain_t           *drains;
} reverseserver_worker_state_t;

typedef struct reverseserver_tstate_s
{
    uint8_t                     *handshake_bytes;
    uint32_t                     handshake_length;
    uint32_t                     activation_min_size;
    uint32_t                     activation_max_size;
    reverseserver_worker_state_t workers[];
} reverseserver_tstate_t;

enum
{
    kTunnelStateSize               = sizeof(reverseserver_tstate_t),
    kLineStateSize                 = sizeof(reverseserver_lstate_t),
    kReverseServerPendingBytes     = 2 * 1024 * 1024,
    kReverseServerPendingCharge    = 8 * 1024 * 1024,
    kReverseServerReplayDeliveries = 1024
};

WW_EXPORT void         reverseserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *reverseserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t reverseserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void reverseserverTunnelUpStreamInit(tunnel_t *t, line_t *reverse_line);
void reverseserverTunnelUpStreamFinish(tunnel_t *t, line_t *reverse_line);
void reverseserverTunnelUpStreamPayload(tunnel_t *t, line_t *reverse_line, sbuf_t *buf);
void reverseserverTunnelUpStreamPause(tunnel_t *t, line_t *reverse_line);
void reverseserverTunnelUpStreamResume(tunnel_t *t, line_t *reverse_line);

void reverseserverTunnelDownStreamInit(tunnel_t *t, line_t *user_line);
void reverseserverTunnelDownStreamEst(tunnel_t *t, line_t *user_line);
void reverseserverTunnelDownStreamFinish(tunnel_t *t, line_t *user_line);
void reverseserverTunnelDownStreamPayload(tunnel_t *t, line_t *user_line, sbuf_t *buf);
void reverseserverTunnelDownStreamPause(tunnel_t *t, line_t *user_line);
void reverseserverTunnelDownStreamResume(tunnel_t *t, line_t *user_line);

void reverseserverLinestateInitialize(reverseserver_lstate_t *ls, line_t *user_line, line_t *reverse_line);
void reverseserverLinestateDestroy(reverseserver_lstate_t *ls);

void reverseserverEnterWaiting(reverseserver_waitlist_t *list, reverseserver_lstate_t *half);
void reverseserverLeaveWaiting(reverseserver_waitlist_t *list, reverseserver_lstate_t *half,
                               reverseserver_phase_t next);

void reverseserverMatchUser(tunnel_t *t, line_t *user_line);
void reverseserverMatchReverse(tunnel_t *t, line_t *reverse_line);

sbuf_t *reverseserverCreateActivation(const reverseserver_tstate_t *ts, line_t *reverse_line);
void    reverseserverPair(tunnel_t *t, line_t *user_line, line_t *reverse_line);
void    reverseserverDrainPair(tunnel_t *t, line_t *user_line);
void    reverseserverForwardPairedPayload(tunnel_t *t, line_t *line, sbuf_t *buf);

void reverseserverSetOutputPaused(tunnel_t *t, line_t *line, bool paused);
bool reverseserverRetainPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
bool reverseserverReconcileSource(tunnel_t *t, line_t *line);

void reverseserverCloseLine(tunnel_t *t, line_t *line);
void reverseserverFinishHalf(tunnel_t *t, line_t *line);
void reverseserverPumpClose(tunnel_t *t, line_t *line);
void reverseserverQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void reverseserverStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
