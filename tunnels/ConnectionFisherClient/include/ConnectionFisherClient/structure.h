#pragma once

#include "wwapi.h"

typedef enum connectionfisherclient_role_e
{
    kConnectionFisherClientRoleNone = 0,
    kConnectionFisherClientRoleMain,
    kConnectionFisherClientRoleChild
} connectionfisherclient_role_e;

typedef struct connectionfisherclient_lstate_s connectionfisherclient_lstate_t;

typedef struct connectionfisherclient_worker_s
{
    connectionfisherclient_lstate_t *mains;
    close_drain_t                   *drains;
} connectionfisherclient_worker_t;

typedef struct connectionfisherclient_tstate_s
{
    uint32_t                        simultaneous_tries_perline;
    connectionfisherclient_worker_t workers[];
} connectionfisherclient_tstate_t;

struct connectionfisherclient_lstate_s
{
    connectionfisherclient_role_e role;
    tunnel_t                     *owner;
    line_t                       *line;
    wloop_deferred_t              wake;     // Winning child's upload drain.
    tunnel_feedback_wait_t        feedback; // Wait for earlier uploads and their replies.
    buffer_queue_t                pending_up;

    /* The main owns the association until loss or an orderly drain. */
    connectionfisherclient_lstate_t  *next_main;
    connectionfisherclient_lstate_t **link;
    wtimer_t                         *selection_timer;
    uint32_t                          child_count;
    uint32_t                          open_child_count;
    line_t                          **child_lines;
    line_t                           *selected_child;
    bool                              main_est_forwarded;
    bool                              pause_from_prev;    // The application asked to pause replies.
    bool                              pause_sent_to_prev; // We asked the application to pause uploads.

    /* A detached winner keeps its own output until Finish or timeout. */
    uint32_t        child_slot;
    line_t         *main_line;
    bool            child_handshake_complete;
    bool            pause_from_next; // The child's transport asked to pause uploads.
    buffer_stream_t read_stream;
    close_drain_t   close_drain;
};

enum
{
    kConnectionFisherHandshakeLength   = 5,
    kConnectionFisherTimeoutMs         = 5000,
    kConnectionFisherMaxPendingUpBytes = 2 * 1024 * 1024,
    kConnectionFisherMaxPendingCharge  = 8U * 1024U * 1024U,
    kTunnelStateSize                   = sizeof(connectionfisherclient_tstate_t),
    kLineStateSize                     = sizeof(connectionfisherclient_lstate_t)
};

WW_EXPORT tunnel_t    *connectionfisherclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t connectionfisherclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void connectionfisherclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void connectionfisherclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void connectionfisherclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void connectionfisherclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void connectionfisherclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void connectionfisherclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void connectionfisherclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void connectionfisherclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void connectionfisherclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void connectionfisherclientTunnelDownstreamResume(tunnel_t *t, line_t *l);

bool connectionfisherclientLinestateInitializeMain(tunnel_t *t, line_t *line, uint32_t child_count);
void connectionfisherclientLinestateInitializeChild(tunnel_t *t, line_t *line, line_t *main, uint32_t slot);
void connectionfisherclientLinestateDestroyMain(tunnel_t *t, line_t *line);
void connectionfisherclientLinestateDestroyChild(tunnel_t *t, line_t *line);
void connectionfisherclientUnregisterMain(connectionfisherclient_lstate_t *ls);

void connectionfisherclientSendPing(tunnel_t *t, line_t *child);
void connectionfisherclientPauseMain(tunnel_t *t, line_t *main);
void connectionfisherclientScheduleUploadDrain(connectionfisherclient_lstate_t *child);
void connectionfisherclientQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void connectionfisherclientStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void connectionfisherclientCloseMainLine(tunnel_t *t, line_t *main);
void connectionfisherclientCloseMainLineFromUpstream(tunnel_t *t, line_t *main);
void connectionfisherclientHandleChildHandshakePayload(tunnel_t *t, line_t *child, sbuf_t *buf);
