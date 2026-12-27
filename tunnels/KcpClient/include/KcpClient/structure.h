#pragma once

#include "wwapi.h"

#include "../../../Internals/session_output.h"
#include "KcpCommon/session.h"

typedef struct kcpclient_session_s kcpclient_session_t;

typedef struct kcpclient_worker_s
{
    kcpclient_session_t *sessions;
    bool                 quiescing;
} kcpclient_worker_t;

typedef struct kcpclient_tstate_s
{
    kcp_options_t       options;
    atomic_bool         stopping;
    wid_t               workers_count;
    kcpclient_worker_t *workers;
} kcpclient_tstate_t;

/* Application lines are borrowed; transport lines are created and owned here. */
typedef enum kcpclient_role_e
{
    kKcpClientApplication = 1,
    kKcpClientTransport,
} kcpclient_role_t;

typedef struct kcpclient_lstate_s
{
    kcpclient_session_t *session;
    kcpclient_role_t     role;
} kcpclient_lstate_t;

/* Stable until the common engine's final reference releases destroy_user. */
struct kcpclient_session_s
{
    tunnel_t              *tunnel;
    line_t                *application;
    line_t                *transport;
    kcp_session_t         *engine;
    kcpclient_session_t   *prev;
    kcpclient_session_t   *next;
    tunnel_feedback_wait_t resume_feedback;
    session_output_t       output;
    wid_t                  wid;
    bool                   carrier_paused;
    bool                   producer_paused;
    bool                   application_read_hold;
    bool                   application_est_delivered;
};

WW_EXPORT tunnel_t    *kcpclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t kcpclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void kcpclientTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void kcpclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void kcpclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void kcpclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);

void kcpclientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);
void kcpclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void kcpclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void kcpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void kcpclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void kcpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void kcpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void kcpclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void kcpclientTunnelDownstreamResume(tunnel_t *t, line_t *l);

kcp_session_t *kcpclientDetach(kcpclient_lstate_t *ls);
bool kcpclientSessionCreate(tunnel_t *t, line_t *application);
void           kcpclientReleaseReadHold(void *user);
void kcpclientSetReadHold(tunnel_t *t, line_t *l, bool paused);
void kcpclientSetCarrierPaused(kcpclient_session_t *session, bool paused);
void           kcpclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void           kcpclientTunnelUpstreamResume(tunnel_t *t, line_t *l);
