#pragma once

#include "wwapi.h"

#include "KcpCommon/session.h"

typedef struct kcpserver_carrier_s kcpserver_carrier_t;
typedef struct kcpserver_session_s kcpserver_session_t;

typedef struct kcpserver_worker_s
{
    kcpserver_carrier_t *carriers; // Session/timer roots, including detached service drains.
    bool                 quiescing;
} kcpserver_worker_t;

typedef struct kcpserver_tstate_s
{
    kcp_options_t       options;
    atomic_bool         stopping;
    wid_t               workers_count;
    kcpserver_worker_t *workers;
} kcpserver_tstate_t;

typedef enum kcpserver_line_kind_e
{
    kKcpServerCarrier = 1,     // Borrowed normal UDP-facing line.
    kKcpServerService = 2,     // Owned normal application-facing line.
    kKcpServerRetiringService, // Carrier is gone; only exact-line Finish remains.
} kcpserver_line_kind_t;

typedef struct kcpserver_lstate_s
{
    kcpserver_line_kind_t kind;
    kcpserver_carrier_t  *carrier;
    kcpserver_session_t  *session;
} kcpserver_lstate_t;

struct kcpserver_session_s
{
    kcpserver_carrier_t *carrier;
    kcpserver_session_t *next;
    kcpserver_session_t *prev;
    kcp_session_t       *engine;
    line_t              *service; // Creator reference; detached before Finish callouts.
    bool                 init_entered;
    bool                 service_paused; // Last combined pressure delivered to this service.
    bool                 carrier_read_held;
    bool                 carrier_est_delivered;
    bool                 service_est_delivered;
    kcp_settings_t       offered_settings;
};

struct kcpserver_carrier_s
{
    tunnel_t            *tunnel;
    line_t              *line; // Physical reference only; never owns logical destruction.
    buffer_pool_t       *pool; // Owner pool outlives all session cleanup, including a dead carrier.
    wid_t                wid;
    kcpserver_carrier_t *next;
    kcpserver_carrier_t *prev;
    kcpserver_session_t *sessions;
    size_t               session_count;
    size_t               carrier_read_holds;
    uint32_t             refs;
    wtimer_t            *pending_timer;
    uint64_t             pending_deadline;
    uint8_t              client_nonce[kKcpNonceSize];
    uint8_t              server_nonce[kKcpNonceSize];
    kcp_settings_t       pending_settings;
    kcp_settings_t       offered_settings;
    buffer_queue_t       input;
    buffer_budget_t      input_budget;
    bool                 driving;
    bool                 pending;
    bool                 active;
    bool                 transport_established;
    bool                 transport_paused;
};

WW_EXPORT tunnel_t    *kcpserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t kcpserverTunnelApi(tunnel_t *instance, sbuf_t *message);
void                   kcpserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
void                   kcpserverTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void                   kcpserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void                   kcpserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void                   kcpserverTunnelUpStreamInit(tunnel_t *t, line_t *l);
void                   kcpserverTunnelUpStreamEst(tunnel_t *t, line_t *l);
void                   kcpserverTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void                   kcpserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void                   kcpserverTunnelUpStreamPause(tunnel_t *t, line_t *l);
void                   kcpserverTunnelUpStreamResume(tunnel_t *t, line_t *l);
void                   kcpserverTunnelDownStreamEst(tunnel_t *t, line_t *l);
void                   kcpserverTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void                   kcpserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void                   kcpserverTunnelDownStreamPause(tunnel_t *t, line_t *l);
void                   kcpserverTunnelDownStreamResume(tunnel_t *t, line_t *l);
bool                   kcpserverLinestateInitialize(kcpserver_lstate_t *ls, line_t *l, tunnel_t *t);
void                   kcpserverLinestateDestroy(kcpserver_lstate_t *ls);
void                   kcpserverCarrierRetain(kcpserver_carrier_t *carrier);
void                   kcpserverCarrierRelease(kcpserver_carrier_t *carrier);
void                   kcpserverCarrierClose(kcpserver_carrier_t *carrier, bool notify_owner);
void                   kcpserverFinishService(kcpserver_session_t *session);
void                   kcpserverCarrierInput(kcpserver_carrier_t *carrier, sbuf_t *buf);
void                   kcpserverPromoteSession(kcpserver_carrier_t *carrier);
void kcpserverCarrierControl(kcpserver_carrier_t *carrier, uint8_t kind, const uint8_t client[kKcpNonceSize],
                             const uint8_t server[kKcpNonceSize], const kcp_settings_t *settings);

bool kcpserverArmPending(kcpserver_carrier_t *carrier, uint64_t deadline);

void kcpserverSetCarrierReadHold(kcpserver_session_t *session, bool held);
void kcpserverRelayToCarrier(kcpserver_carrier_t *carrier, TunnelFlowRoutineEst callback);
void kcpserverSessionPressure(void *user, bool paused);
void kcpserverStartService(kcpserver_session_t *session);
typedef enum kcpserver_relay_e
{
    kKcpRelayPressure,
    kKcpRelayEst,
} kcpserver_relay_t;

void kcpserverRelayToServices(kcpserver_carrier_t *carrier, kcpserver_relay_t relay);
