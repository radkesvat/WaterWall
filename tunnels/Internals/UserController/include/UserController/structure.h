#pragma once

#include "AuthenticationClient/interface.h"
#include "interface.h"
#include "net/traffic_shaper.h"
#include "wwapi.h"

typedef struct usercontroller_lstate_s usercontroller_lstate_t;

typedef struct usercontroller_direction_s
{
    traffic_shaper_t shaper;
    tunnel_t        *tunnel;
    line_t          *line;
    uint64_t         ticket;
    user_delivery_grant_t grant; // Moved to the dispatcher by the following forward.
    bool             upstream;
    log_rate_limiter_t oversize_drops;
    size_t             last_oversize_bytes;
} usercontroller_direction_t;

// Origin of a line teardown, so the close path never sends a callback back toward the side that
// already finished us (Waterwall directional-finish rule).
typedef enum usercontroller_close_origin_e
{
    kUserControllerCloseInternal = 0, // we decided to close; close both directions
    kUserControllerCloseFromPrev,     // prev/downstream side finished us; close next only
    kUserControllerCloseFromNext      // next/upstream side finished us; close prev only
} usercontroller_close_origin_t;

typedef struct usercontroller_worker_state_s
{
    line_t  **lines;
    size_t    line_count;
    size_t    line_capacity;
    wtimer_t *sweep_timer;
    bool      quiesced;
    atomic_ullong recheck_id;
} usercontroller_worker_state_t;

typedef struct usercontroller_tstate_s
{
    node_t                                *auth_client_node;   // resolved during create
    tunnel_t                              *auth_client_tunnel; // resolved during prepair
    authenticationclient_policy_listener_t policy_listener;
    usercontroller_worker_state_t         *worker_states;
    wid_t                                  worker_count;
    uint32_t                               sweep_interval_ms;
    usercontroller_payload_mode_t          fixed_payload_mode;
    bool                                   payload_mode_from_destination;
    usercontroller_payload_mode_resolver_t payload_mode_resolver;
    tunnel_t                              *payload_mode_owner;
    bool                                   prepared;
    atomic_bool                            shaping_stopping;
    bool                                   verbose;
} usercontroller_tstate_t;

struct usercontroller_lstate_s
{
    enum
    {
        kUserControllerClosed,
        kUserControllerOpen
    } phase;
    user_handle_t handle;            // copy of the authenticated user handle (empty when anonymous)
    user_ip_key_t ip_key;            // connecting peer IP, used to release the IP slot on close
    bool          managed;           // true once we reserved a connection slot for this line
    bool          registered;        // true while the worker sweep registry holds a line reference
    bool                          started_from_next; // Only the worker packet role accepts downstream Init.
    usercontroller_payload_mode_t payload_mode;
    struct usercontroller_meter_s *meter;
    buffer_budget_t               budget;
    usercontroller_direction_t    directions[2]; // upstream, downstream; user direction is resolved separately
};

enum
{
    kUserControllerDefaultSweepIntervalMs = 1000,
    kTunnelStateSize                      = sizeof(usercontroller_tstate_t),
    kLineStateSize                        = sizeof(usercontroller_lstate_t)
};

WW_EXPORT void         usercontrollerTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *usercontrollerTunnelCreate(node_t *node);
WW_EXPORT api_result_t usercontrollerTunnelApi(tunnel_t *instance, sbuf_t *message);

void usercontrollerTunnelOnPrepair(tunnel_t *t);
void usercontrollerTunnelOnStart(tunnel_t *t);
void usercontrollerTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void usercontrollerTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void usercontrollerTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void usercontrollerTunnelUpstreamInit(tunnel_t *t, line_t *l);
void usercontrollerTunnelDownstreamEst(tunnel_t *t, line_t *l);
void usercontrollerTunnelUpstreamEst(tunnel_t *t, line_t *l);
void usercontrollerTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t usercontrollerTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void usercontrollerTunnelUpstreamPause(tunnel_t *t, line_t *l);
void usercontrollerTunnelUpstreamResume(tunnel_t *t, line_t *l);

void usercontrollerTunnelDownstreamInit(tunnel_t *t, line_t *l);
void usercontrollerTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t usercontrollerTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void usercontrollerTunnelDownstreamPause(tunnel_t *t, line_t *l);
void usercontrollerTunnelDownstreamResume(tunnel_t *t, line_t *l);

void usercontrollerLinestateDestroy(tunnel_t *tunnel, line_t *line, line_cleanup_reason_t reason);
bool usercontrollerResolvePayloadMode(tunnel_t *t, line_t *l, usercontroller_payload_mode_t *mode);

void usercontrollerTunnelstateDestroy(usercontroller_tstate_t *ts);
void usercontrollerBuildIpKey(line_t *l, user_ip_key_t *out);
bool usercontrollerRegisterLine(tunnel_t *t, line_t *l, usercontroller_lstate_t *ls);
void usercontrollerUnregisterLine(tunnel_t *t, line_t *l, usercontroller_lstate_t *ls);
bool usercontrollerObserveDirectional(tunnel_t *t, usercontroller_lstate_t *ls, uint64_t bytes, bool upstream_payload);
void        usercontrollerBindBandwidth(tunnel_t *t);
void usercontrollerBandwidthInitialize(tunnel_t *t, line_t *l);
void usercontrollerBandwidthDestroy(usercontroller_lstate_t *ls);
void usercontrollerBandwidthQuiesce(usercontroller_lstate_t *ls);
input_result_t usercontrollerReceive(tunnel_t *t, line_t *l, input_t *input, bool upstream);
void           usercontrollerSubmitRecord(tunnel_t *t, line_t *l, sbuf_t *buf, bool upstream);
void usercontrollerBandwidthSetExternalPause(tunnel_t *t, line_t *l, bool upstream, bool paused);
void usercontrollerSweepTimerCallback(wtimer_t *timer);
void        usercontrollerPostRecheck(tunnel_t *t, uint64_t id);
void usercontrollerCloseLine(tunnel_t *t, line_t *l, usercontroller_close_origin_t origin);
uint64_t    usercontrollerLocalTimeMS(void);
const char *usercontrollerAdmissionReason(user_admission_result_t result);
void        usercontrollerLogAdmissionRejected(tunnel_t *t, line_t *l, const usercontroller_lstate_t *ls,
                                               user_admission_result_t result);
void        usercontrollerLogActiveClose(tunnel_t *t, line_t *l, const usercontroller_lstate_t *ls, const char *reason);

static inline usercontroller_lstate_t *usercontrollerGetLineState(tunnel_t *tunnel, line_t *line)
{
    return lineGetState(line, tunnel);
}

void usercontrollerOpenLine(tunnel_t *tunnel, line_t *line, bool from_next);
user_admission_result_t usercontrollerManageOpenLine(tunnel_t *t, line_t *l);
void usercontrollerFlushAccepted(tunnel_t *t, line_t *l, bool upstream);
