#pragma once

#include "FallbackReplay/fallback_replay.h"
#include "VlessCommon/protocol.h"
#include "wwapi.h"

typedef enum vlessserver_line_kind_e
{
    kVlessServerLineKindNone = 0,
    kVlessServerLineKindClient,
    kVlessServerLineKindUdpRemote
} vlessserver_line_kind_t;

typedef enum vlessserver_phase_e
{
    kVlessServerPhaseIdle = 0,
    kVlessServerPhaseWaitInitial,
    kVlessServerPhaseFallback,
    kVlessServerPhaseTcp,
    kVlessServerPhaseUdp,
    kVlessServerPhaseClosing
} vlessserver_phase_t;

typedef enum vlessserver_close_origin_e
{
    kVlessServerCloseInternal = 0,
    kVlessServerCloseFromPrev,
    kVlessServerCloseFromNext
} vlessserver_close_origin_t;

typedef enum vlessserver_auth_result_e
{
    kVlessServerAuthRejected = 0,
    kVlessServerAuthAccepted
} vlessserver_auth_result_t;

typedef struct vlessserver_user_s
{
    uint8_t uuid[kWwUuidBytesLen];
    char   *username;
} vlessserver_user_t;

typedef struct vlessserver_tstate_s
{
    node_t   *auth_client_node;
    tunnel_t *auth_client_tunnel;

    node_t    user_controller_node;
    tunnel_t *user_controller_tunnel;

    node_t   *fallback_node;
    tunnel_t *fallback_tunnel;

    vlessserver_user_t      *users;
    uint32_t                 user_count;
    fallback_replay_config_t fallback_replay_config;
    bool                      no_auth;
    bool                     allow_connect;
    bool                     allow_udp;
    bool                     verbose;
    atomic_log_rate_limiter_t segmented_credential_log;
} vlessserver_tstate_t;

typedef struct vlessserver_lstate_s
{
    tunnel_t         *tunnel;
    line_t           *line;
    line_t           *client_line;
    line_t           *udp_remote_line;
    address_context_t udp_target;
    /* Parser input remains unbound; selected TCP/fallback output transfers
     * into pending_up before its separate budget is attached. */
    buffer_reader_t   reader;
    buffer_queue_t    pending_up;
    uint8_t           header[kVlessMaxRequestLen];
    buffer_budget_t   upstream_budget;
    buffer_budget_t   response_budget;
    /* Response-header/reentry ordering only; direct ready replies are forwarded. */
    buffer_queue_t          pending_down;
    fallback_replay_t       fallback;
    user_handle_t           user_handle;
    char                   *auth_username; // resolved account name, owned (NULL if none)
    char                   *auth_password; // resolved raw password / UUID, owned (NULL if none)
    vlessserver_phase_t     phase;
    vlessserver_line_kind_t line_kind;

    /* Worker-owned dispatch, response and fallback flags share storage. */
    bool input_dispatching : 1; // Covers branch Init, receiver Pause replay and the initial body.
    bool client_line_ref_held : 1;
    bool response_sent : 1;
    bool transport_est_sent : 1;
    bool response_dispatching : 1;
    bool response_paused : 1;        // Current receiver pressure survives UDP backend replacement.
    bool pending_receiver_pause : 1; // Pause owed to this branch when Init returns.
    /* Client-side upstream permission: current backend contribution and emitted hold. */
    bool udp_backend_paused : 1;
    bool udp_source_pause_sent : 1;
} vlessserver_lstate_t;

enum
{
    kTunnelStateSize = sizeof(vlessserver_tstate_t),
    kLineStateSize   = sizeof(vlessserver_lstate_t),

    kVlessServerMaxPendingBytes   = 2 * 1024 * 1024,
    kVlessServerMaxBufferedBytes  = kVlessServerMaxPendingBytes + kVlessMaxUdpFrame,
    kVlessServerMaxPendingCharge  = 8 * 1024 * 1024,
    kVlessServerMaxInputCharge    = 8 * 1024 * 1024,
    kVlessServerMaxFallbackCharge = 8 * 1024 * 1024
};
