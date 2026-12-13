#pragma once

#include "AuthenticationClient/interface.h"
#include "FallbackReplay/fallback_replay.h"
#include "VmessCommon/record_reader.h"
#include "replay.h"
#include "wwapi.h"

typedef struct vmessserver_auth_runtime_s vmessserver_auth_runtime_t;
typedef struct vmessserver_auth_job_s     vmessserver_auth_job_t;
typedef struct vmessserver_lstate_s       vmessserver_lstate_t;

typedef enum vmessserver_reason_e
{
    kVmessServerReasonUnset = 0,
    kVmessServerReasonNormal,
    kVmessServerReasonAuthMismatch,
    kVmessServerReasonAuthUnavailable,
    kVmessServerReasonExpiredAuthId,
    kVmessServerReasonReplayOrCapacity,
    kVmessServerReasonHeader,
    kVmessServerReasonBodyAuth,
    kVmessServerReasonLengthAuth,
    kVmessServerReasonCommandDenied,
    kVmessServerReasonSecurityDenied,
    kVmessServerReasonTimeout,
    kVmessServerReasonAdmission,
    kVmessServerReasonUdpOversize,
    kVmessServerReasonPacketAddr,
    kVmessServerReasonDestinationCapacity,
    kVmessServerReasonStrictExhaustion,
    kVmessServerReasonCount
} vmessserver_reason_t;

typedef struct vmessserver_stats_s
{
    atomic_ullong applications, carriers, backends;
    atomic_ullong tx_records, rx_records, tx_application_bytes, rx_application_bytes;
    atomic_ullong tx_wire_bytes, rx_wire_bytes, wrap_events, strict_exhaustion;
    atomic_ullong reasons[kVmessServerReasonCount];
    atomic_ullong next_log_ms;
} vmessserver_stats_t;

enum
{
    kVmessCmdTcp     = 0x01,
    kVmessCmdUdp     = 0x02,
    kVmessAtypIpv4   = 0x01,
    kVmessAtypDomain = 0x02,
    kVmessAtypIpv6   = 0x03
};

/* Bit positions in allowed_security. Framed NONE and raw zero share a wire security value. */
typedef enum vmessserver_mode_e
{
    kVmessServerModeAes,
    kVmessServerModeChaCha,
    kVmessServerModeNone,
    kVmessServerModeZero,
    kVmessServerModeCount
} vmessserver_mode_t;

enum
{
    kVmessServerSecurityAll = (1U << kVmessServerModeCount) - 1U,
    kVmessServerSecurityUdp = kVmessServerSecurityAll & ~(1U << kVmessServerModeZero)
};

extern const char *const vmessserverModeNames[kVmessServerModeCount];

typedef enum vmessserver_line_kind_e
{
    kVmessServerLineKindNone = 0,
    kVmessServerLineKindClient,
    kVmessServerLineKindTcpService,
    kVmessServerLineKindUdpRemote
} vmessserver_line_kind_t;

typedef enum vmessserver_phase_e
{
    kVmessServerPhaseIdle = 0,
    kVmessServerPhaseWaitInitial,
    kVmessServerPhaseFallback,
    kVmessServerPhaseTcpConnecting,
    kVmessServerPhaseTcpEstablished,
    kVmessServerPhaseUdpConnecting,
    kVmessServerPhaseUdpEstablished,
    kVmessServerPhaseClosing
} vmessserver_phase_t;

typedef enum vmessserver_close_origin_e
{
    kVmessServerCloseInternal = 0,
    kVmessServerCloseFromPrev,
    kVmessServerCloseFromNext
} vmessserver_close_origin_t;

typedef enum vmessserver_auth_result_e
{
    kVmessServerAuthPending = 0,
    kVmessServerAuthMatched, /* AuthID only. Header and account checks still follow. */
    kVmessServerAuthFallbackEligible,
    kVmessServerAuthFailed
} vmessserver_auth_result_t;

typedef struct vmessserver_user_s
{
    uint8_t uuid[16];
    char   *username;
} vmessserver_user_t;

typedef struct vmessserver_tstate_s
{
    vmessserver_auth_runtime_t *auth;
    vmess_replay_t             *replay;
    uint32_t                    handshake_timeout_ms;
    size_t                      auth_max_pending, auth_pending_max_bytes, auth_cache_max_bytes, replay_max_entries;
    node_t                     *auth_client_node;
    tunnel_t                   *auth_client_tunnel;

    node_t    user_controller_node;
    tunnel_t *user_controller_tunnel;

    node_t   *fallback_node;
    tunnel_t *fallback_tunnel;

    vmessserver_user_t      *users;
    uint32_t                 user_count;
    fallback_replay_config_t fallback_replay_config;
    bool                     allow_connect;
    bool                     allow_udp;
    bool                     verbose;
    bool                     send_termination, packetaddr;
    uint8_t                  allowed_security;
    uint16_t                 packetaddr_max_destinations;
    vmess_counter_policy_t   counter_policy;
    vmessserver_stats_t      stats;
    /* Owner-worker inventories drain internally created backends independently
     * of borrowed carrier/source shutdown order. */
    vmessserver_lstate_t **owned_backends;
} vmessserver_tstate_t;

struct vmessserver_lstate_s
{
    vmessserver_auth_job_t               *auth_job;
    authenticationclient_uuid_candidate_t candidate;
    uint64_t                              candidate_generation, auth_timestamp;
    vmess_prepared_key_t                  auth_key;
    vmess_request_header_t                request;
    vmess_body_ctx_t                      input_crypto, output_crypto;
    uint8_t                               response_header[VMESS_RESPONSE_HEADER_SIZE];
    vmessserver_auth_result_t             auth_result;
    bool                                  auth_recognized;
    bool                                  crypto_ready;
    bool                                  closing_output;
    bool                                  next_finished, prev_finished;
    /* The independent wire drain may outlive its detached TCP service. */
    bool                                  response_finish_pending;
    size_t                                unauth_bytes;
    uint16_t                              request_length;
    vmess_record_reader_t                 record_reader;
    buffer_budget_reservation_t           input_reservation;
    buffer_budget_reservation_t           response_reservation;
    tunnel_t                             *tunnel;
    line_t                               *line;
    line_t                               *client_line;
    line_t                               *tcp_service_line;
    line_t                               *udp_remote_line;
    address_context_t                     udp_target;
    /* Packetaddr uses a bounded associative table. Keys are the immutable
     * udp_target stored in each backend, never its connector-mutated context. */
    line_t              **udp_destinations;
    uint16_t              udp_destination_count, udp_slot, paused_backends;
    vmessserver_lstate_t *owned_prev, *owned_next;
    vmessserver_reason_t  terminal_reason;
    bool                  packetaddr, backend_paused, backend_pause_sent;
    bool                  permission_dispatching, permission_pending;
    buffer_queue_t        pending_up;
    sbuf_t               *input_head;
    /* Source wire bytes, including handshake metadata but excluding reader-owned records. */
    size_t          input_bytes;
    uint8_t         header[VMESS_REQUEST_WIRE_MAX];
    uint16_t        header_filled;
    buffer_budget_t upstream_budget;
    buffer_budget_t response_budget;
    /* Response-header/reentry ordering only; direct ready replies are forwarded. */
    buffer_queue_t          pending_down;
    fallback_replay_t       fallback;
    user_handle_t           user_handle;
    char                   *auth_username; // resolved account name, owned (NULL if none)
    char                   *auth_password; // resolved raw password / UUID, owned (NULL if none)
    vmessserver_phase_t     phase;
    vmessserver_line_kind_t line_kind;

    /* Worker-owned dispatch, response and fallback flags share storage. */
    bool input_dispatching : 1;
    bool branch_initializing : 1;
    bool client_line_ref_held : 1;
    bool response_sent : 1;
    bool transport_est_sent : 1;
    bool response_dispatching : 1;
    /* Startup receiver-pressure replay and UDP producer control only. */
    bool response_paused : 1;
    /* Client-side upstream permission: current backend contribution and emitted hold. */
    bool udp_backend_paused : 1;
    bool udp_source_pause_sent : 1;
};

enum
{
    kTunnelStateSize = sizeof(vmessserver_tstate_t),
    kLineStateSize   = sizeof(vmessserver_lstate_t),

    kVmessServerMaxUnauthBytes   = 64 * 1024,
    kVmessServerMaxPendingBytes  = 2 * 1024 * 1024,
    kVmessServerMaxPendingCharge = 8 * 1024 * 1024,
};
