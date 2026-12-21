#pragma once

#include "DomainResolver/interface.h"
#include "SocksAddress/address_codec.h"
#include "tunnel_startup.h"
#include "wwapi.h"

typedef enum socks5client_protocol_e
{
    kSocks5ClientProtocolDestContext = 0,
    kSocks5ClientProtocolTcp         = 1,
    kSocks5ClientProtocolUdp         = 3
} socks5client_protocol_t;

typedef enum socks5client_phase_e
{
    kSocks5ClientPhaseIdle = 0,
    kSocks5ClientPhaseWaitMethod,
    kSocks5ClientPhaseWaitAuth,
    kSocks5ClientPhaseWaitCommand,
    kSocks5ClientPhaseEstablished,
    kSocks5ClientPhaseClosing
} socks5client_phase_t;

typedef enum socks5client_line_kind_e
{
    kSocks5ClientLineKindDirect = 0,
    kSocks5ClientLineKindUdpApplication,
    kSocks5ClientLineKindUdpControl,
    kSocks5ClientLineKindUdpRelay
} socks5client_line_kind_t;

typedef struct socks5client_tstate_s
{
    dns_policy_t  dns_policy;
    node_t        domain_resolver_node;
    tunnel_t     *domain_resolver_tunnel;
    struct cJSON *domain_resolver_settings;

    address_context_t       target_addr;
    char                   *username;
    char                   *password;
    int                     domain_strategy;
    uint32_t                target_addr_source;
    uint32_t                target_port_source;
    socks5client_protocol_t protocol;
    uint32_t                udp_startup_bytes;
    uint16_t                udp_startup_datagrams;
    uint8_t                 username_len;
    uint8_t                 password_len;
    bool                    verbose;
    bool                    resolve_domains;
} socks5client_tstate_t;

typedef struct socks5client_lstate_s
{
    tunnel_t         *tunnel;
    line_t           *line;
    line_t           *application_line;
    line_t           *control_line;
    line_t           *udp_line;
    address_context_t target_addr;
    buffer_stream_t   in_stream;
    union {
        tunnel_startup_t startup; // Direct TCP only.
        struct
        {
            // UDP uses configurable burst thresholds and two independent transports.
            wloop_deferred_t       wake;
            tunnel_feedback_wait_t relay_ready;
            buffer_budget_t        pending_budget;
            buffer_queue_t         pending_up;
        };
    };
    socks5client_phase_t     phase;
    socks5client_line_kind_t kind;
    bool                     control_est_forwarded : 1;
    bool                     next_paused : 1; // Next-side consumer pressure; combined on the application line.
    bool                     prev_paused : 1; // UDP relay startup replay only.
    bool                     source_pause_sent : 1;
} socks5client_lstate_t;

enum
{
    kTunnelStateSize                 = sizeof(socks5client_tstate_t),
    kLineStateSize                   = sizeof(socks5client_lstate_t),
    kSocks5ClientMaxPendingUpBytes   = 2U * 1024U * 1024U,
    kSocks5ClientMaxPendingCharge    = 8U * 1024U * 1024U,
    kSocks5ClientUdpStartupCharge    = 1024U * 1024U,
    kSocks5ClientMaxHandshakeBytes   = 4096,
    kSocks5ClientUdpHeaderMaxLen     = 3 + kSocksAddressMaxEncoded
};

WW_EXPORT void         socks5clientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *socks5clientTunnelCreate(node_t *node);
WW_EXPORT api_result_t socks5clientTunnelApi(tunnel_t *instance, sbuf_t *message);

void socks5clientTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void socks5clientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void socks5clientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void socks5clientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void socks5clientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void socks5clientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void socks5clientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void socks5clientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void socks5clientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void socks5clientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void socks5clientTunnelDownstreamResume(tunnel_t *t, line_t *l);
bool socks5clientDomainResolverPrepare(tunnel_t *resolver, tunnel_t *client, line_t *l, void *user_lstate);
