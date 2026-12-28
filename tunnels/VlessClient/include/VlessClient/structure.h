#pragma once

#include "DomainResolver/interface.h"
#include "ProxyClientCommon/destination.h"
#include "ProxyClientCommon/first_payload_window.h"
#include "VlessCommon/protocol.h"
#include "tunnel_progress.h"
#include "wwapi.h"

typedef enum vlessclient_phase_e
{
    kVlessClientPhaseClosed = 0,
    kVlessClientPhaseIdle,
    kVlessClientPhaseEstablished // Transport Est published; protocol readiness is independent.
} vlessclient_phase_t;

typedef enum vlessclient_line_kind_e
{
    kVlessClientLineKindDirect = 0,
    kVlessClientLineKindUdpApplication,
    kVlessClientLineKindUdpCarrier
} vlessclient_line_kind_t;

enum
{
    kVlessClientInitialPadding = kVlessMaxRequestLen + kVlessUdpHeaderLen,
};

typedef struct vlessclient_tstate_s
{
    dns_policy_t  dns_policy;
    node_t        domain_resolver_node;
    tunnel_t     *domain_resolver_tunnel;
    struct cJSON *domain_resolver_settings;

    address_context_t       target_addr;
    uint8_t                 uuid[kWwUuidBytesLen];
    int                     domain_strategy;
    uint32_t                target_addr_source;
    uint32_t                target_port_source;
    proxy_client_protocol_t protocol;
    uint32_t                first_payload_timeout_ms;
    bool                    verbose;
    bool                    resolve_domains;
} vlessclient_tstate_t;

typedef struct vlessclient_lstate_s
{
    /* This state belongs to line. Direct/application lines are borrowed;
     * VlessClient owns each UDP carrier. Both association links detach on close. */
    line_t                 *line;
    line_t                 *application_line; // Carrier's borrowed application line.
    line_t                 *carrier_line;     // Application's dependent TCP carrier.
    vlessclient_line_kind_t kind;
    vlessclient_phase_t     phase;

    /* Worker-owned transport, dispatch and parser flags share storage. */
    bool request_sent : 1;
    bool response_complete : 1;

    /* Only the line sending the request owns a snapshot of the prepared target. */
    address_context_t target_addr;

    /* Transport context and the independent first-payload deadline. */
    tunnel_t              *tunnel;
    first_payload_window_t first_payload;
} vlessclient_lstate_t;

enum
{
    kTunnelStateSize = sizeof(vlessclient_tstate_t),
    kLineStateSize   = sizeof(vlessclient_lstate_t)
};
