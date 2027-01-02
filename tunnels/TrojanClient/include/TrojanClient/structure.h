#pragma once

#include "DomainResolver/interface.h"
#include "ProxyClientCommon/destination.h"
#include "ProxyClientCommon/first_payload_window.h"
#include "TrojanCommon/protocol.h"
#include "wwapi.h"

typedef enum trojanclient_line_kind_e
{
    kTrojanClientLineKindDirect = 0,
    kTrojanClientLineKindUdpApplication,
    kTrojanClientLineKindUdpCarrier
} trojanclient_line_kind_t;

enum
{
    /* IPv4 UDP association request plus the largest first datagram header. */
    kTrojanClientInitialPadding = kTrojanUdpRequestLen + kTrojanMaxUdpHeaderLen,
};

typedef struct trojanclient_tstate_s
{
    dns_policy_t  dns_policy;
    node_t        domain_resolver;

    address_context_t       target_addr;
    uint8_t                 password_hex[kTrojanPasswordHexLen];
    uint32_t                target_addr_source;
    uint32_t                target_port_source;
    proxy_client_protocol_t protocol;
    uint32_t                first_payload_timeout_ms;
    bool                    verbose;
} trojanclient_tstate_t;

typedef struct trojanclient_lstate_s
{
    /* Direct TCP and the UDP application are borrowed. The UDP application
     * and its owned carrier keep their roles after both peer links are cleared. */
    line_t                  *line;
    line_t                  *peer;
    trojanclient_line_kind_t kind;

    bool udp_est_sent : 1; // Only the UDP carrier maps Est once.
    bool request_sent : 1;

    /* Only the line sending the request owns the prepared target. */
    address_context_t target_addr;

    /* Transport context and the independent first-payload deadline. */
    tunnel_t              *tunnel;
    first_payload_window_t first_payload;
} trojanclient_lstate_t;

enum
{
    kTunnelStateSize = sizeof(trojanclient_tstate_t),
    kLineStateSize   = sizeof(trojanclient_lstate_t)
};
