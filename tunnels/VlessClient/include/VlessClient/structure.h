#pragma once

#include "DomainResolver/interface.h"
#include "ProxyClientCommon/destination.h"
#include "ProxyClientCommon/first_payload_window.h"
#include "VlessCommon/protocol.h"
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

typedef enum vlessclient_close_origin_e
{
    kVlessClientCloseInternal = 0,
    kVlessClientCloseFromPrev,
    kVlessClientCloseFromNext
} vlessclient_close_origin_t;

enum
{
    kVlessClientInitialPadding      = kVlessMaxRequestLen + kVlessUdpHeaderLen,
    kVlessClientMaxOrderBytes       = 2 * 1024 * 1024,
    kVlessClientMaxInputCharge      = 8 * 1024 * 1024,
    kVlessClientMaxTcpWireBytes     = kVlessClientMaxOrderBytes + kVlessMaxResponseLen,
    kVlessClientMaxUdpBufferedBytes = kVlessClientMaxOrderBytes + kVlessMaxUdpFrame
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
    bool carrier_paused : 1; // UDP carrier-head permission for the independent idle-header producer.
    bool response_complete : 1;

    /* Only the line sending the request owns a snapshot of the prepared target. */
    address_context_t target_addr;

    /* Transport context and the independent first-payload deadline. */
    tunnel_t              *tunnel;
    first_payload_window_t first_payload;
    tunnel_feedback_wait_t input_ready;
    wloop_deferred_t       input_wake; // Resume a coalesced wire batch after queued datagrams.
    wloop_deferred_t       due_wake;   // Allow queued carrier pressure to arrive before an idle timer write.

    /* Keep an incomplete frame or a coalesced wire suffix in order.
     * Enforce retained charge before returning to an outer parser, yielding
     * to queued deliveries or waiting for more bytes. */
    buffer_reader_t reader;

    /* Response metadata on direct/carrier lines, then UDP metadata on carriers.
     * The reader includes this cache in its retained logical-byte accounting. */
    uint8_t header[kVlessMaxResponseLen];
} vlessclient_lstate_t;

enum
{
    kTunnelStateSize = sizeof(vlessclient_tstate_t),
    kLineStateSize   = sizeof(vlessclient_lstate_t)
};
