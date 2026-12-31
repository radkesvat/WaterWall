#pragma once

#include "DomainResolver/interface.h"
#include "TcpAdapterCommon/adapter_io.h"
#include "wwapi.h"

typedef struct tcpconnector_socket_options_s
{
    bool                 option_tcp_no_delay;
    bool                 option_tcp_fast_open;
    bool                 send_buffer_size_set;
    bool                 recv_buffer_size_set;
    enum domain_strategy domain_strategy;
    int                  fwmark;
    int                  send_buffer_size;
    int                  recv_buffer_size;
    // The node's settings outlive the connector, including for a TcpUdpConnector child.
    const char *interface_name;
    const char *source_ip;
} tcpconnector_socket_options_t;

typedef struct tcpconnector_destination_s
{
    dynamic_value_t               dest_addr_selected;
    dynamic_value_t               dest_port_selected;
    address_context_t             constant_dest_addr;
    uint64_t                      outbound_ip_range;
    uint32_t                      weight;
    tcpconnector_socket_options_t socket_options;
} tcpconnector_destination_t;

/* Connector settings retained in the resolver's prepare-hook storage across DNS. */
typedef struct tcpconnector_prepared_connection_s
{
    uint64_t                      outbound_ip_range;
    tcpconnector_socket_options_t socket_options;
} tcpconnector_prepared_connection_t;

typedef struct tcpconnector_tstate_s
{
    local_idle_table_t **idle_tables;
    dns_policy_t         dns_policy;
    node_t               domain_resolver;

    tcpconnector_destination_t *destinations;
    uint64_t                    destinations_weight_total;
    uint64_t                    linger_max_discard_bytes;
    uint32_t                    destinations_count;
    bool                        linger_on_normal_close;
} tcpconnector_tstate_t;

typedef tcp_adapter_t tcpconnector_lstate_t;

enum
{
    kTunnelStateSize  = sizeof(tcpconnector_tstate_t),
    kLineStateSize    = sizeof(tcpconnector_lstate_t),
    kConnectTimeoutMs = 60 * 1000,
    // Keep the idle cleanup limit aligned with TcpListener's active default.
    kReadWriteTimeoutMs = 600 * 1000
};

enum
{
    kFwMarkInvalid = -1
};

WW_EXPORT void      tcpconnectorTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t *tcpconnectorTunnelCreate(node_t *node);

bool tcpconnectorTunnelDescribe(tunnel_t *t, topology_t *graph);
void tcpconnectorTunnelOnStart(tunnel_t *t);
void tcpconnectorTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void           tcpconnectorTunnelUpstreamInit(tunnel_t *t, line_t *l);
void           tcpconnectorTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t tcpconnectorTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

bool tcpconnectorDomainResolverPrepare(tunnel_t *resolver, tunnel_t *connector, line_t *l, void *user_lstate);

local_idle_table_t *tcpconnectorTryEnsureLineIdleTable(tcpconnector_tstate_t *ts, line_t *l);

bool tcpconnectorApplyFreeBindRandomDestIp(address_context_t *dest_ctx, uint64_t outbound_ip_range);
void tcpconnectorOnOutBoundConnected(wio_t *upstream_io);
void tcpconnectorTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
