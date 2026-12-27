#pragma once

#include "DomainResolver/interface.h"
#include "wwapi.h"

#include "TcpConnector/interface.h"
#include "UdpConnector/interface.h"

typedef struct tcpudpconnector_tstate_s
{
    dns_policy_t dns_policy;
    node_t       resolver_node;
    tunnel_t    *resolver;
    cJSON       *resolver_settings;
    cJSON       *child_settings;
    node_t    tcp_node;
    node_t    udp_node;
    tunnel_t *tcp_connector;
    tunnel_t *udp_connector;
    tunnel_t    *tcp_entry;
    tunnel_t    *udp_entry;
} tcpudpconnector_tstate_t;

enum
{
    kTunnelStateSize = sizeof(tcpudpconnector_tstate_t),
    kLineStateSize   = 0
};

WW_EXPORT void         tcpudpconnectorTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *tcpudpconnectorTunnelCreate(node_t *node);
WW_EXPORT api_result_t tcpudpconnectorTunnelApi(tunnel_t *instance, sbuf_t *message);

void tcpudpconnectorTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);
void tcpudpconnectorTunnelUpstreamInit(tunnel_t *t, line_t *l);

tunnel_t *tcpudpconnectorSelectUpstreamTunnel(tunnel_t *t, line_t *l);
void      tcpudpconnectorTunnelstateDestroy(tcpudpconnector_tstate_t *ts);
