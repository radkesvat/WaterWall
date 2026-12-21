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

typedef struct tcpudpconnector_lstate_s
{
    tunnel_t *selected_connector;
} tcpudpconnector_lstate_t;

enum
{
    kTunnelStateSize = sizeof(tcpudpconnector_tstate_t),
    kLineStateSize   = sizeof(tcpudpconnector_lstate_t)
};

WW_EXPORT void         tcpudpconnectorTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *tcpudpconnectorTunnelCreate(node_t *node);
WW_EXPORT api_result_t tcpudpconnectorTunnelApi(tunnel_t *instance, sbuf_t *message);

void tcpudpconnectorTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

void tcpudpconnectorTunnelUpstreamInit(tunnel_t *t, line_t *l);
void tcpudpconnectorTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void tcpudpconnectorTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void tcpudpconnectorTunnelUpstreamPause(tunnel_t *t, line_t *l);
void tcpudpconnectorTunnelUpstreamResume(tunnel_t *t, line_t *l);

void tcpudpconnectorTunnelDownstreamFinish(tunnel_t *t, line_t *l);

tunnel_t *tcpudpconnectorSelectUpstreamTunnel(tunnel_t *t, line_t *l);
tunnel_t *tcpudpconnectorGetSelectedUpstreamTunnel(tunnel_t *t, line_t *l);
void      tcpudpconnectorLinestateInitialize(tcpudpconnector_lstate_t *ls, tunnel_t *selected_connector);
void      tcpudpconnectorLinestateDestroy(tcpudpconnector_lstate_t *ls);
void      tcpudpconnectorTunnelstateDestroy(tcpudpconnector_tstate_t *ts);
