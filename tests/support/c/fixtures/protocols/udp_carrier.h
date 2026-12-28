#pragma once

#include "fixtures/assertions.h"

#define kTunnelStateSize kUdpConnectorTunnelStateSize
#define kLineStateSize   kUdpConnectorLineStateSize
#include "UdpConnector/structure.h"
#undef kLineStateSize
#undef kTunnelStateSize

/* A split carrier clears the application pin. Test the connector's
 * preparation step here, before resolver registration or socket creation. */
static inline void twfCheckConfiguredUdpPeer(line_t *carrier, uint16_t port)
{
    tunnel_t *connector = tunnelCreate(NULL, sizeof(udpconnector_tstate_t), 0);
    twfRequire(connector != NULL, "failed to create UDP destination fixture");
    udpconnector_destination_t peer = {
        .dest_addr_selected.status = kDvsConstant, .dest_port_selected.status = kDvsConstant, .weight = 1};
    twfRequire(addresscontextSetIpAddressPortProtocol(&peer.constant_dest_addr, "127.0.0.3", port, IP_PROTO_UDP),
               "invalid configured UDP peer");
    udpconnector_tstate_t *settings     = tunnelGetState(connector);
    settings->destinations              = &peer;
    settings->destinations_count        = 1;
    settings->destinations_weight_total = 1;

    const address_context_t              *logical       = lineGetDestinationAddressContext(carrier);
    const uint16_t                        original_port = logical->port;
    udpconnector_domain_resolver_lstate_t prepared      = {0};
    twfRequire(udpconnectorPrepareTargets(connector, carrier, &prepared) && prepared.count == 1,
               "carrier UDP destination preparation failed");
    const address_context_t *target = &prepared.endpoints[0];
    twfRequire(addresscontextIsIp(target) && ip_addr_cmp(&target->ip_address, &peer.constant_dest_addr.ip_address) &&
                   target->port == port && logical->port == original_port,
               "connector lost its configured peer or replaced the logical destination");
    udpconnectorReleaseTargets(&prepared);
    tunnelDestroy(connector);
}
