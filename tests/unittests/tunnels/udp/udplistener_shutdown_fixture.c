/*
 * Covers: udplistener shutdown fixture; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.udplistener_mux_shutdown_order_unit
 */
#include "UdpListener/structure.h"

#include "udplistener_shutdown_fixture.h"

tunnel_t *udplistenerShutdownFixtureCreateTunnel(void)
{
    tunnel_t *udp = tunnelCreate(NULL, sizeof(udplistener_tstate_t), sizeof(udplistener_lstate_t));
    if (udp != NULL)
    {
        udp->onLineCleanup = udplistenerLinestateDestroy;
        udp->onProtocolProgress = udplistenerProgress;
        udp->fnEstD    = udplistenerTunnelDownstreamEst;
        udp->fnFinishD = udplistenerTunnelDownstreamFinish;
    }
    return udp;
}

local_idle_item_t *udplistenerShutdownFixtureAttach(tunnel_t *udp, line_t *line, local_idle_table_t *table,
                                                    udpsock_t *socket, hash_t hash)
{
    udplistener_lstate_t *ls = lineGetState(line, udp);
    sockaddr_u            peer = {0}, local = {0};
    if (sockaddrSetIpAddressPort(&peer, "127.0.0.1", 35001) != 0 ||
        sockaddrSetIpAddressPort(&local, "127.0.0.2", 35002) != 0)
        return NULL;
    udplistenerLinestateInitialize(ls, line, udp, socket, &peer, &local, &local);

    local_idle_item_t *idle = localidletableCreateItem(table, hash, ls, udplistenerOnConnectionExpire, UINT64_C(30000));
    if (idle != NULL)
    {
        ls->idle_handle = idle;
    }
    return idle;
}
