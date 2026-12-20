/*
 * Covers: lwip engine ports; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: The included implementation/API and the deterministic inputs shown below; no integration
 * topology is implied.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.lwip_engine_ports_unit
 */
#include "fixtures/lwip/lwip_engine_test_runtime.h"
#include "lwip/ip.h"
#include "lwip/memp.h"
#include "lwip/netif.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/udp.h"
#include "port_registry.h"

_Static_assert(LWIP_ARRAYSIZE(tcp_pcb_lists) == NUM_TCP_PCB_LISTS, "TCP PCB lists must retain array extent");

typedef enum
{
    kTcpPacket,
    kUdpZeroChecksum,
    kUdpValidChecksum,
    kUdpInvalidChecksum
} packet_kind_t;

static pthread_barrier_t             rendezvous;
static struct netif                  interfaces[2];
static uint16_t                      automatic_tcp[2], automatic_udp[2];
static uint16_t                      scoped_tcp[2], scoped_udp[2];
static _Thread_local uint32_t        last_tcp_sequence;
static _Thread_local struct udp_pcb *pretend_child;
static _Thread_local bool            refuse_child;
static _Thread_local unsigned        received;
static _Thread_local unsigned        refused_count;

static void meet(void)
{
    int result = pthread_barrier_wait(&rendezvous);
    CHECK(result == 0 || result == PTHREAD_BARRIER_SERIAL_THREAD);
}
static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t) (value >> 8);
    p[1] = (uint8_t) value;
}
static void put32(uint8_t *p, uint32_t value)
{
    put16(p, (uint16_t) (value >> 16));
    put16(p + 2, (uint16_t) value);
}
static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}
static err_t output(struct netif *netif, struct pbuf *p, const ip4_addr_t *destination)
{
    (void) netif;
    (void) destination;
    uint8_t  bytes[40];
    unsigned count = pbuf_copy_partial(p, bytes, sizeof(bytes), 0);
    if (count >= 40 && bytes[9] == 6)
        last_tcp_sequence = get32(bytes + 24);
    return ERR_OK;
}
static err_t init_netif(struct netif *netif)
{
    netif->name[0] = 'p';
    netif->name[1] = 't';
    netif->mtu     = 1500;
    netif->output  = output;
    return ERR_OK;
}
static void inject(ww_lwip_engine_t *engine, uint16_t destination, uint8_t flags, uint32_t sequence, uint32_t ack,
                   packet_kind_t kind)
{
    const bool     udp       = kind != kTcpPacket;
    uint8_t        bytes[40] = {0x45};
    const unsigned length    = udp ? 29 : 40;
    put16(bytes + 2, (uint16_t) length);
    bytes[8]  = 64;
    bytes[9]  = udp ? 17 : 6;
    bytes[12] = 10;
    bytes[15] = 2;
    bytes[16] = 10;
    bytes[19] = udp ? 9 : 1;
    put16(bytes + 20, 80);
    put16(bytes + 22, destination);
    if (udp)
    {
        put16(bytes + 24, 9);
        bytes[28] = 42;
        if (kind != kUdpZeroChecksum)
        {
            uint8_t pseudo[21] = {0};
            memcpy(pseudo, bytes + 12, 8);
            pseudo[9] = 17;
            put16(pseudo + 10, 9);
            memcpy(pseudo + 12, bytes + 20, 9);
            uint16_t sum = (uint16_t) ~wwLwipChecksum(pseudo, sizeof(pseudo));
            if (sum == 0)
                sum = UINT16_MAX;
            memcpy(bytes + 26, &sum, sizeof(sum));
            if (kind == kUdpInvalidChecksum)
                bytes[28] ^= 1;
        }
    }
    else
    {
        put32(bytes + 24, sequence);
        put32(bytes + 28, ack);
        bytes[32] = 0x50;
        bytes[33] = flags;
        put16(bytes + 34, 16384);
        uint8_t pseudo[32] = {0};
        memcpy(pseudo, bytes + 12, 8);
        pseudo[9]  = 6;
        pseudo[11] = 20;
        memcpy(pseudo + 12, bytes + 20, 20);
        uint16_t sum = (uint16_t) ~wwLwipChecksum(pseudo, sizeof(pseudo));
        memcpy(bytes + 36, &sum, 2);
    }
    uint16_t sum = (uint16_t) ~wwLwipChecksum(bytes, 20);
    memcpy(bytes + 10, &sum, 2);
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t) length, PBUF_POOL);
    CHECK(p != NULL);
    CHECK(pbuf_take(p, bytes, (u16_t) length) == ERR_OK);
    CHECK(wwLwipEngineInput(engine, p, &interfaces[owner]) == ERR_OK);
}
static void registryExhaustion(ww_lwip_transport_t transport)
{
    uint16_t holds[8] = {0};
    for (unsigned i = 0; i < 8; ++i)
    {
        uint16_t port = wwLwipPortAllocate(transport, 49152, 49159);
        CHECK(port != 0);
        wwLwipPortCommit(transport, &holds[i], port, true);
    }
    CHECK(wwLwipPortAllocate(transport, 49152, 49159) == 0);
    uint16_t duplicate = 0, freed = holds[0];
    wwLwipPortCommit(transport, &duplicate, freed, false);
    CHECK(wwLwipTestPortOccupancy(transport, freed) == 2);
    wwLwipPortRelease(transport, &holds[0]);
    CHECK(wwLwipPortAllocate(transport, 49152, 49159) == 0);
    wwLwipPortRelease(transport, &duplicate);
    uint16_t reused = wwLwipPortAllocate(transport, 49152, 49159);
    CHECK(reused == freed);
    wwLwipPortCommit(transport, &holds[0], reused, true);
    for (unsigned i = 0; i < 8; ++i)
        wwLwipPortRelease(transport, &holds[i]);
}

static void connectedRegistryChecks(ww_lwip_transport_t transport)
{
    /* The actual production range supports more simultaneous flows when their
     * wire tuples differ. Keep the private fixture's tiny PCB budget separate. */
    const unsigned        count  = 20000;
    ww_lwip_port_scope_t *claims = calloc(count, sizeof(*claims));
    CHECK(claims != NULL);
    ip_addr_t local, remote;
    IP_ADDR4(&local, 10, 90, 0, 1);
    for (unsigned i = 0; i < count; ++i)
    {
        IP_ADDR4(&remote, 192, 0, i / 256, i % 256);
        CHECK(wwLwipPortScopeAllocate(transport, &claims[i], &local, &remote, 443, 49152, 65534) != 0);
    }
    ww_lwip_port_stats_t stats;
    wwLwipPortGetStats(transport, &stats);
    CHECK(stats.active == count && stats.scoped == count && stats.unscoped == 0 && stats.peak >= count);

    ww_lwip_port_scope_t duplicate = {0}, distinct = {0};
    const uint16_t       port = claims[0].port;
    CHECK(wwLwipPortScopeAllocate(
              transport, &duplicate, &claims[0].local, &claims[0].remote, claims[0].remote_port, port, port) == 0);
    /* A wildcard/unconnected bind must not take an existing connected port,
     * even when its owner is on another engine. */
    uint16_t unconnected = 0;
    CHECK(! wwLwipPortTryCommitBound(transport, &unconnected, port, IP_ADDR_ANY));
    CHECK(unconnected == 0);
    IP_ADDR4(&local, 10, 90, 0, 2);
    CHECK(wwLwipPortScopeAllocate(transport, &distinct, &local, &claims[0].remote, claims[0].remote_port, port, port) ==
          port);
    wwLwipPortScopeRelease(transport, &distinct);
    CHECK(wwLwipPortScopeAllocate(transport, &distinct, &claims[0].local, &claims[0].remote, 8443, port, port) == port);
    wwLwipPortScopeRelease(transport, &distinct);
    wwLwipPortScopeRelease(transport, &claims[0]);
    CHECK(wwLwipPortScopeAllocate(
              transport, &duplicate, &claims[0].local, &claims[0].remote, claims[0].remote_port, port, port) == port);
    wwLwipPortScopeRelease(transport, &duplicate);
    for (unsigned i = 1; i < count; ++i)
        wwLwipPortScopeRelease(transport, &claims[i]);
    free(claims);
    wwLwipPortCommit(transport, &unconnected, port, false);
    CHECK(wwLwipPortScopeAllocate(transport, &distinct, &local, &remote, 443, port, port) == 0);
    wwLwipPortRelease(transport, &unconnected);
    wwLwipPortGetStats(transport, &stats);
    CHECK(stats.active == 0 && stats.scoped == 0 && stats.unscoped == 0 && stats.refused >= 3);
}

static void connectedPcbReuse(void)
{
    ip_addr_t local, peer;
    IP_ADDR4(&local, 10, 0, 0, 1);
    IP_ADDR4(&peer, 10, 0, 0, 2);
    for (unsigned transport = 0; transport < 2; ++transport)
    {
        struct tcp_pcb *tcp[2] = {NULL};
        struct udp_pcb *udp[2] = {NULL};
        uint16_t        first_port;
        for (unsigned i = 0; i < 2; ++i)
        {
            if (transport == kWwLwipTcp)
            {
                tcp[i] = tcp_new();
                CHECK(tcp[i] != NULL && tcp_bind_netif_checked(tcp[i], &interfaces[owner]) == ERR_OK);
            }
            else
            {
                udp[i] = udp_new();
                CHECK(udp[i] != NULL && udp_bind_netif_checked(udp[i], &interfaces[owner]) == ERR_OK);
            }
        }
        if (transport == kWwLwipTcp)
        {
            CHECK(wwLwipTcpBindConnected(tcp[0], &local, &peer, 80) == ERR_OK);
            first_port = tcp[0]->local_port;
        }
        else
        {
            CHECK(wwLwipUdpBindConnected(udp[0], &local, &peer, 80) == ERR_OK);
            first_port = udp[0]->local_port;
        }
        /* Fill the fixture's eight-port range for one peer. The next different
         * peer wraps onto the first real PCB's port on this exact same netif. */
        ww_lwip_port_scope_t remaining[7] = {{0}};
        for (unsigned i = 0; i < 7; ++i)
            CHECK(wwLwipPortScopeAllocate(
                      (ww_lwip_transport_t) transport, &remaining[i], &local, &peer, 80, 49152, 49159) != 0);
        if (transport == kWwLwipTcp)
        {
            CHECK(wwLwipTcpBindConnected(tcp[1], &local, &peer, 80) == ERR_BUF);
            CHECK(wwLwipTcpBindConnected(tcp[1], &local, &peer, 81) == ERR_OK);
            CHECK(tcp[1]->local_port == first_port);
            CHECK(tcp_connect(tcp[0], &peer, 80, NULL) == ERR_OK);
            CHECK(tcp_connect(tcp[1], &peer, 81, NULL) == ERR_OK);
            tcp_abort(tcp[0]);
            tcp_abort(tcp[1]);
        }
        else
        {
            CHECK(wwLwipUdpBindConnected(udp[1], &local, &peer, 80) == ERR_USE);
            CHECK(wwLwipUdpBindConnected(udp[1], &local, &peer, 81) == ERR_OK);
            CHECK(udp[1]->local_port == first_port);
            CHECK(udp_connect(udp[0], &peer, 80) == ERR_OK);
            CHECK(udp_connect(udp[1], &peer, 81) == ERR_OK);
            udp_remove(udp[0]);
            udp_remove(udp[1]);
        }
        for (unsigned i = 0; i < 7; ++i)
            wwLwipPortScopeRelease((ww_lwip_transport_t) transport, &remaining[i]);
        CHECK(wwLwipTestPortOccupancy((ww_lwip_transport_t) transport, first_port) == 0);
    }
}
static struct tcp_pcb *makeTimeWait(ww_lwip_engine_t *engine)
{
    ip_addr_t peer;
    IP_ADDR4(&peer, 10, 0, 0, 2);
    struct tcp_pcb *pcb = tcp_new();
    CHECK(pcb != NULL);
    CHECK(tcp_bind_netif_checked(pcb, &interfaces[owner]) == ERR_OK);
    ip_addr_t local;
    IP_ADDR4(&local, 10, 0, 0, 1);
    CHECK(wwLwipTcpBindConnected(pcb, &local, &peer, 80) == ERR_OK);
    CHECK(tcp_connect(pcb, &peer, 80, NULL) == ERR_OK);
    uint32_t iss  = last_tcp_sequence;
    uint16_t port = pcb->local_port;
    CHECK(wwLwipTestPortOccupancy(kWwLwipTcp, port) == 1);
    inject(engine, port, TCP_SYN | TCP_ACK, 9000, iss + 1, kTcpPacket);
    CHECK(pcb->state == ESTABLISHED);
    CHECK(tcp_close(pcb) == ERR_OK);
    CHECK(pcb->state == FIN_WAIT_1);
    inject(engine, port, TCP_FIN | TCP_ACK, 9001, iss + 2, kTcpPacket);
    CHECK(pcb->state == TIME_WAIT && tcp_tw_pcbs == pcb);
    CHECK(wwLwipTestPortOccupancy(kWwLwipTcp, port) == 1);
    ww_lwip_port_scope_t collision = {0};
    CHECK(wwLwipPortScopeAllocate(kWwLwipTcp, &collision, &local, &peer, 80, port, port) == 0);
    CHECK(wwLwipPortScopeAllocate(kWwLwipTcp, &collision, &local, &peer, 81, port, port) == port);
    wwLwipPortScopeRelease(kWwLwipTcp, &collision);
    return pcb;
}
static void receiveChild(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *source, u16_t port)
{
    (void) arg;
    (void) source;
    (void) port;
    CHECK(pcb == pretend_child && p->tot_len == 1);
    ++received;
    pbuf_free(p);
}
static void acceptChild(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *source, u16_t port)
{
    (void) arg;
    (void) p;
    (void) source;
    (void) port;
    CHECK(wwLwipTestPortOccupancy(kWwLwipUdp, pcb->local_port) == 1);
    if (refuse_child)
    {
        CHECK(++refused_count == 1);
        udp_remove(pcb);
        return;
    }
    pretend_child = pcb;
    udp_recv(pcb, receiveChild, NULL);
}
static void detailedChecks(ww_lwip_engine_t *engine)
{
    registryExhaustion(kWwLwipTcp);
    registryExhaustion(kWwLwipUdp);
    connectedRegistryChecks(kWwLwipTcp);
    connectedRegistryChecks(kWwLwipUdp);
    connectedPcbReuse();
    struct tcp_pcb *tcp = tcp_new();
    CHECK(tcp != NULL);
    CHECK(tcp_bind(tcp, IP_ADDR_ANY, 49152) == ERR_OK);
    struct tcp_pcb *listener = tcp_listen(tcp);
    CHECK(listener != NULL);
    CHECK(wwLwipTestPortOccupancy(kWwLwipTcp, 49152) == 1);
    inject(engine, 49152, TCP_SYN, 100, 0, kTcpPacket);
    CHECK(tcp_active_pcbs != NULL && tcp_active_pcbs->state == SYN_RCVD);
    struct tcp_pcb *child = tcp_active_pcbs;
    CHECK(child->listener == (struct tcp_pcb_listen *) listener);
    CHECK(tcp_pcb_lists[0] == &tcp_listen_pcbs.pcbs && tcp_pcb_lists[1] == &tcp_bound_pcbs);
    CHECK(tcp_pcb_lists[2] == &tcp_active_pcbs && tcp_pcb_lists[3] == &tcp_tw_pcbs);
    CHECK(wwLwipTestPortOccupancy(kWwLwipTcp, 49152) == 2);
    CHECK(tcp_close(listener) == ERR_OK);
    CHECK(child->listener == NULL);
    tcp = tcp_new();
    CHECK(tcp != NULL && tcp_bind(tcp, IP_ADDR_ANY, 49153) == ERR_OK);
    listener = tcp_listen(tcp);
    CHECK(listener != NULL && child->listener == NULL);
    CHECK(tcp_close(listener) == ERR_OK);
    CHECK(wwLwipTestPortOccupancy(kWwLwipTcp, 49152) == 1);
    tcp_abort(tcp_active_pcbs);
    CHECK(wwLwipTestPortOccupancy(kWwLwipTcp, 49152) == 0);

    struct tcp_pcb *tw   = makeTimeWait(engine);
    uint16_t        port = tw->local_port;
    tcp                  = tcp_new();
    CHECK(tcp != NULL);
    CHECK(tcp_bind(tcp, IP_ADDR_ANY, 0) == ERR_OK);
    CHECK(tcp->local_port != port);
    CHECK(tcp_close(tcp) == ERR_OK);
    for (unsigned i = 0; i <= 2 * TCP_MSL / TCP_SLOW_INTERVAL + 1; ++i)
        tcp_slowtmr();
    CHECK(tcp_tw_pcbs == NULL && wwLwipTestPortOccupancy(kWwLwipTcp, port) == 0);
    tw   = makeTimeWait(engine);
    port = tw->local_port;
    struct tcp_pcb *held[MEMP_NUM_TCP_PCB - 1];
    for (unsigned i = 0; i < MEMP_NUM_TCP_PCB - 1; ++i)
    {
        held[i] = tcp_new();
        CHECK(held[i] != NULL);
    }
    tcp = tcp_new();
    CHECK(tcp != NULL); /* pressure reclaims the local TIME_WAIT holder */
    CHECK(tcp_tw_pcbs == NULL && wwLwipTestPortOccupancy(kWwLwipTcp, port) == 0);
    tcp_abort(tcp);
    for (unsigned i = 0; i < MEMP_NUM_TCP_PCB - 1; ++i)
        tcp_abort(held[i]);

    void *segments[MEMP_NUM_TCP_SEG];
    for (unsigned i = 0; i < MEMP_NUM_TCP_SEG; ++i)
    {
        segments[i] = memp_malloc(MEMP_TCP_SEG);
        CHECK(segments[i] != NULL);
    }
    ip_addr_t peer;
    IP_ADDR4(&peer, 10, 0, 0, 2);
    tcp = tcp_new();
    CHECK(tcp != NULL);
    CHECK(tcp_bind_netif_checked(tcp, &interfaces[owner]) == ERR_OK);
    CHECK(tcp_connect(tcp, &peer, 80, NULL) == ERR_MEM);
    CHECK(tcp->local_port == 0 && tcp->ww_tracked_port == 0);
    tcp_abort(tcp);
    tcp = tcp_new();
    CHECK(tcp != NULL);
    ip_addr_t scoped_local;
    IP_ADDR4(&scoped_local, 10, 0, 0, 1);
    CHECK(tcp_bind_netif_checked(tcp, &interfaces[owner]) == ERR_OK);
    CHECK(wwLwipTcpBindConnected(tcp, &scoped_local, &peer, 80) == ERR_OK);
    const uint16_t failed_port = tcp->local_port;
    CHECK(tcp_connect(tcp, &peer, 80, NULL) == ERR_MEM);
    CHECK(tcp->local_port == failed_port && tcp->ww_port_scope.port == failed_port);
    CHECK(wwLwipTestPortOccupancy(kWwLwipTcp, failed_port) == 1);
    tcp_abort(tcp);
    CHECK(wwLwipTestPortOccupancy(kWwLwipTcp, failed_port) == 0);
    for (unsigned i = 0; i < MEMP_NUM_TCP_SEG; ++i)
        memp_free(MEMP_TCP_SEG, segments[i]);
    registryExhaustion(kWwLwipTcp);

    struct udp_pcb *a = udp_new(), *b = udp_new();
    CHECK(a != NULL && b != NULL);
    CHECK(udp_bind(a, IP_ADDR_ANY, 49152) == ERR_OK);
    CHECK(udp_bind(b, IP_ADDR_ANY, 49153) == ERR_OK);
    CHECK(udp_bind(a, IP_ADDR_ANY, 49153) == ERR_USE);
    CHECK(a->local_port == 49152 && a->ww_tracked_port == 49152);
    CHECK(wwLwipTestPortOccupancy(kWwLwipUdp, 49152) == 1);
    CHECK(udp_bind(a, IP_ADDR_ANY, 49154) == ERR_OK);
    CHECK(wwLwipTestPortOccupancy(kWwLwipUdp, 49152) == 0);
    CHECK(udp_connect(a, &peer, 80) == ERR_OK);
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, 1, PBUF_POOL);
    CHECK(p != NULL);
    ip_addr_t local;
    IP_ADDR4(&local, 10, 0, 0, 1);
    CHECK(udp_sendfrom(a, p, &local, 49155) == ERR_OK);
    CHECK(a->local_port == 49154 && a->ww_tracked_port == 49154);
    CHECK(wwLwipTestPortOccupancy(kWwLwipUdp, 49155) == 0);
    CHECK(udp_sendfrom(a, p, &local, 0) == ERR_OK);
    CHECK(a->local_port == 49154 && a->ww_tracked_port == 49154);
    pbuf_free(p);
    udp_remove(a);
    udp_remove(b);
    registryExhaustion(kWwLwipUdp);

    netif_set_flags(&interfaces[owner], NETIF_FLAG_PRETEND);
    for (unsigned head = 0; head != 2; ++head)
    {
        a = udp_new();
        b = udp_new();
        CHECK(a != NULL && b != NULL);
        CHECK(udp_bind(head ? b : a, IP_ADDR_ANY, 49152) == ERR_OK);
        CHECK(udp_bind(head ? a : b, IP_ADDR_ANY, 49153) == ERR_OK);
        uint16_t old_port = a->local_port;
        CHECK(udp_bind_netif_checked(a, &interfaces[owner]) == ERR_OK);
        CHECK(udp_bind(a, NULL, 0) == ERR_OK);
        CHECK(a->local_port == 0 && a->ww_tracked_port == 0);
        CHECK(wwLwipTestPortOccupancy(kWwLwipUdp, old_port) == 0);
        CHECK(udp_pcbs == (head ? a : b));
        CHECK(udp_pcbs->next == (head ? b : a) && udp_pcbs->next->next == NULL);
        CHECK(udp_bind(a, NULL, 0) == ERR_USE);
        CHECK(udp_bind_netif_checked(b, &interfaces[owner]) == ERR_OK);
        old_port = b->local_port;
        CHECK(udp_bind(b, NULL, 0) == ERR_USE);
        CHECK(b->local_port == old_port && b->pretend_netif_idx == NETIF_NO_INDEX);
        CHECK(wwLwipTestPortOccupancy(kWwLwipUdp, old_port) == 1);
        udp_remove(a);
        udp_remove(b);
        CHECK(udp_pcbs == NULL);
    }
    a = udp_new();
    CHECK(a != NULL);
    CHECK(udp_bind_netif_checked(a, &interfaces[owner]) == ERR_OK);
    CHECK(udp_bind(a, NULL, 0) == ERR_OK);
    udp_recv(a, acceptChild, NULL);
    inject(engine, 49152, 0, 0, 0, kUdpInvalidChecksum);
    CHECK(pretend_child == NULL && received == 0 && udp_pcbs == a && a->next == NULL);
    CHECK(wwLwipTestPortOccupancy(kWwLwipUdp, 49152) == 0);
    inject(engine, 49152, 0, 0, 0, kUdpValidChecksum);
    CHECK(pretend_child != NULL && received == 1);
    CHECK(wwLwipTestPortOccupancy(kWwLwipUdp, 49152) == 1);
    struct udp_pcb *accepted = pretend_child;
    inject(engine, 49152, 0, 0, 0, kUdpZeroChecksum);
    CHECK(pretend_child == accepted && received == 2);
    inject(engine, 49152, 0, 0, 0, kUdpInvalidChecksum);
    CHECK(pretend_child == accepted && received == 2);
    udp_remove(pretend_child);
    pretend_child = NULL;
    refuse_child  = true;
    inject(engine, 49152, 0, 0, 0, kUdpZeroChecksum);
    CHECK(wwLwipTestPortOccupancy(kWwLwipUdp, 49152) == 0);
    CHECK(refused_count == 1);
    udp_remove(a);
}
static void *run(void *argument)
{
    owner                    = (unsigned) (uintptr_t) argument;
    owner_loop               = (struct wloop_s *) &interfaces[owner];
    ww_lwip_engine_t *engine = wwLwipEngineCreate((uint8_t) owner, (struct wloop_s *) owner_loop);
    CHECK(engine != NULL);
    ww_lwip_engine_t *previous;
    CHECK(wwLwipEngineEnter(engine, &previous));
    ip4_addr_t address, mask, gateway;
    IP4_ADDR(&address, 10, 0, 0, 1);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    ip4_addr_set_zero(&gateway);
    CHECK(netif_add(&interfaces[owner], &address, &mask, &gateway, NULL, init_netif, ip_input) != NULL);
    netif_set_up(&interfaces[owner]);
    netif_set_link_up(&interfaces[owner]);
    struct tcp_pcb *tcp = tcp_new();
    struct udp_pcb *udp = udp_new();
    CHECK(tcp != NULL && udp != NULL);
    meet();
    CHECK(tcp_bind(tcp, IP_ADDR_ANY, 0) == ERR_OK);
    CHECK(udp_bind(udp, IP_ADDR_ANY, 0) == ERR_OK);
    automatic_tcp[owner] = tcp->local_port;
    automatic_udp[owner] = udp->local_port;
    meet();
    CHECK(automatic_tcp[0] != automatic_tcp[1]);
    CHECK(automatic_udp[0] != automatic_udp[1]);
    CHECK(tcp_close(tcp) == ERR_OK);
    udp_remove(udp);
    meet();
    /* Identical on-wire tuples cannot reuse a port merely because engines and
     * their exact netif identities differ. Real PCB frees release both claims. */
    ip_addr_t local, peer;
    IP_ADDR4(&local, 10, 0, 0, 1);
    IP_ADDR4(&peer, 10, 0, 0, 2);
    tcp = tcp_new();
    udp = udp_new();
    CHECK(tcp != NULL && udp != NULL);
    CHECK(tcp_bind_netif_checked(tcp, &interfaces[owner]) == ERR_OK);
    CHECK(udp_bind_netif_checked(udp, &interfaces[owner]) == ERR_OK);
    CHECK(wwLwipTcpBindConnected(tcp, &local, IP_ADDR_ANY, 80) == ERR_VAL);
    CHECK(wwLwipUdpBindConnected(udp, &local, IP_ADDR_ANY, 80) == ERR_VAL);
    CHECK(wwLwipTcpBindConnected(tcp, &local, &peer, 80) == ERR_OK);
    CHECK(wwLwipUdpBindConnected(udp, &local, &peer, 80) == ERR_OK);
    scoped_tcp[owner] = tcp->local_port;
    scoped_udp[owner] = udp->local_port;
    CHECK(tcp_bind(tcp, &local, 0) == ERR_USE);
    CHECK(udp_bind(udp, &local, 0) == ERR_USE);
    CHECK(tcp_connect(tcp, &peer, 81, NULL) == ERR_USE);
    CHECK(udp_connect(udp, &peer, 81) == ERR_USE);
    err_t listen_error = ERR_OK;
    CHECK(tcp_listen_with_backlog_and_err(tcp, 1, &listen_error) == NULL && listen_error == ERR_USE);
    CHECK(udp_connect(udp, &peer, 80) == ERR_OK);
    meet();
    CHECK(scoped_tcp[0] != scoped_tcp[1] && scoped_udp[0] != scoped_udp[1]);
    struct tcp_pcb *conflict_tcp = tcp_new();
    struct udp_pcb *conflict_udp = udp_new();
    CHECK(conflict_tcp != NULL && conflict_udp != NULL);
    CHECK(tcp_bind(conflict_tcp, IP_ADDR_ANY, scoped_tcp[1 - owner]) == ERR_USE);
    CHECK(udp_bind(conflict_udp, IP_ADDR_ANY, scoped_udp[1 - owner]) == ERR_USE);
    tcp_abort(conflict_tcp);
    udp_remove(conflict_udp);
    meet();
    CHECK(tcp_close(tcp) == ERR_OK);
    udp_remove(udp);
    meet();
    if (owner == 0)
        detailedChecks(engine);
    meet();
    wwLwipEngineLeave(engine, previous);
    wwLwipEngineDestroy(engine);
    return NULL;
}
int main(void)
{
    testCaseSet("lwip_engine_ports_test");
    wwLwipEngineSharedInit();
    CHECK(pthread_barrier_init(&rendezvous, NULL, 2) == 0);
    pthread_t threads[2];
    for (uintptr_t i = 0; i < 2; ++i)
        CHECK(pthread_create(&threads[i], NULL, run, (void *) i) == 0);
    for (unsigned i = 0; i < 2; ++i)
        CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(pthread_barrier_destroy(&rendezvous) == 0);
    wwLwipEngineSharedCleanup();
    puts(
        "concurrent automatic ports, 20000 scoped tuples, PCB-lifetime holds, TIME_WAIT and failure settlement passed");
    return 0;
}
