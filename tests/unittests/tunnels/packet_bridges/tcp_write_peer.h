#pragma once

#include "capacity.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "lwip/priv/tcp_priv.h"

/* Both bridge fixtures send three 16 KiB buffers. Eight real TCP segments
 * cannot hold even the first buffer. The first ACK exercises the live queue,
 * then Finish leaves more than one flight for the independent drain. */
enum
{
    kWriteSize  = 16 * 1024,
    kWriteCount = 3,
    kWriteTotal = kWriteSize * kWriteCount
};

typedef struct write_peer_s
{
    uint32_t received;
    bool     finished;
} write_peer_t;

static void startLimitedStack(void)
{
    const ww_lwip_capacity_config_t limits = {.memory_budget = WW_LWIP_DEFAULT_MEMORY_BUDGET,
                                              .tcp_flows     = 32,
                                              .udp_flows     = 32,
                                              .tcp_listeners = 8,
                                              .tcp_segments  = 8,
                                              .rx_wrappers   = 256};
    wwLwipCapacityConfigure(&limits);
    wwLwipEngineSharedInit();
}

static uint8_t sendByte(uint32_t offset)
{
    return (uint8_t) ((offset * 19U) ^ (offset >> 8U));
}

static err_t recordWrite(struct netif *netif, struct pbuf *p, const ip4_addr_t *dest)
{
    discard       dest;
    write_peer_t *peer = netif->state;
    uint8_t       bytes[1500];
    twfRequire(p->tot_len >= 40 && p->tot_len <= sizeof(bytes) &&
                   pbuf_copy_partial(p, bytes, p->tot_len, 0) == p->tot_len,
               "invalid TCP output");
    if (bytes[33] & TCP_RST)
    {
        twfRequire(peer->finished, "bridge reset before the drain finished");
        return ERR_OK;
    }
    const unsigned header = 20 + 4 * (bytes[32] >> 4);
    twfRequire(header >= 40 && header <= p->tot_len && ! peer->finished && GET_BE32(bytes + 24) == peer->received,
               "TCP output skipped or duplicated bytes");
    twfRequire(p->tot_len - header <= kWriteTotal - peer->received, "TCP wrote beyond the submitted bytes");
    for (unsigned i = header; i < p->tot_len; ++i)
    {
        twfRequire(bytes[i] == sendByte(peer->received), "TCP write changed a payload byte");
        ++peer->received;
    }
    if (bytes[33] & TCP_FIN)
    {
        twfRequireEqualU32(peer->received, kWriteTotal, "FIN overtook queued TCP payload");
        peer->finished = true;
    }
    return ERR_OK;
}

static err_t initWriteNetif(struct netif *netif)
{
    netif->mtu    = 1500;
    netif->output = recordWrite;
    return ERR_OK;
}

static void attachWritePeer(write_peer_t *peer, struct netif *netif, struct tcp_pcb *pcb)
{
    ip4_addr_t local, mask, gateway;
    IP4_ADDR(&local, 192, 0, 2, 1);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    ip4_addr_set_zero(&gateway);
    twfRequire(netif_add(netif, &local, &mask, &gateway, peer, initWriteNetif, ip_input) != NULL,
               "write fixture netif allocation failed");
    netif_set_up(netif);
    netif_set_link_up(netif);
    twfRequire(tcp_bind_netif_checked(pcb, netif) == ERR_OK, "write fixture netif binding failed");
    IP_ADDR4(&pcb->local_ip, 192, 0, 2, 1);
    IP_ADDR4(&pcb->remote_ip, 192, 0, 2, 2);
    pcb->local_port  = 8000;
    pcb->remote_port = 40000;
    pcb->state       = ESTABLISHED;
    pcb->mss         = TCP_MSS;
    pcb->snd_wnd_max = pcb->snd_wnd = pcb->cwnd = UINT16_MAX;
    tcp_nagle_disable(pcb);
    TCP_REG_ACTIVE(pcb);
}

static void acknowledgeWrite(write_peer_t *peer, struct netif *netif)
{
    const uint32_t before     = peer->received;
    uint8_t        packet[40] = {0x45};
    PUT_BE16(packet + 2, sizeof(packet));
    packet[8]  = 64;
    packet[9]  = IP_PROTO_TCP;
    packet[12] = packet[16] = 192;
    packet[14] = packet[18] = 2;
    packet[15]              = 2;
    packet[19]              = 1;
    PUT_BE16(packet + 20, 40000);
    PUT_BE16(packet + 22, 8000);
    PUT_BE32(packet + 28, before);
    packet[32] = 0x50;
    packet[33] = TCP_ACK;
    PUT_BE16(packet + 34, UINT16_MAX);
    twfRequire(calcFullPacketChecksum(packet, sizeof(packet)), "ACK checksum construction failed");
    struct pbuf *input = pbuf_alloc(PBUF_RAW, sizeof(packet), PBUF_POOL);
    twfRequire(input != NULL && pbuf_take(input, packet, sizeof(packet)) == ERR_OK, "ACK storage failed");
    twfRequire(wwLwipEngineInput(wwLwipEngineCurrent(), input, netif) == ERR_OK, "ACK input failed");
    twfRequire(peer->received > before || peer->finished, "TCP made no progress after ACK");
}
