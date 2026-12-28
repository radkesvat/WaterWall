#pragma once

#include "buffer_budget.h"
#include "local_widle_table.h"
#include "routed_payload.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

/* A shared UDP socket cannot pause the kernel receive path for just one
 * peer. Keep later datagrams while that line's handoff or feedback waits. */
typedef struct udp_ingress_packet_s
{
    sbuf_t              *buf;
    routing_context_t    route;
    buffer_budget_cost_t cost;
} udp_ingress_packet_t;

#define i_type udp_ingress_queue_t
#define i_key  udp_ingress_packet_t
#define i_opt  c_no_clone
#include "stc/queue.h"

enum
{
    kUdpIngressMaxBytes  = 2U << 20,
    kUdpIngressMaxCharge = 8U << 20
};

/* Even an empty datagram pays for its whole record. The power-of-two
 * ring, including its spare slot, fits STC's signed allocation size. */
_Static_assert(kUdpIngressMaxCharge <= PTRDIFF_MAX / 2, "UDP ingress ring exceeds STC allocation range");

/* Only bursts need ring storage. */
typedef struct udp_ingress_s
{
    udp_ingress_packet_t   first;
    udp_ingress_queue_t    pending;
    buffer_budget_t        budget;
    bool                   upstream;
} udp_ingress_t;

static inline udp_ingress_packet_t udpIngressPop(udp_ingress_t **slot)
{
    udp_ingress_t       *queue = *slot;
    udp_ingress_packet_t packet;
    if (queue->first.buf != NULL)
    {
        packet           = queue->first;
        queue->first.buf = NULL;
    }
    else
        packet = udp_ingress_queue_t_pull(&queue->pending);
    bufferbudgetRelease(&queue->budget, packet.cost);
    if (udp_ingress_queue_t_is_empty(&queue->pending))
    {
        bufferbudgetAssertEmpty(&queue->budget);
        udp_ingress_queue_t_drop(&queue->pending);
        *slot = NULL;
        memoryFree(queue);
    }
    return packet;
}

static inline void udpIngressDrop(udp_ingress_t **slot, line_t *line, tunnel_t *t)
{
    if (*slot == NULL)
        return;

    tunnelCancelNotify(t, line, (*slot)->upstream, kNotifyDelivery);
    do
    {
        udp_ingress_packet_t packet = udpIngressPop(slot);
        lineReuseBuffer(line, packet.buf);
        routingcontextReset(&packet.route);
    } while (*slot != NULL);
}

/* Retain a whole datagram with its own route or drop the new input.
 * This allowance covers the local wait only. Receiver limits apply on entry. */
WW_MUST_USE static inline bool udpIngressHold(udp_ingress_t **slot, line_t *line, bool upstream, sbuf_t *buf)
{
    buffer_budget_cost_t     cost  = bufferbudgetGetCost(buf);
    const routing_context_t *route = &line->routing_context;
    /* Charge one pointer of queue overhead per datagram so admission
     * stays independent of whether the record is inline or in the ring. */
    const size_t metadata =
        sizeof(udp_ingress_packet_t) + sizeof(void *) - sizeof(*route) + routingcontextSnapshotCharge(route);
    if (cost.charge > SIZE_MAX - metadata)
    {
        lineReuseBuffer(line, buf);
        return false;
    }
    cost.charge += metadata;
    udp_ingress_t *queue = *slot;
    if (queue == NULL)
    {
        queue           = memoryAllocate(sizeof(*queue));
        queue->pending  = udp_ingress_queue_t_init();
        queue->upstream = upstream;
        bufferbudgetInit(&queue->budget, (buffer_budget_cost_t) {kUdpIngressMaxBytes, kUdpIngressMaxCharge});
    }
    if (! bufferbudgetTryAcquire(&queue->budget, cost))
    {
        if (*slot == NULL)
            memoryFree(queue);
        lineReuseBuffer(line, buf);
        return false;
    }
    const udp_ingress_packet_t packet = {.buf = buf, .route = routingcontextSnapshot(route), .cost = cost};
    if (*slot == NULL)
    {
        queue->first = packet;
        *slot        = queue;
    }
    else
        udp_ingress_queue_t_push(&queue->pending, packet);
    return true;
}

static inline void udpIngressArm(udp_ingress_t **slot, line_t *line, tunnel_t *t)
{
    if (*slot != NULL && ! tunnelNotifyDelivery(t, line, (*slot)->upstream, false))
        udpIngressDrop(slot, line, t);
}

/* Only a hold observed at receive or private delivery discards datagrams.
 * Never refresh this peer's idle deadline for a discarded arrival. */
static inline void udpIngressReceive(udp_ingress_t **slot, line_t *line, tunnel_t *t, bool upstream, sbuf_t *buf,
                                     local_idle_item_t *idle, uint64_t timeout_ms, LineTaskFnWithBuf deliver)
{
    if (tunnelConsumerPaused(t, line, upstream))
    {
        udpIngressDrop(slot, line, t);
        lineReuseBuffer(line, buf);
        return;
    }
    const bool first     = *slot == NULL;
    const bool immediate = first && ! tunnelDeliveryPending(line, upstream);
    if (! immediate && ! udpIngressHold(slot, line, upstream, buf))
        return;
    if (idle != NULL)
        localidletableKeepIdleItemForAtleast(idle->table, idle, timeout_ms);
    if (immediate)
        deliver(t, line, buf);
    else if (first)
        udpIngressArm(slot, line, t);
}

/* Enter only from the owner's delivery turn. The worker holds the
 * allocation through route restoration. Register the suffix before handing
 * off this datagram. The next turn waits for this delivery to settle. */
static inline void udpIngressDeliver(udp_ingress_t **slot, line_t *line, tunnel_t *t, LineTaskFnWithBuf deliver)
{
    if (tunnelConsumerPaused(t, line, (*slot)->upstream))
    {
        udpIngressDrop(slot, line, t);
        return;
    }
    udp_ingress_packet_t packet = udpIngressPop(slot);
    udpIngressArm(slot, line, t);
    lineDeliverPayloadSnapshot(line, deliver, t, packet.buf, &packet.route);
}
