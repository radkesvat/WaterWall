#pragma once

#include "buffer_budget.h"
#include "local_widle_table.h"
#include "routed_payload.h"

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

/* Keep the first datagram beside the stable feedback record. Only a
 * burst needs ring storage, which may move while feedback is armed. */
typedef struct udp_ingress_s
{
    tunnel_feedback_wait_t feedback;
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
        assert(! tunnelFeedbackPending(&queue->feedback));
        udp_ingress_queue_t_drop(&queue->pending);
        *slot = NULL;
        memoryFree(queue);
    }
    return packet;
}

static inline void udpIngressDrop(udp_ingress_t **slot, line_t *line)
{
    if (*slot == NULL)
        return;

    tunnelCancelFeedback(&(*slot)->feedback);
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
        queue->feedback = (tunnel_feedback_wait_t) {0};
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

static inline void udpIngressArm(udp_ingress_t **slot, line_t *line, tunnel_t *t, void (*run)(void *), void *owner)
{
    if (*slot != NULL &&
        ! tunnelDecide(t, line, (*slot)->upstream, kTunnelDecisionDelivery, false, &(*slot)->feedback, run, owner))
        udpIngressDrop(slot, line);
}

/* The shared socket cannot disable reads for just one peer. Account
 * activity after local admission and before a callout can retire the slot.
 * Delivery waits preserve the observable discard on a Pause then Resume. */
static inline void udpIngressReceive(udp_ingress_t **slot, line_t *line, tunnel_t *t, bool upstream, sbuf_t *buf,
                                     local_idle_item_t *idle, uint64_t timeout_ms, LineTaskFnWithBuf deliver,
                                     void (*run)(void *), void *owner)
{
    const bool first = *slot == NULL;
    const bool immediate = first && ! tunnelDeliveryPending(line, upstream);
    if (! immediate && ! udpIngressHold(slot, line, upstream, buf))
        return;
    if (idle != NULL)
        localidletableKeepIdleItemForAtleast(idle->table, idle, timeout_ms);
    if (immediate)
        deliver(t, line, buf);
    else if (first)
        udpIngressArm(slot, line, t, run, owner);
}

/* Enter only from the owner's feedback callback. The worker holds the
 * allocation through route restoration. Register the suffix before handing
 * off this datagram. The next callback must wait for this one's feedback. */
static inline void udpIngressDeliver(udp_ingress_t **slot, line_t *line, tunnel_t *t, LineTaskFnWithBuf deliver,
                                     void (*run)(void *), void *owner)
{
    udp_ingress_packet_t packet = udpIngressPop(slot);
    udpIngressArm(slot, line, t, run, owner);
    lineDeliverPayloadSnapshot(line, deliver, t, packet.buf, &packet.route);
}
