#pragma once

#include "buffer_budget.h"
#include "routed_payload.h"

/* A shared UDP socket cannot pause the kernel receive path for just one
 * peer. Keep only the datagrams waiting for that line's feedback. */
typedef struct udp_ingress_packet_s
{
    struct udp_ingress_packet_s *next;
    sbuf_t                      *buf;
    routing_context_t            route;
    buffer_budget_cost_t         cost;
} udp_ingress_packet_t;

typedef struct udp_ingress_s
{
    tunnel_feedback_t     feedback;
    udp_ingress_packet_t *head, *tail;
    buffer_budget_t       budget;
} udp_ingress_t;

static inline udp_ingress_packet_t *udpIngressPop(udp_ingress_t **slot)
{
    udp_ingress_t        *queue  = *slot;
    udp_ingress_packet_t *packet = queue->head;
    bufferbudgetRelease(&queue->budget, packet->cost);
    queue->head = packet->next;
    if (queue->head == NULL)
    {
        bufferbudgetAssertEmpty(&queue->budget);
        assert(! tunnelFeedbackPending(&queue->feedback));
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
        udp_ingress_packet_t *packet = udpIngressPop(slot);
        lineReuseBuffer(line, packet->buf);
        routingcontextReset(&packet->route);
        memoryFree(packet);
    } while (*slot != NULL);
}

/* Retain a whole datagram with its own route or drop the new input.
 * This allowance covers the local wait only. Receiver limits apply on entry. */
static inline void udpIngressHold(udp_ingress_t **slot, line_t *line, sbuf_t *buf)
{
    buffer_budget_cost_t     cost;
    const routing_context_t *route = &line->routing_context;
    const size_t metadata = sizeof(udp_ingress_packet_t) - sizeof(*route) + routingcontextSnapshotCharge(route);
    if (! bufferbudgetTryGetCost(buf, &cost) || cost.charge > SIZE_MAX - metadata)
    {
        lineReuseBuffer(line, buf);
        return;
    }
    cost.charge += metadata;
    udp_ingress_t *queue = *slot;
    if (queue == NULL)
    {
        queue = memoryAllocateZero(sizeof(*queue));
        bufferbudgetInit(&queue->budget, (buffer_budget_cost_t) {2U << 20, 8U << 20});
    }
    if (! bufferbudgetTryAcquire(&queue->budget, cost))
    {
        if (*slot == NULL)
            memoryFree(queue);
        lineReuseBuffer(line, buf);
        return;
    }
    *slot                        = queue;
    udp_ingress_packet_t *packet = memoryAllocate(sizeof(*packet));
    *packet = (udp_ingress_packet_t) {.buf = buf, .route = routingcontextSnapshot(route), .cost = cost};
    if (queue->tail == NULL)
        queue->head = packet;
    else
        queue->tail->next = packet;
    queue->tail = packet;
}

static inline void udpIngressArm(udp_ingress_t **slot, line_t *line, void (*run)(void *), void *owner)
{
    if (*slot != NULL && ! tunnelAfterFeedback(line, &(*slot)->feedback, run, owner))
        udpIngressDrop(slot, line);
}

/* False leaves the caller owning a datagram ready to deliver immediately. */
WW_MUST_USE static inline bool udpIngressDefer(udp_ingress_t **slot, line_t *line, sbuf_t *buf, void (*run)(void *),
                                               void *owner)
{
    if (*slot != NULL)
        udpIngressHold(slot, line, buf);
    else if (tunnelDispatchHasFeedback(line))
    {
        udpIngressHold(slot, line, buf);
        udpIngressArm(slot, line, run, owner);
    }
    else
        return false;
    return true;
}

/* Enter only from the owner's feedback callback. The worker holds the
 * allocation through route restoration. Register the suffix before handing
 * off this datagram. The next callback must wait for this one's feedback. */
static inline void udpIngressDeliver(udp_ingress_t **slot, line_t *line, tunnel_t *t, LineTaskFnWithBuf deliver,
                                     void (*run)(void *), void *owner)
{
    udp_ingress_packet_t *packet = udpIngressPop(slot);
    udpIngressArm(slot, line, run, owner);
    lineDeliverPayloadSnapshot(line, deliver, t, packet->buf, &packet->route);
    memoryFree(packet);
}
