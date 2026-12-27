#include "RouterInput/router_input.h"

#include "generic_sniffer.h"
#include "loggers/network_logger.h"
#include "splice_buffer.h"
#include "tunnel_admission.h"

enum
{
    kRouterPendingBytes   = 2U * 1024U * 1024U,
    kRouterDatagramCharge = 4U * 1024U * 1024U,
    kRouterDatagramCount  = 1024U
};

void routerinputInit(router_input_t *input)
{
    *input = (router_input_t) {0};
    bufferqueueInitEmpty(&input->datagrams);
}

static sbuf_t *routerinputDetachFirst(router_input_t *input)
{
    sbuf_t *first  = input->pending;
    input->pending = NULL;
    // A private inspection copy always has its originals in the FIFO, even
    // when all datagrams were empty. Entry count distinguishes it from a stream.
    if (first != NULL && bufferqueueGetEntryCount(&input->datagrams) != 0)
    {
        sbufDestroy(first);
        return NULL;
    }
    return first;
}

static routing_context_t takeRoute(router_input_t *input)
{
    routing_context_t route = router_route_queue_t_pull_front(&input->routes);
    input->route_charge -= routingcontextSnapshotCharge(&route);
    return route;
}

void routerinputDestroy(router_input_t *input, line_t *line)
{
    sbuf_t *stream = routerinputDetachFirst(input);
    if (stream != NULL)
        lineReuseBuffer(line, stream);
    bufferqueueDestroy(&input->datagrams);
    while (! router_route_queue_t_is_empty(&input->routes))
    {
        routing_context_t route = takeRoute(input);
        routingcontextReset(&route);
    }
    router_route_queue_t_drop(&input->routes);
    assert(input->route_charge == 0);
}

// Double capacity up to the sniff window. Larger complete deliveries still
// get their full size, without reserving any extra room for fragments.
static sbuf_t *appendFragment(sbuf_t *pending, const sbuf_t *buf)
{
    const size_t total    = sbufGetLength(pending) + sbufGetLength(buf);
    const size_t capacity = sbufGetWritableCapacity(pending);
    if (total > capacity)
    {
        const size_t growth = 2U * min(capacity, kGenericSnifferMaxWindowBytes / 2U);
        pending             = sbufReserveSpace(pending, max(total, growth));
    }
    sbufConcatNoCheck(pending, buf);
    return pending;
}

static const sbuf_t *bufferStream(router_input_t *input, line_t *line, sbuf_t *buf, const char *router_name)
{
    const size_t queued   = input->pending == NULL ? 0 : sbufGetLength(input->pending);
    const size_t incoming = sbufGetLength(buf);
    // The classification batch has its own sniff window. Check geometry
    // before growing an ordinary buffer for the next fragment.
    size_t capacity;
    if (input->pending != NULL && incoming > sbufGetTailroom(input->pending) &&
        ! sbufTryComputeCapacity((uint64_t) queued + incoming, sbufGetInitialHeadroom(input->pending), &capacity))
    {
        LOGE("%s: accumulated input exceeds buffer capacity", router_name);
        lineReuseBuffer(line, buf);
        return NULL;
    }

    buf = sbufEnsureOrdinary(lineGetBufferPool(line), buf);
    if (input->pending == NULL)
        input->pending = buf;
    else
    {
        input->pending = appendFragment(input->pending, buf);
        lineReuseBuffer(line, buf);
    }
    return input->pending;
}

static const sbuf_t *bufferDatagram(router_input_t *input, line_t *line, sbuf_t *buf, const char *router_name)
{
    // Charge the ordinary allocation retained for replay, including empty datagrams.
    buf                        = sbufEnsureOrdinary(lineGetBufferPool(line), buf);
    const size_t bytes         = sbufGetLength(buf);
    const size_t charge        = sbufGetQueueCharge(buf);
    const size_t queued_bytes  = bufferqueueGetLength(&input->datagrams);
    const size_t route_charge  = routingcontextSnapshotCharge(&line->routing_context);
    const size_t queued_charge = bufferqueueGetCharge(&input->datagrams) + input->route_charge;
    const size_t count         = bufferqueueGetEntryCount(&input->datagrams);
    if (bytes > kRouterPendingBytes - queued_bytes || charge > kRouterDatagramCharge - queued_charge ||
        route_charge > kRouterDatagramCharge - queued_charge - charge || count >= kRouterDatagramCount)
    {
        LOGE("%s: closing line: pending datagram admission refused "
             "(queued_bytes=%zu, incoming_bytes=%zu, byte_limit=%u, queued_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, charge_limit_bytes=%u, queued_datagrams=%zu, datagram_limit=%u)",
             router_name,
             queued_bytes,
             bytes,
             (unsigned) kRouterPendingBytes,
             queued_charge,
             charge + route_charge,
             (unsigned) kRouterDatagramCharge,
             count,
             (unsigned) kRouterDatagramCount);
        lineReuseBuffer(line, buf);
        return NULL;
    }

    router_route_queue_t_push_back(&input->routes, routingcontextSnapshot(&line->routing_context));
    input->route_charge += route_charge;

    // Debug insertion may replace buf. Borrow the actual entry for a single delivery.
    const sbuf_t *entry = bufferqueuePushBack(&input->datagrams, buf);
    if (count == 0)
        return entry;

    // Only build a contiguous copy when classification spans multiple datagrams.
    if (input->pending == NULL)
    {
        input->pending = sbufCreateWithPadding(queued_bytes + bytes, 0);
        sbufConcatNoCheck(input->pending, bufferqueueFront(&input->datagrams));
    }
    input->pending = appendFragment(input->pending, entry);
    return input->pending;
}

const sbuf_t *routerinputSubmit(router_input_t *input, line_t *line, sbuf_t *buf, bool preserve_deliveries,
                                const char *router_name)
{
    if (preserve_deliveries)
        return bufferDatagram(input, line, buf, router_name);
    return bufferStream(input, line, buf, router_name);
}

/* Restore per-delivery endpoints without undoing selection by branch Init.
 * This also applies to inputs submitted before that Init returned. */
static void applySelection(routing_context_t *queued, const routing_context_t *live)
{
    address_context_t *dest = &queued->dest_ctx;
    if (! addresscontextDestinationIsPinned(&live->dest_ctx))
        addresscontextSetDestinationPinned(dest, false);
    const uint8_t transport = addresscontextGetTransportOffer(&live->dest_ctx);
    if (transport != 0)
        addresscontextSetTransportOffer(dest, transport);
    dest->detected_protocols |= live->dest_ctx.detected_protocols;
}

void routerinputReplay(router_input_t *input, tunnel_t *t, line_t *line, tunnel_t *entry, bool datagrams)
{
    if (datagrams)
        tunnelSnapshotPayloadRoute(t, line, applySelection);
    tunnelSelectUpstreamInit(t, line, entry);
    if (input->pending_pause && tunnelCanSend(t, line, false))
    {
        input->pending_pause = false;
        tunnelUpstreamPause(entry, line);
    }

    sbuf_t *stream = routerinputDetachFirst(input);
    if (stream != NULL)
        tunnelUpstreamPayload(entry, line, stream);
    else
    {
        sbuf_t *out;
        while ((out = bufferqueuePopFront(&input->datagrams)) != NULL)
        {
            routing_context_t live = line->routing_context;
            line->routing_context  = takeRoute(input);
            applySelection(&line->routing_context, &live);
            tunnelUpstreamPayload(entry, line, out);
            routingcontextReset(&line->routing_context);
            line->routing_context = live;
        }
    }
    bufferqueueDestroy(&input->datagrams);
    router_route_queue_t_drop(&input->routes);
    input->routes = (router_route_queue_t) {0};
}
