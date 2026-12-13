#include "RouterInput/router_input.h"

#include "generic_sniffer.h"
#include "loggers/network_logger.h"
#include "splice_buffer.h"

enum
{
    kRouterPendingBytes   = 2U * 1024U * 1024U,
    kRouterDatagramCharge = 4U * 1024U * 1024U,
    kRouterDatagramCount  = 1024U
};

void routerinputInit(router_input_t *input)
{
    bufferqueueInitEmpty(&input->datagrams);
    input->pending = NULL;
}

void routerinputDestroy(router_input_t *input, line_t *line)
{
    sbuf_t *stream = routerinputDetachFirst(input);
    if (stream != NULL)
        lineReuseBuffer(line, stream);
    bufferqueueDestroy(&input->datagrams);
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

static const sbuf_t *bufferStream(router_input_t *input, line_t *line, sbuf_t *buf, bool replaying,
                                  const char *router_name)
{
    const size_t queued   = input->pending == NULL ? 0 : sbufGetLength(input->pending);
    const size_t incoming = sbufGetLength(buf);
    if (replaying && incoming > kRouterPendingBytes - queued)
    {
        LOGE("%s: closing line: initial replay byte limit exceeded "
             "(queued_bytes=%zu, incoming_bytes=%zu, limit_bytes=%u)",
             router_name,
             queued,
             incoming,
             (unsigned) kRouterPendingBytes);
        lineReuseBuffer(line, buf);
        return NULL;
    }

    // Only the nested backlog has a byte limit. Check the combined stream
    // length before narrowing it to a buffer size on any platform.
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

static const sbuf_t *bufferDatagram(router_input_t *input, line_t *line, sbuf_t *buf, bool replaying,
                                    const char *router_name)
{
    // Charge the ordinary allocation retained for replay, including empty datagrams.
    buf                        = sbufEnsureOrdinary(lineGetBufferPool(line), buf);
    const size_t bytes         = sbufGetLength(buf);
    const size_t charge        = sbufGetQueueCharge(buf);
    const size_t queued_bytes  = bufferqueueGetLength(&input->datagrams);
    const size_t queued_charge = bufferqueueGetCharge(&input->datagrams);
    const size_t count         = bufferqueueGetEntryCount(&input->datagrams);
    if (bytes > kRouterPendingBytes - queued_bytes || charge > kRouterDatagramCharge - queued_charge ||
        count >= kRouterDatagramCount)
    {
        LOGE("%s: closing line: pending datagram admission refused "
             "(queued_bytes=%zu, incoming_bytes=%zu, byte_limit=%u, queued_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, charge_limit_bytes=%u, queued_datagrams=%zu, datagram_limit=%u)",
             router_name,
             queued_bytes,
             bytes,
             (unsigned) kRouterPendingBytes,
             queued_charge,
             charge,
             (unsigned) kRouterDatagramCharge,
             count,
             (unsigned) kRouterDatagramCount);
        lineReuseBuffer(line, buf);
        return NULL;
    }

    // Debug insertion may replace buf. Borrow the actual entry for a single delivery.
    const sbuf_t *entry = bufferqueuePushBack(&input->datagrams, buf);
    if (replaying || count == 0)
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
                                bool replaying, const char *router_name)
{
    if (preserve_deliveries)
        return bufferDatagram(input, line, buf, replaying, router_name);
    return bufferStream(input, line, buf, replaying, router_name);
}

sbuf_t *routerinputDetachFirst(router_input_t *input)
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

sbuf_t *routerinputTake(router_input_t *input)
{
    if (input->pending != NULL)
    {
        sbuf_t *stream = input->pending;
        input->pending = NULL;
        return stream;
    }
    sbuf_t *out = bufferqueuePopFront(&input->datagrams);
    if (out == NULL)
        bufferqueueDestroy(&input->datagrams);
    return out;
}
