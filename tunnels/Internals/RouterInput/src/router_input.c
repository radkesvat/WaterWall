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
    *input = (router_input_t) {0};
    bufferqueueInitEmpty(&input->datagrams);
}

void routerinputDestroy(router_input_t *input)
{
    if (input->inspection)
        sbufDestroy(input->inspection);
    input->inspection = NULL;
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

const sbuf_t *routerinputDatagram(router_input_t *input, line_t *line, sbuf_t *buf, const char *router_name)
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
    if (count == 0)
        return entry;

    // Only build a contiguous copy when classification spans multiple datagrams.
    if (input->inspection == NULL)
    {
        input->inspection = sbufCreateWithPadding(queued_bytes + bytes, 0);
        sbufConcatNoCheck(input->inspection, bufferqueueFront(&input->datagrams));
    }
    input->inspection = appendFragment(input->inspection, entry);
    return input->inspection;
}

sbuf_read_view_t routerinputInspect(router_input_t *input, line_t *line, input_t *incoming, const char *router_name)
{
    stream_input_t *stream = inputStream(incoming);
    if (! stream)
    {
        const sbuf_t *record = routerinputDatagram(input, line, inputTake(incoming), router_name);
        return record ? sbufGetResidentView(record) : (sbuf_read_view_t) {0};
    }

    /* A complete header in the final read wins over the incomplete-input
     * cutoff. The byte parser can discard empty fragments within a prefix. */
    streamDiscardEmpty(stream);
    const size_t length = min(streamAvailable(stream), (size_t) kRouterInputMaxPrefix);
    return (sbuf_read_view_t) {.data = length ? streamPeek(stream, length) : (const uint8_t *) "", .length = length};
}

bool routerinputReplay(router_input_t *input, tunnel_t *t, line_t *line, tunnel_t *entry)
{
    tunnelSelectUpstreamInit(t, line, entry);
    if (bufferqueueGetEntryCount(&input->datagrams))
    {
        /* UDP was possible during inspection. Keep every original boundary
         * even if the selected branch now receives a stream. */
        sbuf_t *out;
        while ((out = bufferqueuePopFront(&input->datagrams)) != NULL)
            tunnelUpstreamPayload(entry, line, out);
        routerinputDestroy(input);
    }
    else if (tunnelInputHasItem(t, line, true))
    {
        stream_input_t *stream = inputStream(tunnelInput(t, line, true));
        while (streamAvailable(stream))
        {
            sbuf_t *out = streamTakeBytes(stream, min(streamAvailable(stream), (size_t) kTunnelPayloadHandoffBytes));
            if (! out)
                return false;
            tunnelUpstreamPayload(entry, line, out);
            if (line->aborting)
                return false;
        }
    }
    return ! line->aborting;
}
