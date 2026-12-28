#include "APIServer/structure.h"
#include "loggers/network_logger.h"

input_result_t apiserverUpstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    apiserver_lstate_t *ls = lineGetState(line, t);
    apiserver_tstate_t *ts = tunnelGetState(t);
    assert(ls->tunnel == t);
    stream_input_t *stream     = inputStream(input);
    const uint64_t  arrived_ms = streamArrivalTimeUS(stream) / 1000;
    const sbuf_t   *arrival    = streamArrival(stream);
    assert(arrival && ! sbufIsSplice(arrival)); // APIServer blocks splice.
    const size_t bytes    = sbufGetLength(arrival);
    const size_t charge   = sbufGetAllocationCharge(arrival);
    const size_t metadata = tunnelInputSegmentSize();
    streamSensitive(stream);
    if (! bytes)
    {
        streamDiscardEmpty(stream);
        return kInputReady;
    }

    // The line charge cannot replace these shared, synchronized limits.
    if (charge > SIZE_MAX - metadata || bytes > ts->limits.max_input_bytes - ls->input_bytes ||
        ls->input_fragments >= ts->limits.max_input_fragments || ! apiserverReserve(ls, charge + metadata))
    {
        /* Reserve reports domain/line memory failures at their decision. */
        if (charge > SIZE_MAX - metadata)
            LOGW("APIServer: closing session: input allocation charge is unrepresentable "
                 "(allocation_charge_bytes=%zu, fragment_metadata_bytes=%zu)",
                 charge,
                 metadata);
        else if (bytes > ts->limits.max_input_bytes - ls->input_bytes)
            LOGW("APIServer: closing session: input byte limit exceeded "
                 "(input_bytes=%zu, incoming_bytes=%zu, max_input_bytes=%zu)",
                 ls->input_bytes,
                 bytes,
                 ts->limits.max_input_bytes);
        else if (ls->input_fragments >= ts->limits.max_input_fragments)
            LOGW("APIServer: closing session: input fragment limit reached "
                 "(input_fragments=%zu, incoming_fragments=1, max_input_fragments=%zu)",
                 ls->input_fragments,
                 ts->limits.max_input_fragments);
        tunnelFailLine(t, line);
        return kInputReady;
    }
    ls->input_charge += charge + metadata;
    ls->input_bytes += bytes;
    ++ls->input_fragments;
    ls->idle_deadline = arrived_ms + ts->limits.idle_timeout_ms;
    // After disconnect, Finish checks framing without starting any operation.
    if (! ls->quiesced && ! atomicLoad(&ts->stopping))
        apiserverProgress(t, line);
    return kInputReady;
}
