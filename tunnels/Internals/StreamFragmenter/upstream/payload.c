#include "loggers/network_logger.h"
#include "structure.h"

static uint64_t selectCuts(const streamfragmenter_tstate_t *ts, size_t length)
{
    uint64_t cuts = 0;
    for (uint8_t i = 0; i < ts->cut_count && ts->cuts[i].offset < length; ++i)
        if (roll100(ts->cuts[i].chance))
            cuts |= UINT64_C(1) << i;
    return cuts;
}

static bool eligibleArrival(streamfragmenter_lstate_t *ls, const streamfragmenter_tstate_t *ts, uint64_t arrival)
{
    if (ls->exhausted)
        return false;
    if (ts->timed)
    {
        ls->exhausted = ! ls->waiting_for_est && arrival >= ls->deadline_us;
        return ! ls->exhausted;
    }
    ls->exhausted = --ls->remaining == 0;
    return true;
}

/* Index only the initial hello. Later opaque bytes from the same arrival
 * remain behind it in the WW stream and keep their original representation. */
static bool feedCandidate(streamfragmenter_lstate_t *ls, const streamfragmenter_tstate_t *ts, input_t *input)
{
    stream_input_t        *stream   = inputStream(input);
    const sbuf_t          *arrival  = streamArrival(stream);
    const sbuf_read_view_t resident = sbufGetResidentView(arrival);
    const size_t           fresh    = sbufGetLength(arrival);
    /* Earlier empty arrivals awaiting Est are real output. Once the first
     * visible item is the candidate, permit exact peeks into splice storage. */
    const bool coalesce = inputLength(input) != 0;
    if (coalesce && resident.length != fresh)
        streamDiscardEmpty(stream);
    size_t seen = 0;
    while (seen < fresh)
    {
        const uint32_t count = (uint32_t) min(streamfragmenterTlsNeed(&ls->tls_parser), fresh - seen);
        if (getHRTimeUs() >= ls->assembly_deadline_us || count > kStreamFragmenterMaxWire - ls->length)
        {
            streamfragmenterCandidateFallback(ls->tunnel, ls->line);
            return true;
        }

        /* A peek can replace splice storage. Use the original pointer only
         * while the complete new arrival is known to be resident. */
        const uint8_t *bytes;
        if (resident.length == fresh)
            bytes = resident.data + seen;
        else
        {
            const uint8_t *prefix = streamPeek(stream, ls->length + count);
            if (! prefix)
                return false;
            bytes = prefix + ls->length;
        }
        seen += count;
        ls->length += count;
        const streamfragmenter_tls_result_t result = streamfragmenterTlsFeed(&ls->tls_parser, bytes, count);
        if (result == kStreamFragmenterTlsHeaderReady)
        {
            ls->cuts = selectCuts(ts, ls->tls_parser.handshake_total);
            if (ls->cuts)
                continue;
        }
        else if (result == kStreamFragmenterTlsComplete && getHRTimeUs() < ls->assembly_deadline_us)
        {
            if (coalesce && resident.length == fresh)
                streamDiscardEmpty(stream);
            const uint8_t *wire = streamPeek(stream, ls->length);
            if (! wire)
                return false;
            streamfragmenterTlsPlan(wire, ls->length, ls->cuts, ts, ls->boundaries);
            streamfragmenterCancelAssemblyTimer(ls);
            ls->protocol  = kStreamFragmenterOpaque;
            ls->rewriting = true;
            return true;
        }
        else if (result == kStreamFragmenterTlsIncomplete)
            continue;
        streamfragmenterCandidateFallback(ls->tunnel, ls->line);
        return true;
    }

    if (coalesce && resident.length == fresh)
        streamDiscardEmpty(stream);
    if (! streamfragmenterArmAssemblyTimer(ls->tunnel, ls->line))
    {
        LOGW("StreamFragmenter: assembly timer admission refused");
        tunnelFailLine(ls->tunnel, ls->line);
        return false;
    }
    return true;
}

static bool acceptArrival(streamfragmenter_lstate_t *ls, const streamfragmenter_tstate_t *ts, input_t *input)
{
    stream_input_t *stream   = inputStream(input);
    const uint64_t  arrival  = streamArrivalTimeUS(stream);
    const size_t    length   = sbufGetLength(streamArrival(stream));
    const bool      eligible = eligibleArrival(ls, ts, arrival);

    if (! ts->tls_hello_fragment)
    {
        ls->length = (uint32_t) length;
        if (eligible && ! roll100(ts->bypass_chance))
            ls->cuts = selectCuts(ts, length);
        return true;
    }

    if (ls->protocol == kStreamFragmenterAwaitingData && length != 0)
    {
        if (! eligible || roll100(ts->bypass_chance))
            ls->protocol = kStreamFragmenterOpaque;
        else
        {
            const uint64_t timeout   = (uint64_t) ts->tls_hello_timeout_ms * 1000;
            ls->protocol             = kStreamFragmenterCollecting;
            ls->assembly_deadline_us = arrival > UINT64_MAX - timeout ? UINT64_MAX : arrival + timeout;
        }
    }
    return ls->protocol != kStreamFragmenterCollecting || feedCandidate(ls, ts, input);
}

input_result_t streamfragmenterTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    streamfragmenter_lstate_t       *ls = lineGetState(l, t);
    const streamfragmenter_tstate_t *ts = tunnelGetState(t);
    if (! inputIsRetry(input) && ! acceptArrival(ls, ts, input))
        return kInputReady;

    /* Allow the first nonempty fragment to start assembly even if earlier
     * empty arrivals are waiting for Est. A partial hello needs more bytes. */
    if (ls->protocol == kStreamFragmenterCollecting ||
        (ls->waiting_for_est && ls->protocol == kStreamFragmenterAwaitingData && ! ls->exhausted))
        return kInputReady;

    const input_result_t result = streamfragmenterWrite(t, l, input);
    if (result == kInputReady && ! l->aborting)
        streamfragmenterTryTransparent(t, l);
    return result;
}
