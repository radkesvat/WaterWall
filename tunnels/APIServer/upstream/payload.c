#include "APIServer/structure.h"
#include "loggers/network_logger.h"

void apiserverUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *payload)
{
    apiserver_lstate_t *ls = lineGetState(line, t);
    apiserver_tstate_t *ts = tunnelGetState(t);
    assert(ls->tunnel == t);
    assert(! sbufIsSplice(payload)); /* APIServer blocks splice for the entire chain. */
    size_t bytes = sbufGetLength(payload);
    /* Earlier input can drain after the client disconnects. Do not start
     * another operation whose outcome the caller can no longer receive. */
    if (ls->quiesced || atomicLoad(&ts->stopping) || ! tunnelCanSend(t, line, false))
    {
        memorySecureZero(sbufGetMutablePtr(payload), bytes);
        lineReuseBuffer(line, payload);
        return;
    }
    if (! bytes)
    {
        lineReuseBuffer(line, payload);
        return;
    }
    size_t charge = sbufGetAllocationCharge(payload);
    if (charge > SIZE_MAX - sizeof(api_input_t) || bytes > ts->limits.max_input_bytes - ls->input_bytes ||
        ls->input_fragments >= ts->limits.max_input_fragments || ! apiserverReserve(ls, charge + sizeof(api_input_t)))
    {
        /* Reserve reports domain/line memory failures at their decision. */
        if (charge > SIZE_MAX - sizeof(api_input_t))
            LOGW("APIServer: closing session: input allocation charge is unrepresentable "
                 "(allocation_charge_bytes=%zu, fragment_metadata_bytes=%zu)",
                 charge,
                 sizeof(api_input_t));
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
        memorySecureZero(sbufGetMutablePtr(payload), bytes);
        lineReuseBuffer(line, payload);
        tunnelFailLine(t, line);
        return;
    }
    api_input_t *input = memoryAllocateZero(sizeof(*input));
    input->buffer      = payload;
    input->charge      = charge + sizeof(*input);
    input->received_ms = tunnelPayloadTimeMS(t, line);
    if (ls->input_tail)
        ls->input_tail->next = input;
    else
        ls->input_head = input;
    ls->input_tail = input;
    ls->input_bytes += bytes;
    ++ls->input_fragments;
    ls->idle_deadline = input->received_ms + ts->limits.idle_timeout_ms;
    apiserverProgress(t, line);
}
