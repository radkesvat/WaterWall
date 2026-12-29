#include "APIServer/structure.h"

void apiserverUpstreamFinish(tunnel_t *t, line_t *line)
{
    // A disconnect abandons outstanding replies. Check all remaining
    // envelopes, including a coalesced suffix after a bounded parse turn,
    // without authorizing another operation on the departed client's behalf.
    const apiserver_lstate_t *ls = lineGetState(line, t);
    stream_input_t           *stream      = inputStream(tunnelInput(t, line, true));
    size_t                    header_size = ls->header_size;
    uint8_t                   header[sizeof(ls->header)];
    memcpy(header, ls->header, header_size);
    const apiserver_tstate_t *ts = tunnelGetState(t);
    while (header_size || streamAvailable(stream))
    {
        if (header_size < sizeof(header))
        {
            const size_t missing = sizeof(header) - header_size;
            if (streamAvailable(stream) < missing)
                break;
            const uint8_t *prefix = streamPeek(stream, missing);
            if (! prefix)
                return;
            memcpy(header + header_size, prefix, missing);
            streamConsume(stream, missing);
        }
        const size_t size =
            ((uint32_t) header[0] << 24) | ((uint32_t) header[1] << 16) | ((uint32_t) header[2] << 8) | header[3];
        if (! size || size > ts->limits.max_request_envelope || streamAvailable(stream) < size)
        {
            tunnelFailLine(t, line);
            return;
        }
        streamConsume(stream, size);
        header_size = 0;
    }
    if (header_size || streamAvailable(stream))
        tunnelFailLine(t, line);
}
