#include "structure.h"

input_result_t connectionfisherserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    connectionfisherserver_lstate_t *ls = lineGetState(l, t);
    if (! ls->probe_received && ! connectionfisherserverReadProbe(t, l, stream))
        return kInputReady;

    // A successful probe still belongs to a candidate. Only the winner
    // sends application data and may start the backend.
    if (! streamAvailable(stream))
        return kInputReady;
    tunnelNextUpstreamInit(t, l);
    while (streamAvailable(stream))
    {
        sbuf_t *body = streamTakeBytes(stream, min(streamAvailable(stream), (size_t) kTunnelPayloadHandoffBytes));
        if (! body)
            return kInputReady;
        tunnelNextUpstreamPayload(t, l, body);
    }
    tunnelMakeTransparent(t, l);
    return kInputReady;
}

void connectionfisherserverTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    if (tunnelInputHasItem(t, line, true))
        tunnelFailLine(t, line);
}
