#include "structure.h"

input_result_t authenticationclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    authenticationclientProcessResponses(t, l, stream);
    return kInputReady;
}
