#include "structure.h"

input_result_t packetduplicatorTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (ipv4packetviewParseExact(sbufGetRawPtr(buf), sbufGetLength(buf), NULL))
        tunnelPrevDownstreamPayload(t, line, buf);
    else
        lineReuseBuffer(line, buf);
    return kInputReady;
}
