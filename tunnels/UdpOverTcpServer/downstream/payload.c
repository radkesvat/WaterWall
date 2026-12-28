#include "structure.h"

input_result_t udpovertcpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    if (inputLength(input) > kMaxAllowedUDPPacketLength)
    {
        udpovertcpserverLogSizeDrop(lineGetState(l, t), inputLength(input));
        inputDrop(input);
    }
    else
        tunnelPrevDownstreamPayload(t, l, udpovertcpEncode(t, l, input));
    return kInputReady;
}
