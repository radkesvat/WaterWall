#include "structure.h"

input_result_t udpovertcpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    if (inputLength(input) > kMaxAllowedUDPPacketLength)
    {
        udpovertcpclientLogSizeDrop(lineGetState(l, t), inputLength(input));
        inputDrop(input);
    }
    else
        tunnelNextUpstreamPayload(t, l, udpovertcpEncode(t, l, input));
    return kInputReady;
}
