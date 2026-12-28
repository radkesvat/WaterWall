#include "structure.h"

input_result_t udpovertcpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    return udpovertcpDecode(t, l, input, false, false);
}
