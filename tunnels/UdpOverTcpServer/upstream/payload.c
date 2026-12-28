#include "structure.h"

input_result_t udpovertcpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    return udpovertcpDecode(t, l, input, true, false);
}
