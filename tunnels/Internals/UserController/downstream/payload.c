#include "structure.h"

input_result_t usercontrollerTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    return usercontrollerReceive(t, l, input, false);
}
