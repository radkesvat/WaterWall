#include "structure.h"

input_result_t bgp4serverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t              *buf = inputTake(input);
    bgp4server_tstate_t *ts = tunnelGetState(t);
    bgpEncode(t, l, lineGetState(l, t), buf, ts->as_number, ts->router_id);
    return kInputReady;
}
