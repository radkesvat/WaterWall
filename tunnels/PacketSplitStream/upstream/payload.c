#include "structure.h"

input_result_t packetsplitstreamTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf = inputTake(input);
    packetsplitstream_tstate_t *ts = tunnelGetState(t);

    tunnelUpstreamPayload(ts->up_tunnel, l, buf);
    return kInputReady;
}
