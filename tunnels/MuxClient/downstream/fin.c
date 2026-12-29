#include "structure.h"

void muxclientTunnelDownstreamFinish(tunnel_t *t, line_t *parent_l)
{
    muxFinishParentInput(lineGetState(parent_l, t));
}
