#include "structure.h"

void testerclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    testerclient_lstate_t *ls = lineGetState(l, t);

    ls->packet_paused = false;
    discard testerclientScheduleRequestSend(t, l, ls);
}
